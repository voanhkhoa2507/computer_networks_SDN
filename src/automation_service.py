"""
automation_service.py
=====================
Dịch vụ điều phối thực thi dùng chung giữa Web Dashboard và AI Decision Engine.

Nguyên tắc thiết kế:
  - TÁI SỬ DỤNG trực tiếp các module automation hiện có:
      * auto_vlan.py (OpenFlow L2 / Trunk rules)
      * sdwan/vlan_router_sync.py (Sub-interface eth3.<vid>, OSPF, Static Route)
      * sdwan/route_distributor.py (FRR vtysh batch route update)
      * controller.py (SDWANController — đầu mối duy nhất điều phối WAN Routing)
  - KHÔNG tạo Automation Engine thứ hai hay Controller thứ hai.
  - KHÔNG hardcode IP, Subnet, VLAN, Site hay Router.
  - Khóa đồng thời (CrossProcessExecutionLock) bảo vệ cả thread cùng tiến trình lẫn nhiều worker/process.
"""

import os
import sys
import copy
import time
import yaml
import json
import ipaddress
import threading
import warnings
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Dict, List, Any, Optional, Tuple

warnings.filterwarnings("ignore", category=DeprecationWarning)

try:
    import msvcrt
except ImportError:
    msvcrt = None

try:
    import fcntl
except ImportError:
    fcntl = None

import requests as http_requests

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

BASE_ROOT = os.path.abspath(os.path.join(SRC_DIR, ".."))
DEFAULT_CONFIGS_DIR = os.path.join(BASE_ROOT, "configs")
DEFAULT_DATA_DIR = os.path.join(BASE_ROOT, "data")
DECISION_DATA_DIR = os.path.join(DEFAULT_DATA_DIR, "decision")
OVERRIDES_PATH = os.path.join(DECISION_DATA_DIR, "sdwan_overrides.json")
LOCK_FILE_PATH = os.path.join(DECISION_DATA_DIR, "execution.lock")

os.makedirs(DECISION_DATA_DIR, exist_ok=True)


# ─────────────────────────────────────────────────────────────
# 1. KHÓA ĐIỀU PHỐI LIÊN LUỒNG & LIÊN TIẾN TRÌNH
# ─────────────────────────────────────────────────────────────
_GLOBAL_THREAD_LOCK = threading.RLock()
_FILE_LOCK_DEPTH: Dict[str, int] = {}
_EXTERNAL_RYU_LOCK: Optional[threading.RLock] = None
_ACTIVE_SDWAN_CONTROLLER = None


def register_runtime_hooks(ryu_lock=None, sdwan_controller=None):
    """Cho phép app.py đăng ký _RYU_PUSH_LOCK và _sdwan_controller duy nhất."""
    global _EXTERNAL_RYU_LOCK, _ACTIVE_SDWAN_CONTROLLER
    if ryu_lock is not None:
        _EXTERNAL_RYU_LOCK = ryu_lock
    if sdwan_controller is not None:
        _ACTIVE_SDWAN_CONTROLLER = sdwan_controller


def get_registered_sdwan_controller():
    return _ACTIVE_SDWAN_CONTROLLER


class CrossProcessExecutionLock:
    """
    Khóa kép: Thread RLock (+ _RYU_PUSH_LOCK của app.py nếu có) kết hợp OS File Lock
    để ngăn xung đột giữa Web Dashboard, Execution Gateway và Incident Worker.
    Hỗ trợ tái nhập (reentrant) an toàn trong cùng một luồng/tiến trình trên Windows & Linux.
    """

    def __init__(self, lock_path: str = LOCK_FILE_PATH):
        self.lock_path = lock_path
        os.makedirs(os.path.dirname(self.lock_path), exist_ok=True)

    @contextmanager
    def acquire(self, blocking: bool = True, timeout: float = 15.0):
        start = time.time()
        thread_lock = _EXTERNAL_RYU_LOCK or _GLOBAL_THREAD_LOCK

        # 1. Thread-level lock (RLock cho phép reentrant theo thread)
        if not blocking:
            if not thread_lock.acquire(blocking=False):
                raise RuntimeError("Hệ thống đang thực thi một tác vụ cấu hình khác.")
        else:
            while not thread_lock.acquire(blocking=False):
                if time.time() - start >= timeout:
                    raise TimeoutError("Hết thời gian chờ khóa luồng thực thi.")
                time.sleep(0.05)

        # Cũng khóa _GLOBAL_THREAD_LOCK để bảo vệ _FILE_LOCK_DEPTH trong cùng tiến trình
        extra_locked = False
        if thread_lock is not _GLOBAL_THREAD_LOCK:
            if not blocking:
                if not _GLOBAL_THREAD_LOCK.acquire(blocking=False):
                    thread_lock.release()
                    raise RuntimeError("Hệ thống đang thực thi một tác vụ cấu hình khác.")
            else:
                _GLOBAL_THREAD_LOCK.acquire()
            extra_locked = True

        # 2. OS file lock cho an toàn đa tiến trình (reentrant nếu chính luồng/tiến trình đã giữ lock)
        norm_path = os.path.abspath(self.lock_path)
        cur_depth = _FILE_LOCK_DEPTH.get(norm_path, 0)
        fh = None
        acquired_os_lock = False
        depth_incremented = False
        try:
            if cur_depth == 0:
                fh = open(self.lock_path, "a+", encoding="utf-8")
                while True:
                    try:
                        if msvcrt is not None:
                            fh.seek(0)
                            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        elif fcntl is not None:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired_os_lock = True
                        break
                    except OSError:
                        if not blocking or (time.time() - start >= timeout):
                            raise RuntimeError("Khóa tiến trình cấu hình mạng đang bị giữ bởi worker khác.")
                        time.sleep(0.05)
            _FILE_LOCK_DEPTH[norm_path] = cur_depth + 1
            depth_incremented = True
            yield
        finally:
            if depth_incremented:
                new_depth = _FILE_LOCK_DEPTH.get(norm_path, 1) - 1
                if new_depth <= 0:
                    _FILE_LOCK_DEPTH.pop(norm_path, None)
                else:
                    _FILE_LOCK_DEPTH[norm_path] = new_depth

            if fh is not None:
                if acquired_os_lock:
                    try:
                        if msvcrt is not None:
                            fh.seek(0)
                            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                        elif fcntl is not None:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    except Exception:
                        pass
                try:
                    fh.close()
                except Exception:
                    pass
            if extra_locked:
                try:
                    _GLOBAL_THREAD_LOCK.release()
                except Exception:
                    pass
            try:
                thread_lock.release()
            except Exception:
                pass


# ─────────────────────────────────────────────────────────────
# 2. ĐỌC CẤU HÌNH ĐỘNG TỪ YAML
# ─────────────────────────────────────────────────────────────
def load_yaml_safe(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def save_yaml_safe(path: str, data: Dict[str, Any]):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        yaml.dump(data, f, allow_unicode=True, default_flow_style=False)


def get_ryu_url_from_configs(configs_dir: str = DEFAULT_CONFIGS_DIR) -> str:
    cfg = load_yaml_safe(os.path.join(configs_dir, "vlan_config.yaml"))
    ctrl = cfg.get("controller", {})
    ip = ctrl.get("ip", "127.0.0.1")
    port = ctrl.get("api_port", 8080)
    return f"http://{ip}:{port}"


def get_site_switch_dpids(site: str, configs_dir: str = DEFAULT_CONFIGS_DIR) -> List[int]:
    """Xác định danh sách Switch DPID thuộc site một cách động theo metadata."""
    vcfg = load_yaml_safe(os.path.join(configs_dir, "vlan_config.yaml"))
    scfg = load_yaml_safe(os.path.join(configs_dir, "sdwan_sites.yaml"))
    site_low = (site or "hq").lower()
    site_meta = scfg.get("sites", {}).get(site_low, {})
    explicit_dpids = site_meta.get("switch_dpids")
    switches = vcfg.get("switches", [])

    if explicit_dpids:
        return [int(d) for d in explicit_dpids]

    res = []
    for sw in switches:
        sw_site = (sw.get("site") or "").lower()
        name_low = (sw.get("name") or "").lower()
        dpid = int(sw["dpid"])
        if sw_site:
            if sw_site == site_low:
                res.append(dpid)
        elif site_low == "branch":
            if dpid == 6 or ("branch" in name_low and "branch 2" not in name_low and "branch_2" not in name_low):
                res.append(dpid)
        elif site_low == "hq":
            if dpid != 6 and "branch" not in name_low:
                res.append(dpid)
        else:
            if site_low in name_low or site_low.replace("_", " ") in name_low:
                res.append(dpid)
    return res


def get_vlan_subnet_map(site: str, configs_dir: str = DEFAULT_CONFIGS_DIR) -> Dict[int, str]:
    """Lấy map {vlan_id: subnet_cidr} động từ vlan_meta.yaml và sdwan_sites.yaml."""
    vmeta = load_yaml_safe(os.path.join(configs_dir, "vlan_meta.yaml"))
    scfg = load_yaml_safe(os.path.join(configs_dir, "sdwan_sites.yaml"))
    sub_map: Dict[int, str] = {}

    for k, val in vmeta.items():
        if not isinstance(val, dict):
            continue
        if (val.get("site") or "hq").lower() != (site or "hq").lower():
            continue
        vid_tok = str(k).split("_")[-1] if "_" in str(k) else str(k)
        if vid_tok.isdigit() and val.get("subnet"):
            sub_map[int(vid_tok)] = str(val["subnet"])

    for lan in scfg.get("sites", {}).get(site, {}).get("lan_subnets", []):
        vid = lan.get("vlan")
        pfx = lan.get("prefix")
        if vid is not None and pfx and int(vid) not in sub_map:
            sub_map[int(vid)] = str(pfx)

    return sub_map


# ─────────────────────────────────────────────────────────────
# 3. TRIỂN KHAI VLAN & ACL QUA RYU / AUTO_VLAN / ROUTER SYNC
# ─────────────────────────────────────────────────────────────
def push_acl_policy_for_site(
    site: str,
    current_matrix: Dict[Any, Any],
    deployed_matrix: Optional[Dict[Any, Any]] = None,
    force_full: bool = False,
    configs_dir: str = DEFAULT_CONFIGS_DIR,
) -> Dict[str, Any]:
    """
    Đẩy đúng Delta ACL rule (Table 0, Priority 500, eth_type=2048 ipv4_src/dst) xuống các switch thuộc site.
    KHÔNG xóa L2 flows của auto_vlan và KHÔNG chạm vào site khác.
    """
    ryu_url = get_ryu_url_from_configs(configs_dir)
    online_dpids = http_requests.get(f"{ryu_url}/stats/switches", timeout=5).json()
    target_dpids = get_site_switch_dpids(site, configs_dir)
    active_dpids = [d for d in target_dpids if d in online_dpids]

    if not active_dpids:
        raise RuntimeError(
            f"Không có Switch nào của site '{site}' đang online trên Ryu ({ryu_url}). "
            f"Expected DPIDs={target_dpids}, Online={online_dpids}."
        )

    vlan_subs = get_vlan_subnet_map(site, configs_dir)
    active_cfg_vlans = set(
        int(v)
        for v in (load_yaml_safe(os.path.join(configs_dir, "vlan_config.yaml")).get("vlans", []) or [])
        if str(v).isdigit()
    )

    def _sub(vid: int) -> Optional[str]:
        return vlan_subs.get(int(vid))

    diff_added: List[Tuple[int, int]] = []
    diff_removed: List[Tuple[int, int]] = []
    warnings_list: List[str] = []

    if force_full or not deployed_matrix:
        for src_k, dst_dict in (current_matrix or {}).items():
            for dst_k, act in (dst_dict or {}).items():
                if str(src_k) != str(dst_k) and act == "deny":
                    sv, dv = int(src_k), int(dst_k)
                    if (sv not in vlan_subs or dv not in vlan_subs) and (
                        sv not in active_cfg_vlans or dv not in active_cfg_vlans
                    ):
                        warnings_list.append(f"Bỏ qua ACL stale cho VLAN đã xóa ({sv}->{dv}) tại '{site}'.")
                        continue
                    diff_added.append((sv, dv))
    else:
        all_srcs = set(str(k) for k in current_matrix.keys()) | set(str(k) for k in deployed_matrix.keys())
        for src in all_srcs:
            c_dsts = {str(d): a for d, a in (current_matrix.get(src) or current_matrix.get(int(src), {}) or {}).items()}
            d_dsts = {str(d): a for d, a in (deployed_matrix.get(src) or deployed_matrix.get(int(src), {}) or {}).items()}
            for dst in set(c_dsts.keys()) | set(d_dsts.keys()):
                if src == dst:
                    continue
                ca = c_dsts.get(dst, "allow")
                da = d_dsts.get(dst, "allow")
                if ca != da:
                    if ca == "deny":
                        diff_added.append((int(src), int(dst)))
                    else:
                        diff_removed.append((int(src), int(dst)))

    if not diff_added and not diff_removed:
        return {"rules_changed": 0, "dpids": active_dpids, "errors": [], "warnings": warnings_list}

    errors: List[str] = []

    def _add(dpid: int, s_vid: int, d_vid: int):
        s_sub, d_sub = _sub(s_vid), _sub(d_vid)
        if not s_sub or not d_sub:
            errors.append(f"Thiếu subnet cho VLAN {s_vid} hoặc {d_vid} tại site '{site}'.")
            return False
        for _ in range(3):
            try:
                res = http_requests.post(
                    f"{ryu_url}/stats/flowentry/add",
                    json={
                        "dpid": dpid,
                        "table_id": 0,
                        "priority": 500,
                        "match": {"eth_type": 2048, "ipv4_src": s_sub, "ipv4_dst": d_sub},
                        "actions": [],
                    },
                    timeout=5,
                )
                if res.status_code == 200:
                    return True
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.05)
        errors.append(f"DPID {dpid}: thất bại khi thêm DROP rule {s_sub} -> {d_sub}.")
        return False

    def _del(dpid: int, s_vid: int, d_vid: int):
        s_sub, d_sub = _sub(s_vid), _sub(d_vid)
        if not s_sub or not d_sub:
            errors.append(f"Thiếu subnet cho VLAN {s_vid} hoặc {d_vid} tại site '{site}'.")
            return False
        payload = {
            "dpid": dpid,
            "table_id": 0,
            "priority": 500,
            "match": {"eth_type": 2048, "ipv4_src": s_sub, "ipv4_dst": d_sub},
        }
        ok = False
        for _ in range(3):
            try:
                r1 = http_requests.post(f"{ryu_url}/stats/flowentry/delete_strict", json=payload, timeout=4)
                r2 = http_requests.post(f"{ryu_url}/stats/flowentry/delete", json=payload, timeout=4)
                if r1.status_code == 200 or r2.status_code == 200:
                    ok = True
                    break
            except Exception:
                time.sleep(0.05)
        if not ok:
            errors.append(f"DPID {dpid}: thất bại khi xóa DROP rule {s_sub} -> {d_sub}.")
        return ok

    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = []
        for dpid in active_dpids:
            for s, d in diff_added:
                futs.append(ex.submit(_add, dpid, s, d))
            for s, d in diff_removed:
                futs.append(ex.submit(_del, dpid, s, d))
        for ft in futs:
            ft.result()

    return {
        "rules_changed": len(diff_added) + len(diff_removed),
        "added": diff_added,
        "removed": diff_removed,
        "dpids": active_dpids,
        "errors": errors,
        "warnings": warnings_list,
    }


def push_full_vlan_and_acl_to_ryu(configs_dir: str = DEFAULT_CONFIGS_DIR) -> Dict[str, Any]:
    """
    Tái sử dụng auto_vlan.main() để nạp OpenFlow L2/Trunk, sau đó nạp ngay toàn bộ ACL
    cho từng site trong security_policies.yaml để không bị rơi rule Table 0 priority 500.
    """
    import auto_vlan

    orig_cfg_file = auto_vlan.CONFIG_FILE
    auto_vlan.CONFIG_FILE = os.path.join(configs_dir, "vlan_config.yaml")
    try:
        with CrossProcessExecutionLock().acquire(blocking=True, timeout=20.0):
            vlan_rules = auto_vlan.main()
            if not vlan_rules or vlan_rules == 0:
                raise RuntimeError("auto_vlan.main() không đẩy được rule nào xuống Ryu/OVS (kiểm tra Ryu và switches).")

            pol_path = os.path.join(configs_dir, "security_policies.yaml")
            pol_data = load_yaml_safe(pol_path)
            sites_pol = pol_data.get("sites", {})
            acl_total = 0
            acl_errors = []

            target_sites = list(sites_pol.keys()) if sites_pol else ["hq"]
            for sid in target_sites:
                sp = sites_pol.get(sid, {"matrix": pol_data.get("matrix", {})})
                res = push_acl_policy_for_site(sid, sp.get("matrix", {}), deployed_matrix=None, force_full=True, configs_dir=configs_dir)
                acl_total += res["rules_changed"]
                acl_errors.extend(res["errors"])
                if not res["errors"]:
                    sp["deployed_matrix"] = copy.deepcopy(sp.get("matrix", {}))
                    if sid == "hq":
                        pol_data["deployed_matrix"] = copy.deepcopy(sp.get("matrix", {}))

            if pol_data:
                save_yaml_safe(pol_path, pol_data)

            return {"vlan_rules": vlan_rules, "acl_rules": acl_total, "errors": acl_errors}
    finally:
        auto_vlan.CONFIG_FILE = orig_cfg_file


def provision_vlan_router_and_sdwan(
    vid: int,
    name: str,
    subnet: str,
    gateway: str,
    site: str,
    priority: str = "normal",
    configs_dir: str = DEFAULT_CONFIGS_DIR,
) -> Tuple[bool, str]:
    """
    Tái sử dụng vlan_router_sync.provision_single_vlan_on_router với khả năng nhận configs_dir động
    và kiểm tra kết nối Telnet thực tế tới Edge Router (không báo OK giả khi router offline!).
    """
    import sdwan.vlan_router_sync as vrs

    orig_paths = (vrs.SDWAN_SITES_PATH, vrs.VLAN_CONFIG_PATH, vrs.VLAN_META_PATH)
    vrs.SDWAN_SITES_PATH = os.path.join(configs_dir, "sdwan_sites.yaml")
    vrs.VLAN_CONFIG_PATH = os.path.join(configs_dir, "vlan_config.yaml")
    vrs.VLAN_META_PATH = os.path.join(configs_dir, "vlan_meta.yaml")

    try:
        scfg = load_yaml_safe(vrs.SDWAN_SITES_PATH)
        sites = scfg.get("sites", {})
        site_obj = sites.get(site, {})
        edges = site_obj.get("edges", [])
        if not edges:
            return False, f"Không tìm thấy Edge Router nào khai báo cho site '{site}' trong sdwan_sites.yaml."

        target_router = edges[0].get("mgmt_ip")
        if not target_router:
            return False, f"Edge Router tại site '{site}' thiếu trường mgmt_ip."

        prefix_len = str(ipaddress.ip_network(subnet, strict=False).prefixlen)
        subif_cmds = [
            "ip route del default dev eth0 2>/dev/null",
            "ip link set eth3 up 2>/dev/null",
            f"ip link add link eth3 name eth3.{vid} type vlan id {vid} 2>/dev/null",
            f"ip addr add {gateway}/{prefix_len} dev eth3.{vid} 2>/dev/null",
            f"ip link set eth3.{vid} up",
        ]
        ok, out = vrs._exec_telnet_cmds(target_router, subif_cmds)
        if not ok:
            return False, f"Không thể Telnet tạo sub-interface eth3.{vid} trên Edge Router {target_router}: {out}"

        # Bơm static route qua SD-WAN overlay & cập nhật sdwan_sites.yaml thông qua logic có sẵn
        vrs.provision_single_vlan_on_router(vid, name=name, subnet=subnet, gateway=gateway, site=site, priority=priority)

        # Đồng bộ với SDWANController duy nhất nếu đang chạy
        ctrl = get_registered_sdwan_controller()
        if ctrl is not None:
            try:
                ctrl.reload_from_disk(redistribute=True)
            except Exception:
                pass
        return True, f"Đã tạo eth3.{vid} ({gateway}/{prefix_len}) trên Router {target_router} và đồng bộ SD-WAN."
    finally:
        vrs.SDWAN_SITES_PATH, vrs.VLAN_CONFIG_PATH, vrs.VLAN_META_PATH = orig_paths


def deprovision_vlan_router_and_sdwan(
    vid: int,
    subnet: str,
    site: str,
    configs_dir: str = DEFAULT_CONFIGS_DIR,
) -> Tuple[bool, str]:
    """Thu hồi sub-interface eth3.<vid> và route tương ứng khi Rollback VLAN."""
    import sdwan.vlan_router_sync as vrs

    orig_paths = (vrs.SDWAN_SITES_PATH, vrs.VLAN_CONFIG_PATH, vrs.VLAN_META_PATH)
    vrs.SDWAN_SITES_PATH = os.path.join(configs_dir, "sdwan_sites.yaml")
    vrs.VLAN_CONFIG_PATH = os.path.join(configs_dir, "vlan_config.yaml")
    vrs.VLAN_META_PATH = os.path.join(configs_dir, "vlan_meta.yaml")

    try:
        scfg = load_yaml_safe(vrs.SDWAN_SITES_PATH)
        edges = scfg.get("sites", {}).get(site, {}).get("edges", [])
        if not edges:
            return False, f"Không tìm thấy Edge Router tại site '{site}'."
        target_router = edges[0].get("mgmt_ip")
        ok, out = vrs._exec_telnet_cmds(target_router, [f"ip link del eth3.{vid} 2>/dev/null"])
        vrs.deprovision_single_vlan_on_router(vid, subnet=subnet, site=site)
        ctrl = get_registered_sdwan_controller()
        if ctrl is not None:
            try:
                ctrl.reload_from_disk(redistribute=False)
            except Exception:
                pass
        if not ok:
            return False, f"Lỗi xóa sub-interface eth3.{vid} trên {target_router}: {out}"
        return True, f"Đã gỡ eth3.{vid} và rút route {subnet} trên {target_router}."
    finally:
        vrs.SDWAN_SITES_PATH, vrs.VLAN_CONFIG_PATH, vrs.VLAN_META_PATH = orig_paths


# ─────────────────────────────────────────────────────────────
# 4. GIẢI PHÂN GIẢI ĐỘNG MULTI-SITE SD-WAN & OVERRIDE STATE
# ─────────────────────────────────────────────────────────────
def resolve_multisite_sdwan_endpoints(
    sdwan_cfg: Dict[str, Any],
    target_site: str,
    target_subnet: str,
    target_wan_color: str,
) -> Dict[str, Any]:
    """
    Giải phân giải ĐỘNG 100% thiết bị điều phối định tuyến cho mọi topology Hub-and-Spoke đa Branch.
    Không chứa bất kỳ IP, subnet, next-hop hay router name cố định nào.

    Trả về:
      {
        "target_site": ...,
        "target_subnet": ...,
        "target_wan_color": ...,
        "target_tunnel": ...,
        "hub_site": ...,
        "route_operations": [
           {"edge_id": ..., "site_id": ..., "mgmt_ip": ..., "subnet": ..., "next_hop": ...,
            "tunnel_name": ..., "conflicting_next_hops": [...]}
        ]
      }
    """
    sites = sdwan_cfg.get("sites", {}) or {}
    if target_site not in sites:
        raise ValueError(f"Site '{target_site}' không tồn tại trong sdwan_sites.yaml.")

    # Xác định Hub site động (site có role=='hub', hoặc site tên 'hq' nếu chưa gán role)
    hub_site_id = next((sid for sid, s in sites.items() if s.get("role") == "hub"), None)
    if not hub_site_id:
        hub_site_id = "hq" if "hq" in sites else next(iter(sites.keys()))

    spoke_sites = {sid: s for sid, s in sites.items() if sid != hub_site_id}
    hub_edges = sites.get(hub_site_id, {}).get("edges", [])

    def _find_matching_peer_tunnel(local_tun: Dict[str, Any], remote_edges: List[Dict[str, Any]]) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Tìm cặp tunnel ở đầu đối diện ưu tiên: (1) cùng overlay /30, (2) khớp WAN IP 2 chiều, (3) fallback color."""
        local_net = None
        if local_tun.get("overlay_ip"):
            try:
                local_net = ipaddress.ip_interface(local_tun["overlay_ip"]).network
            except ValueError:
                pass

        # Ưu tiên 1: khớp đúng mạng overlay /30
        if local_net:
            for re_edge in remote_edges:
                for r_tun in re_edge.get("tunnels", []):
                    if r_tun.get("color") != local_tun.get("color"):
                        continue
                    if r_tun.get("overlay_ip"):
                        try:
                            if ipaddress.ip_interface(r_tun["overlay_ip"]).network == local_net:
                                return re_edge, r_tun
                        except ValueError:
                            pass

        # Ưu tiên 2: khớp 2 chiều WAN IP
        for re_edge in remote_edges:
            for r_tun in re_edge.get("tunnels", []):
                if r_tun.get("color") != local_tun.get("color"):
                    continue
                if (
                    local_tun.get("remote_wan_ip")
                    and local_tun.get("local_wan_ip")
                    and r_tun.get("local_wan_ip") == local_tun.get("remote_wan_ip")
                    and r_tun.get("remote_wan_ip") == local_tun.get("local_wan_ip")
                ):
                    return re_edge, r_tun

        # Fallback cuối: khớp theo color
        for re_edge in remote_edges:
            for r_tun in re_edge.get("tunnels", []):
                if r_tun.get("color") == local_tun.get("color"):
                    return re_edge, r_tun
        return None

    route_ops: List[Dict[str, Any]] = []
    resolved_tunnel_name = None

    if target_site == hub_site_id:
        # Subnet nằm ở Hub -> Route đi về subnet này nằm trên CÁC Spoke/Branch Edge Routers
        for s_id, s_data in spoke_sites.items():
            for sp_edge in s_data.get("edges", []):
                tuns = sp_edge.get("tunnels", [])
                target_tun = next((t for t in tuns if t.get("color") == target_wan_color), None)
                if not target_tun:
                    continue
                peer = _find_matching_peer_tunnel(target_tun, hub_edges)
                if not peer:
                    continue
                _, peer_tun = peer
                next_hop = str(peer_tun.get("overlay_ip", "")).split("/")[0]
                if not next_hop:
                    continue
                resolved_tunnel_name = resolved_tunnel_name or target_tun.get("name")

                # Tìm các next-hop của tunnel khác trên cùng edge để dọn route tránh ECMP trùng lặp
                other_nhs = []
                for ot in tuns:
                    if ot.get("name") == target_tun.get("name"):
                        continue
                    o_peer = _find_matching_peer_tunnel(ot, hub_edges)
                    if o_peer and o_peer[1].get("overlay_ip"):
                        other_nhs.append(str(o_peer[1]["overlay_ip"]).split("/")[0])

                route_ops.append({
                    "edge_id": sp_edge.get("edge_id") or sp_edge.get("name") or s_id,
                    "site_id": s_id,
                    "mgmt_ip": sp_edge.get("mgmt_ip"),
                    "subnet": target_subnet,
                    "next_hop": next_hop,
                    "tunnel_name": target_tun.get("name"),
                    "conflicting_next_hops": other_nhs,
                })
    else:
        # Subnet nằm ở một Branch/Spoke cụ thể -> Route nằm trên Hub Edge(s)
        sp_edges = sites[target_site].get("edges", [])
        for sp_edge in sp_edges:
            target_tun = next((t for t in sp_edge.get("tunnels", []) if t.get("color") == target_wan_color), None)
            if not target_tun:
                continue
            resolved_tunnel_name = target_tun.get("name")
            spoke_ov_ip = str(target_tun.get("overlay_ip", "")).split("/")[0]
            peer = _find_matching_peer_tunnel(target_tun, hub_edges)
            if not peer:
                continue
            target_hub_edge, _ = peer

            # Nếu Hub chỉ có 1 edge chứa cả 2 tunnel -> cài thẳng lên hub edge đó với spoke_ov_ip
            # Nếu Hub có nhiều edge (VD: HQ-Edge-1 giữ MPLS, HQ-Edge-2 giữ Internet) -> cài trên primary hub edge qua interlink nếu sang edge khác
            primary_hub_edge = hub_edges[0] if hub_edges else target_hub_edge
            other_spoke_nhs = [
                str(t.get("overlay_ip", "")).split("/")[0]
                for t in sp_edge.get("tunnels", [])
                if t.get("name") != target_tun.get("name") and t.get("overlay_ip")
            ]

            if target_hub_edge.get("edge_id") == primary_hub_edge.get("edge_id"):
                nh = spoke_ov_ip
                conflicting = other_spoke_nhs
                if target_hub_edge.get("interlink_ip"):
                    conflicting.append(str(target_hub_edge["interlink_ip"]).split("/")[0])
            else:
                # Chuyển qua Hub Edge khác bằng interlink_ip (nếu khai báo) hoặc giữ nguyên overlay peer
                interlink = target_hub_edge.get("interlink_ip") or _discover_hub_interlink_ip(primary_hub_edge, target_hub_edge)
                nh = interlink or spoke_ov_ip
                conflicting = list(other_spoke_nhs)

            for he in hub_edges:
                if he.get("interlink_ip") and he.get("interlink_ip") != nh:
                    conflicting.append(str(he["interlink_ip"]).split("/")[0])

            route_ops.append({
                "edge_id": primary_hub_edge.get("edge_id") or hub_site_id,
                "site_id": hub_site_id,
                "mgmt_ip": primary_hub_edge.get("mgmt_ip"),
                "subnet": target_subnet,
                "next_hop": nh,
                "tunnel_name": target_tun.get("name"),
                "conflicting_next_hops": [c for c in conflicting if c and c != nh],
            })

    if not route_ops:
        raise ValueError(
            f"Không tìm thấy đường hầm WAN màu '{target_wan_color}' khả dụng cho site '{target_site}' trong sdwan_sites.yaml."
        )

    return {
        "target_site": target_site,
        "target_subnet": target_subnet,
        "target_wan_color": target_wan_color,
        "target_tunnel": resolved_tunnel_name,
        "hub_site": hub_site_id,
        "route_operations": route_ops,
    }


def _discover_hub_interlink_ip(primary_hub_edge: Dict[str, Any], target_hub_edge: Dict[str, Any]) -> Optional[str]:
    """Truy vấn động IP interlink qua OSPF neighbor trên Hub Edge nếu sdwan_sites.yaml chưa khai báo interlink_ip."""
    mgmt_ip = primary_hub_edge.get("mgmt_ip")
    if not mgmt_ip:
        return None
    try:
        import telnetlib
        tn = telnetlib.Telnet(mgmt_ip, 23, timeout=3)
        tn.write(b'\r\nvtysh -c "show ip ospf neighbor"\r\n')
        time.sleep(0.4)
        out = tn.read_very_eager().decode("utf-8", errors="ignore")
        tn.close()
        for line in out.splitlines():
            tokens = line.split()
            # Dòng neighbor FRR: NeighborID Pri State DeadTime Address Interface
            if len(tokens) >= 6 and ("Full" in tokens[2] or "2-Way" in tokens[2]):
                addr = tokens[-2]
                try:
                    ipaddress.ip_address(addr)
                    return addr
                except ValueError:
                    pass
    except Exception:
        pass
    return None


def apply_dynamic_route_operations(route_ops: List[Dict[str, Any]], timeout: int = 4) -> Tuple[bool, List[str]]:
    """
    Thực thi cập nhật route hai chiều lên danh sách Edge Routers đã được resolve động.
    KHÔNG có địa chỉ IP hay thiết bị cố định nào trong code.
    """
    errors: List[str] = []
    import telnetlib

    for op in route_ops:
        mgmt_ip = op.get("mgmt_ip")
        subnet = op.get("subnet")
        next_hop = op.get("next_hop")
        if not mgmt_ip or not subnet or not next_hop:
            errors.append(f"Thiếu thông tin endpoint để đẩy route: {op}")
            continue
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=timeout)
            tn.write(b"\r\n")
            time.sleep(0.25)
            tn.read_very_eager()
            tn.write(b"vtysh\r\nconfigure terminal\r\n")
            time.sleep(0.25)
            for old_nh in op.get("conflicting_next_hops", []):
                if old_nh and old_nh != next_hop:
                    tn.write(f"no ip route {subnet} {old_nh}\r\n".encode("ascii"))
            tn.write(f"ip route {subnet} {next_hop}\r\n".encode("ascii"))
            tn.write(b"end\r\nwrite\r\nexit\r\n")
            time.sleep(0.6)
            tn.close()
        except Exception as exc:
            errors.append(f"Router {op.get('edge_id')} ({mgmt_ip}): {exc}")

    return len(errors) == 0, errors


def read_sdwan_overrides(overrides_path: str = OVERRIDES_PATH) -> Dict[str, Any]:
    if not os.path.exists(overrides_path):
        return {}
    try:
        with open(overrides_path, "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def write_sdwan_override(
    site: str,
    prefix: str,
    target_wan_color: str,
    target_tunnel: str,
    owner: str,
    reason: str,
    ttl_seconds: int = 300,
    cooldown_seconds: int = 30,
    vlan: Optional[int] = None,
    previous_tunnel: Optional[str] = None,
    overrides_path: str = OVERRIDES_PATH,
) -> Dict[str, Any]:
    """Ghi nhận override điều phối có kiểm soát để SDWANController tôn trọng và đồng bộ."""
    os.makedirs(os.path.dirname(overrides_path), exist_ok=True)
    data = read_sdwan_overrides(overrides_path)
    now = time.time()
    key = f"{site}::{prefix}"
    entry = {
        "override_id": f"OVR-{int(now)}",
        "site": site,
        "prefix": prefix,
        "vlan": vlan,
        "target_wan_color": target_wan_color,
        "target_tunnel": target_tunnel,
        "previous_tunnel": previous_tunnel,
        "owner": owner,
        "reason": reason,
        "created_at": now,
        "expires_at": now + max(15, int(ttl_seconds)),
        "cooldown_seconds": int(cooldown_seconds),
        "status": "ACTIVE",
        "applied_by_controller": False,
    }
    data[key] = entry
    with open(overrides_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return entry


def remove_sdwan_override(site: str, prefix: str, overrides_path: str = OVERRIDES_PATH) -> Optional[Dict[str, Any]]:
    data = read_sdwan_overrides(overrides_path)
    key = f"{site}::{prefix}"
    removed = data.pop(key, None)
    if removed is not None:
        os.makedirs(os.path.dirname(overrides_path), exist_ok=True)
        with open(overrides_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    return removed
