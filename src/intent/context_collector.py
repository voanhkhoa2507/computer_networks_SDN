"""
context_collector.py
====================
Helper Module: Đọc và thu thập ngữ cảnh mạng thực tế ở chế độ CHỈ ĐỌC (Read-Only).
Tính toán mã băm SHA-256 (base_config_hash) chuẩn hóa để chống Stale Candidate.

Nguyên tắc an toàn:
  - Tuyệt đối không ghi đè, sửa đổi bất kỳ file cấu hình nào.
  - Không gửi lệnh cấu hình xuống thiết bị.
  - Có cơ chế Graceful Fallback khi GNS3 API không phản hồi.
"""

import os
import yaml
import json
import hashlib
import ipaddress
import unicodedata
from typing import Dict, List, Any, Optional, Tuple, Set


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_SRC = os.path.abspath(os.path.join(BASE_DIR, ".."))
CONFIGS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "configs"))
DATA_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "data"))

VLAN_CONFIG_PATH = os.path.join(CONFIGS_DIR, "vlan_config.yaml")
VLAN_META_PATH = os.path.join(CONFIGS_DIR, "vlan_meta.yaml")
SECURITY_POLICIES_PATH = os.path.join(CONFIGS_DIR, "security_policies.yaml")
SDWAN_SITES_PATH = os.path.join(CONFIGS_DIR, "sdwan_sites.yaml")


def _norm_label(text: str) -> str:
    if not text:
        return ""
    clean = unicodedata.normalize("NFKD", str(text))
    no_acc = "".join(c for c in clean if not unicodedata.combining(c))
    return no_acc.replace("đ", "d").replace("Đ", "D").lower().strip()


def stringify_keys(obj: Any) -> Any:
    """Chuẩn hóa mọi dictionary key thành chuỗi để sắp xếp JSON deterministic."""
    if isinstance(obj, dict):
        return {str(k): stringify_keys(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [stringify_keys(item) for item in obj]
    return obj


class ContextCollector:
    """
    Thu thập và truy vấn ngữ cảnh mạng hiện tại (Read-Only).
    """

    def __init__(self, configs_dir: str = CONFIGS_DIR, data_dir: Optional[str] = None):
        self.configs_dir = configs_dir
        self.data_dir = data_dir or os.path.abspath(os.path.join(configs_dir, "..", "data"))
        self.vlan_config_path = os.path.join(configs_dir, "vlan_config.yaml")
        self.vlan_meta_path = os.path.join(configs_dir, "vlan_meta.yaml")
        self.security_policies_path = os.path.join(configs_dir, "security_policies.yaml")
        self.sdwan_sites_path = os.path.join(configs_dir, "sdwan_sites.yaml")
        self._cache = {}

    def load_full_snapshot(self, refresh: bool = False) -> Dict[str, Any]:
        """Đọc toàn bộ file cấu hình và thông tin topology thành 1 snapshot thống nhất."""
        if self._cache and not refresh:
            return self._cache

        snapshot = {}
        for name, path in [
            ("vlan_config", self.vlan_config_path),
            ("vlan_meta", self.vlan_meta_path),
            ("security_policies", self.security_policies_path),
            ("sdwan_sites", self.sdwan_sites_path)
        ]:
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    snapshot[name] = stringify_keys(yaml.safe_load(f) or {})
            else:
                snapshot[name] = {}

        # Thu thập trạng thái GNS3 nodes (Graceful timeout 0.8s)
        gns3_nodes = {}
        try:
            from sdwan.topology_discovery import discover_gns3_nodes
            gns3_nodes = discover_gns3_nodes(timeout=0.8)
        except Exception:
            gns3_nodes = {"status": "gns3_offline_or_unreachable"}

        snapshot["gns3_nodes"] = stringify_keys(gns3_nodes)
        self._cache = snapshot
        return snapshot

    def compute_snapshot_hash(self) -> str:
        """Tính mã băm SHA-256 chuẩn hóa của snapshot hiện tại."""
        snapshot = self.load_full_snapshot()
        canon_json = json.dumps(snapshot, sort_keys=True, default=str)
        return hashlib.sha256(canon_json.encode("utf-8")).hexdigest()

    # ─────────────────────────────────────────────────────────
    # CÁC HÀM TRUY VẤN TÀI NGUYÊN (INVENTORY QUERIES)
    # ─────────────────────────────────────────────────────────
    def get_used_vlan_ids(self) -> Set[int]:
        """Lấy toàn bộ VLAN ID đã được sử dụng trong hệ thống."""
        snapshot = self.load_full_snapshot()
        used = set()

        # Từ vlan_config.yaml
        cfg_vlans = snapshot.get("vlan_config", {}).get("vlans", [])
        for v in cfg_vlans:
            try:
                used.add(int(v))
            except (ValueError, TypeError):
                pass

        # Từ vlan_meta.yaml
        meta = snapshot.get("vlan_meta", {})
        for k in meta.keys():
            if str(k).isdigit():
                used.add(int(k))
            elif "_" in str(k):
                parts = str(k).split("_")
                if parts[-1].isdigit():
                    used.add(int(parts[-1]))

        return used

    def get_used_subnets(self) -> List[Tuple[str, str, int]]:
        """
        Lấy danh sách subnet đang dùng: (subnet_cidr, site, vlan_id).
        """
        snapshot = self.load_full_snapshot()
        subnets = []

        # Từ vlan_meta
        meta = snapshot.get("vlan_meta", {})
        for k, v in meta.items():
            if isinstance(v, dict) and "subnet" in v:
                subnets.append((v["subnet"], v.get("site", "hq"), int(k) if str(k).isdigit() else 0))

        # Từ sdwan_sites
        sites = snapshot.get("sdwan_sites", {}).get("sites", {})
        for s_id, s_data in sites.items():
            for lan in s_data.get("lan_subnets", []):
                pfx = lan.get("prefix")
                vid = lan.get("vlan", 0)
                if pfx and (pfx, s_id, vid) not in subnets:
                    subnets.append((pfx, s_id, vid))

        return subnets

    def get_department_vlan_map(self, site: str = "hq") -> Dict[str, int]:
        """Lấy bản đồ tên phòng ban chuẩn -> VLAN ID hiện tại."""
        snapshot = self.load_full_snapshot()
        meta = snapshot.get("vlan_meta", {})
        dept_map = {}

        for k, v in meta.items():
            if isinstance(v, dict):
                v_site = v.get("site", "hq")
                v_name = v.get("name", "")
                if v_site == site or site == "all":
                    vid = int(k) if str(k).isdigit() else int(str(k).split("_")[-1])
                    dept_map[v_name] = vid

        return dept_map

    def get_switches_for_site(self, site: str = "hq") -> List[Dict[str, Any]]:
        """Lấy danh sách switch tương ứng với site một cách động theo metadata site/dpid/name."""
        snapshot = self.load_full_snapshot()
        all_switches = snapshot.get("vlan_config", {}).get("switches", [])
        sites_cfg = snapshot.get("sdwan_sites", {}).get("sites", {})
        site_meta = sites_cfg.get(site, {}) if isinstance(sites_cfg, dict) else {}
        site_dpids = set(site_meta.get("switch_dpids", []) or [])

        res = []
        site_low = (site or "hq").lower()
        for sw in all_switches:
            sw_site = (sw.get("site") or "").lower()
            dpid = sw.get("dpid")
            name_low = (sw.get("name") or "").lower()

            if sw_site:
                if sw_site == site_low:
                    res.append(sw)
            elif site_dpids:
                if dpid in site_dpids:
                    res.append(sw)
            else:
                if site_low == "hq":
                    if dpid != 6 and "branch" not in name_low:
                        res.append(sw)
                elif site_low == "branch":
                    if dpid == 6 or ("branch" in name_low and "branch 2" not in name_low and "branch_2" not in name_low):
                        res.append(sw)
                else:
                    if site_low in name_low or site_low.replace("_", " ") in name_low:
                        res.append(sw)
        return res

    def get_existing_sites(self) -> Dict[str, Any]:
        """Trả về toàn bộ site được khai báo trong sdwan_sites.yaml."""
        snapshot = self.load_full_snapshot()
        return snapshot.get("sdwan_sites", {}).get("sites", {}) or {}

    def site_exists(self, site: str) -> bool:
        """Kiểm tra site có tồn tại trong cấu hình hệ thống hay không."""
        if not site:
            return False
        return site in self.get_existing_sites()

    def get_used_vlan_ids_for_site(self, site: str = "hq") -> Set[int]:
        """Lấy các VLAN ID đang được dùng tại một site cụ thể."""
        snapshot = self.load_full_snapshot()
        meta = snapshot.get("vlan_meta", {}) or {}
        used: Set[int] = set()
        for k, v in meta.items():
            if not isinstance(v, dict):
                continue
            v_site = (v.get("site") or "hq").lower()
            if v_site == (site or "hq").lower():
                vid_str = str(k).split("_")[-1] if "_" in str(k) else str(k)
                if vid_str.isdigit():
                    used.add(int(vid_str))
        # Với HQ, kiểm tra thêm danh sách vlans chung trong vlan_config.yaml
        if (site or "hq").lower() == "hq":
            for v in snapshot.get("vlan_config", {}).get("vlans", []):
                try:
                    used.add(int(v))
                except (ValueError, TypeError):
                    pass
        return used

    def get_vlan_detail(self, vlan_id: int, site: str = "hq") -> Optional[Dict[str, Any]]:
        """Lấy thông tin chi tiết của một VLAN cụ thể từ vlan_meta.yaml."""
        snapshot = self.load_full_snapshot()
        meta = snapshot.get("vlan_meta", {}) or {}
        for candidate_key in [f"{site}_{vlan_id}", str(vlan_id)]:
            entry = meta.get(candidate_key)
            if isinstance(entry, dict) and (entry.get("site", "hq") == site or candidate_key == str(vlan_id)):
                out = dict(entry)
                out["vlan_id"] = vlan_id
                out["key"] = candidate_key
                return out
        return None

    def find_vlans_by_name_or_dept(self, query: str, site: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Đối chiếu tên phòng ban/VLAN chuẩn hóa không phân biệt hoa thường/dấu.
        Trả về danh sách các VLAN khớp để phát hiện chính xác hoặc phát hiện trùng tên mơ hồ.
        """
        q_norm = _norm_label(query)
        if not q_norm:
            return []
        q_core = q_norm
        for prefix in ("phong ", "bo phan ", "ban ", "nhom ", "vlan ", "mang "):
            if q_core.startswith(prefix):
                q_core = q_core[len(prefix):].strip()

        snapshot = self.load_full_snapshot()
        meta = snapshot.get("vlan_meta", {}) or {}
        seen_pairs = set()
        exact_matches = []
        partial_matches = []

        for k, v in meta.items():
            if not isinstance(v, dict):
                continue
            v_site = v.get("site", "hq")
            if site and site != "all" and v_site != site:
                continue
            vid_str = str(k).split("_")[-1] if "_" in str(k) else str(k)
            if not vid_str.isdigit():
                continue
            vid = int(vid_str)
            if (v_site, vid) in seen_pairs:
                continue

            v_name = str(v.get("name", ""))
            n_full = _norm_label(v_name)
            n_core = n_full
            for prefix in ("phong ", "bo phan ", "ban ", "nhom "):
                if n_core.startswith(prefix):
                    n_core = n_core[len(prefix):].strip()

            record = {
                "vlan_id": vid,
                "key": k,
                "name": v_name,
                "site": v_site,
                "subnet": v.get("subnet"),
                "gateway": v.get("gateway"),
                "priority": v.get("priority", "normal"),
            }
            if q_norm == n_full or (q_core and q_core == n_core):
                seen_pairs.add((v_site, vid))
                exact_matches.append(record)
            elif q_core and (q_core in n_core.split() or n_core in q_core.split()):
                seen_pairs.add((v_site, vid))
                partial_matches.append(record)

        return exact_matches if exact_matches else partial_matches

    def get_security_matrix(self, site: str = "hq") -> Dict[str, Any]:
        """Đọc ma trận ACL hiện tại của một site từ security_policies.yaml."""
        snapshot = self.load_full_snapshot()
        sec = snapshot.get("security_policies", {}) or {}
        sites_sec = sec.get("sites", {})
        if isinstance(sites_sec, dict) and site in sites_sec:
            return sites_sec[site].get("matrix", {}) or {}
        return sec.get("matrix", {}) or {}

    def get_runtime_sdwan_status(self) -> Dict[str, Any]:
        """Đọc an toàn trạng thái runtime thực tế từ data/sdwan_status.json."""
        status_file = os.path.join(self.data_dir, "sdwan_status.json")
        if os.path.exists(status_file):
            try:
                with open(status_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def get_free_access_ports(self, dpid: int, max_port: int = 8) -> List[int]:
        """
        Tìm các cổng vật lý chưa được gán trên switch access (không trùng trunk và skip).
        """
        snapshot = self.load_full_snapshot()
        all_switches = snapshot.get("vlan_config", {}).get("switches", [])
        target_sw = next((sw for sw in all_switches if sw.get("dpid") == dpid), None)

        if not target_sw:
            return []

        trunk_ports = set(target_sw.get("trunk_ports", []))
        skip_ports = set(target_sw.get("skip_ports", []))
        used_ports = set(ap.get("port") for ap in target_sw.get("access_ports", []))

        free_ports = []
        for p in range(1, max_port + 1):
            if p not in trunk_ports and p not in skip_ports and p not in used_ports:
                free_ports.append(p)

        return free_ports

    def get_next_available_vlan_id(self, start_vid: int = 130) -> int:
        """Tìm VLAN ID khả dụng tiếp theo chưa được sử dụng."""
        used = self.get_used_vlan_ids()
        candidate = start_vid
        while candidate in used:
            candidate += 10
        return candidate

    def get_next_available_subnet(self, site: str = "hq", start_vid: int = 130) -> Tuple[str, str]:
        """
        Tìm Subnet CIDR và Gateway khả dụng tiếp theo không bị chồng lấn.
        Hỗ trợ đa chi nhánh động (hq -> 10.0.x.0/24, branch -> 10.1.x.0/24, site khác -> 10.<octet>.x.0/24).
        """
        used_subnets = self.get_used_subnets()
        existing_nets = []
        for s_cidr, _, _ in used_subnets:
            try:
                existing_nets.append(ipaddress.ip_network(s_cidr, strict=False))
            except ValueError:
                pass

        site_low = (site or "hq").lower()
        if site_low == "hq":
            second_octet = 0
        elif site_low == "branch":
            second_octet = 1
        else:
            sites = sorted(k for k in self.get_existing_sites().keys() if k not in ("hq", "branch"))
            idx = sites.index(site_low) if site_low in sites else len(sites)
            second_octet = 2 + (idx % 200)

        vid = start_vid if 1 <= start_vid <= 254 else 130
        attempts = 0
        while attempts < 250:
            test_cidr = f"10.{second_octet}.{vid}.0/24"
            test_gw = f"10.{second_octet}.{vid}.254"
            test_net = ipaddress.ip_network(test_cidr)
            collision = any(test_net.overlaps(ex) for ex in existing_nets)
            if not collision:
                return test_cidr, test_gw
            vid = (vid + 10) % 250
            if vid == 0:
                vid = 10
            attempts += 1

        # Fallback quét dải 10.<second_octet+10>.x.0/24 nếu dải chính đầy
        for third in range(1, 255):
            test_cidr = f"10.{second_octet + 10}.{third}.0/24"
            test_gw = f"10.{second_octet + 10}.{third}.254"
            test_net = ipaddress.ip_network(test_cidr)
            if not any(test_net.overlaps(ex) for ex in existing_nets):
                return test_cidr, test_gw
        raise RuntimeError(f"Hết dải Subnet khả dụng tại site {site}.")

    def get_sdwan_subnets(self, site: str = "hq") -> List[Dict[str, Any]]:
        """Lấy danh sách các LAN subnet được cấu hình trong SD-WAN."""
        snapshot = self.load_full_snapshot()
        return snapshot.get("sdwan_sites", {}).get("sites", {}).get(site, {}).get("lan_subnets", [])

    def get_sdwan_tunnels(self, site: str = "hq") -> List[str]:
        """Lấy danh sách tunnel name thực tế của site."""
        snapshot = self.load_full_snapshot()
        tunnels = []
        site_data = snapshot.get("sdwan_sites", {}).get("sites", {}).get(site, {})
        for edge in site_data.get("edges", []):
            for tun in edge.get("tunnels", []):
                tunnels.append(tun.get("name"))
        return tunnels
