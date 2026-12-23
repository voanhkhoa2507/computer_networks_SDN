"""
SD-WAN Python Controller (Bộ điều khiển SD-WAN Tập trung)
================================================================
Đồ án Tốt nghiệp: Hệ thống quản trị mạng doanh nghiệp tích hợp SDN và SD-WAN
Sinh viên: Võ Anh Khoa & Đặng Ngọc Kim Khánh
GVHD: ThS. Lê Viết Thanh - ĐH Tôn Đức Thắng

Chức năng:
  1. Đọc cấu hình Site Registry từ configs/sdwan_sites.yaml
  2. Phân phối route LAN ban đầu qua Primary Tunnel (OMP Simulation - Active/Backup)
  3. BFD Simulation tốc độ cao (Fast Probe: 2 packets, phản ứng trong 2-3s)
  4. Chuyển đường hai chiều (Bidirectional Failover) theo SLA từng VLAN:
     - Tại Branch: chuyển traffic sang tun-inet (10.100.2.1)
     - Tại HQ: chuyển route chiều về sang HQ-Edge-2 (10.255.1.2) qua interlink eth2
  5. Application-Aware Routing: Chuyển đường độc lập cho từng VLAN vi phạm SLA (VoIP, IT, HR...)
  6. Xuất trạng thái thời gian thực ra data/sdwan_status.json cho Web Dashboard
"""

import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import telnetlib
import yaml
import time
import threading
import logging
import os
import sys
import json
import re
import ctypes

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

from sdwan.route_distributor import RouteDistributor
from sdwan.tunnel_manager import TunnelManager
from automation_service import (
    OVERRIDES_PATH,
    read_sdwan_overrides,
    resolve_multisite_sdwan_endpoints,
    apply_dynamic_route_operations,
)

# ─────────────────────────────────────────────
# Cấu hình Thư mục & Logging
# ─────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "..", "logs")
DATA_DIR = os.path.join(BASE_DIR, "..", "data")
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)

STATUS_JSON_PATH = os.path.join(DATA_DIR, "sdwan_status.json")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(LOG_DIR, "sdwan_controller.log"), encoding="utf-8"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger("SDWANController")

# ─────────────────────────────────────────────
# Chính sách SLA theo từng cấp ưu tiên
# ─────────────────────────────────────────────
SLA_POLICIES = {
    "critical": {    # VoIP (VLAN 80)
        "max_latency_ms": 40.0,
        "max_loss_pct": 1.0,
        "violation_limit": 2,
    },
    "high": {        # Server Farm (VLAN 30), Ban Giám Đốc (VLAN 40)
        "max_latency_ms": 80.0,
        "max_loss_pct": 2.0,
        "violation_limit": 3,
    },
    "normal": {      # IT (VLAN 10), HR (VLAN 20), Kế Toán (VLAN 50), Kinh Doanh (VLAN 60)
        "max_latency_ms": 150.0,
        "max_loss_pct": 3.0,
        "violation_limit": 3,
    },
    "low": {         # Camera CCTV (VLAN 70), WiFi (VLAN 90), Guest (VLAN 100)
        "max_latency_ms": 300.0,
        "max_loss_pct": 10.0,
        "violation_limit": 5,
    }
}

PROBE_INTERVAL = 1              # Chu kỳ đo đạc nhanh (1 giây)
WARM_UP_DELAY = 5               # Chờ khởi tạo
TELNET_TIMEOUT = 5


class SDWANController:
    def __init__(self, config_path, overrides_path=OVERRIDES_PATH):
        self.config_path = config_path
        self.overrides_path = overrides_path
        self._config_mtime = 0.0
        self._overrides_mtime = 0.0
        self.sites = {}
        self.path_status = {}            # {tunnel_name: {"latency_ms": float, "loss_pct": float, "status": "UP"|"DOWN"}}
        self.subnet_current_tunnel = {}  # {(edge_id, prefix): current_tunnel_name}
        self.subnet_owner = {}           # {(edge_id, prefix): "SLA_POLICY" | "AI_DECISION_OVERRIDE" | "BFD_FAILOVER"}
        self.active_overrides = {}       # {"site::prefix": override_dict}
        self.last_steer_time = {}        # {(edge_id, prefix): timestamp} - chống flapping
        self.violation_counts = {}       # {(edge_id, prefix): int}
        self.recovery_counts = {}        # {(edge_id, prefix): int}
        self.event_log = []              # Danh sách sự kiện chuyển đường để hiển thị Web
        self.probe_history = []          # Chuỗi thời gian thực tế cho biểu đồ Realtime
        self._last_probe_meta = {}       # {tunnel_name: {"jitter_ms": float, "throughput_kbps": float, "queue_drops": int, ...}}
        self._prev_tun_bytes = {}        # {tunnel_name: (timestamp, total_bytes)}
        self._prev_router_cpu = {}       # {key: (idle, total)}
        self._prev_host_cpu = None       # (idle, total)
        self._prev_tc_counters = {}      # {key: (dropped, overlimits)}
        self.device_telemetry = {}       # {"controller": {"cpu_pct": ...}, "hq-edge-1": {...}, ...}
        self._last_heal_check = 0.0
        self.distributor = RouteDistributor()
        self.tunnel_mgr = TunnelManager()
        self._load_config()
        self._load_overrides()

    def _log_event(self, event_type, message):
        """Ghi nhận sự kiện chuyển đường để hiển thị lên Dashboard"""
        evt = {
            "time": time.strftime("%H:%M:%S"),
            "type": event_type,
            "message": message
        }
        self.event_log.insert(0, evt)
        if len(self.event_log) > 50:
            self.event_log.pop()
        log.info(f"[{event_type}] {message}")
        self._dump_status_to_json()

    # ─────────────────────────────────────────────
    # 1. ĐỌC CẤU HÌNH
    # ─────────────────────────────────────────────
    def _load_config(self):
        with open(self.config_path, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f) or {}
        try:
            self._config_mtime = os.path.getmtime(self.config_path)
        except OSError:
            pass
        self.sites = data.get('sites', {})
        log.info(f"Đã tải cấu hình Site Registry ({len(self.sites)} sites)")

        for site_id, site in self.sites.items():
            for edge in site.get('edges', []):
                for tunnel in edge.get('tunnels', []):
                    tname = tunnel['name']
                    if tname not in self.path_status:
                        self.path_status[tname] = {
                            "name": tname,
                            "color": tunnel.get('color', 'unknown'),
                            "latency_ms": 0.0,
                            "loss_pct": 0.0,
                            "status": "UP"
                        }
        self._dump_status_to_json()

    def _load_overrides(self):
        self.active_overrides = read_sdwan_overrides(self.overrides_path)
        try:
            self._overrides_mtime = os.path.getmtime(self.overrides_path)
        except OSError:
            self._overrides_mtime = 0.0

    def _save_overrides(self):
        os.makedirs(os.path.dirname(self.overrides_path), exist_ok=True)
        with open(self.overrides_path, "w", encoding="utf-8") as f:
            json.dump(self.active_overrides, f, ensure_ascii=False, indent=2)
        try:
            self._overrides_mtime = os.path.getmtime(self.overrides_path)
        except OSError:
            pass

    def reload_from_disk(self, redistribute=False):
        self._load_config()
        self._load_overrides()
        if redistribute:
            self.distribute_routes()
        self.evaluate_and_steer()

    def _sync_files_if_changed(self):
        try:
            if os.path.exists(self.config_path) and os.path.getmtime(self.config_path) != self._config_mtime:
                self._load_config()
        except OSError:
            pass
        try:
            cur_ov_mt = os.path.getmtime(self.overrides_path) if os.path.exists(self.overrides_path) else 0.0
            if cur_ov_mt != self._overrides_mtime:
                self._load_overrides()
        except OSError:
            pass

    # ─────────────────────────────────────────────
    # 2. XUẤT TRẠNG THÁI RA FILE JSON (Web Dashboard API)
    # ─────────────────────────────────────────────
    def _dump_status_to_json(self):
        try:
            subnets_info = []
            # 1. Các subnet HQ (do BR-Edge trỏ đường)
            for sub in self.sites.get('hq', {}).get('lan_subnets', []):
                prefix = sub['prefix']
                prio = sub.get('priority', 'normal')
                sla_def = SLA_POLICIES.get(prio, SLA_POLICIES['normal'])
                max_lat = sub.get('max_latency_ms', sla_def.get('max_latency_ms', 150.0))
                max_loss = sub.get('max_loss_pct', sla_def.get('max_loss_pct', 3.0))
                viol_lim = sub.get('violation_limit', sla_def.get('violation_limit', 3))
                current_tun = self.subnet_current_tunnel.get(('br-edge', prefix), 'tun-mpls')
                ov = self.active_overrides.get(f"hq::{prefix}")
                ov_active = bool(ov and ov.get("status") == "ACTIVE" and time.time() < float(ov.get("expires_at", 0)))
                subnets_info.append({
                    "site": "hq",
                    "site_name": "HQ (Trụ sở)",
                    "vlan": sub.get('vlan'),
                    "name": sub.get('name'),
                    "prefix": prefix,
                    "priority": prio,
                    "max_latency_ms": max_lat,
                    "max_loss_pct": max_loss,
                    "violation_limit": viol_lim,
                    "current_tunnel": current_tun,
                    "status": "PRIMARY" if "mpls" in str(current_tun).lower() else "BACKUP",
                    "steering_owner": self.subnet_owner.get(('br-edge', prefix), "AI_DECISION_OVERRIDE" if ov_active else "SLA_POLICY"),
                    "override_id": ov.get("override_id") if ov_active else None,
                    "override_expires_at": ov.get("expires_at") if ov_active else None,
                })

            # 2. Các subnet của TẤT CẢ các Chi nhánh (Branch 1, Branch 2, ...)
            for site_id, site in self.sites.items():
                if site_id == 'hq':
                    continue
                site_name = site.get('name', f"Chi nhánh {site_id}")
                for sub in site.get('lan_subnets', []):
                    prefix = sub['prefix']
                    prio = sub.get('priority', 'normal')
                    sla_def = SLA_POLICIES.get(prio, SLA_POLICIES['normal'])
                    max_lat = sub.get('max_latency_ms', sla_def.get('max_latency_ms', 150.0))
                    max_loss = sub.get('max_loss_pct', sla_def.get('max_loss_pct', 3.0))
                    viol_lim = sub.get('violation_limit', sla_def.get('violation_limit', 3))
                    current_tun = self.subnet_current_tunnel.get(('hq-edge-1', prefix), 'tun-mpls')
                    subnets_info.append({
                        "site": site_id,
                        "site_name": site_name,
                        "vlan": sub.get('vlan'),
                        "name": sub.get('name'),
                        "prefix": prefix,
                        "priority": prio,
                        "max_latency_ms": max_lat,
                        "max_loss_pct": max_loss,
                        "violation_limit": viol_lim,
                        "current_tunnel": current_tun,
                        "status": "PRIMARY" if "mpls" in str(current_tun).lower() else "BACKUP"
                    })

            data = {
                "last_update": time.strftime("%Y-%m-%d %H:%M:%S"),
                "tunnels": self.path_status,
                "device_telemetry": self.device_telemetry,
                "subnets": subnets_info,
                "events": self.event_log[:20],
                "history": self.probe_history[-60:]
            }
            with open(STATUS_JSON_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            log.debug(f"Lỗi ghi status JSON: {e}")

    # ─────────────────────────────────────────────
    # 3. PHÂN PHỐI ROUTE BAN ĐẦU & KHÔI PHỤC INTERFACES
    # ─────────────────────────────────────────────
    def restore_all_interfaces(self):
        """
        Khôi phục toàn bộ sub-interfaces cho các VLAN trên Edge Routers (HQ và toàn bộ Branch)
        để không bị mất cấu hình khi reboot GNS3!
        """
        log.info("Khôi phục toàn bộ Sub-interface VLAN trên các Router...")
        for site_id, site_cfg in self.sites.items():
            edges = site_cfg.get("edges", [])
            subnets = site_cfg.get("lan_subnets", [])
            if not edges or not subnets:
                continue
            target_ip = edges[0].get("mgmt_ip")
            edge_id = edges[0].get("edge_id", site_id)
            if not target_ip:
                continue
            try:
                tn = telnetlib.Telnet(target_ip, 23, timeout=TELNET_TIMEOUT)
                tn.write(b"\r\n")
                time.sleep(0.25)
                tn.write(b"ip route del default dev eth0 2>/dev/null; ip link set eth3 up 2>/dev/null\r\n")
                for idx, sub in enumerate(subnets):
                    vid = sub.get('vlan')
                    pfx = sub.get('prefix', '')
                    if vid:
                        if '/' in pfx:
                            net_base, mask = pfx.split('/', 1)
                            octets = net_base.split('.')
                            gw = f"{'.'.join(octets[:3])}.254/{mask}" if len(octets) == 4 else f"10.0.{vid}.254/24"
                        else:
                            gw = f"10.0.{vid}.254/24" if site_id == 'hq' else f"10.1.{vid}.254/24"
                        cmd = f"ip link add link eth3 name eth3.{vid} type vlan id {vid} 2>/dev/null; ip addr add {gw} dev eth3.{vid} 2>/dev/null; ip link set eth3.{vid} up\r\n"
                        tn.write(cmd.encode('ascii'))
                time.sleep(0.4)
                tn.close()
                log.info(f"  [+] Đã khôi phục VLAN sub-interfaces trên {edge_id} ({target_ip})")
            except Exception as e:
                log.warning(f"  [-] Lỗi khôi phục {edge_id} ({target_ip}): {e}")

    def distribute_routes(self):
        log.info("=" * 60)
        log.info("BẮT ĐẦU PHÂN PHỐI ROUTE OVERLAY BAN ĐẦU (Active/Backup)")
        log.info("=" * 60)

        # Tự động khôi phục interfaces nếu GNS3 vừa khởi động lại
        self.restore_all_interfaces()

        # 1. Phân phối route từ HQ sang Branch chính (BR-Edge trỏ sang tun-mpls 10.100.1.1)
        hq_subnets = self.sites.get('hq', {}).get('lan_subnets', [])
        br_edge_ip = next(
            (e.get("mgmt_ip") for e in self.sites.get("branch", {}).get("edges", []) if e.get("mgmt_ip")),
            "172.16.1.145",
        )
        br_ops = [('add', s['prefix'], '10.100.1.1') for s in hq_subnets]
        self.distributor.batch_update_routes(br_edge_ip, br_ops)
        for s in hq_subnets:
            self.subnet_current_tunnel[('br-edge', s['prefix'])] = 'tun-mpls'
            self.violation_counts[('br-edge', s['prefix'])] = 0
            self.recovery_counts[('br-edge', s['prefix'])] = 0

        # 2. Phân phối route cho tất cả Chi nhánh (Branch 1, Branch 2, ...)
        for site_id, site_cfg in self.sites.items():
            if site_id == 'hq':
                continue
            b_subnets = site_cfg.get('lan_subnets', [])
            if site_id == 'branch':
                hq1_ops = [('add', s['prefix'], '10.100.1.2') for s in b_subnets]
                self.distributor.batch_update_routes("172.16.1.144", hq1_ops)
                hq2_ops = [('add', s['prefix'], '10.100.2.2') for s in b_subnets]
                self.distributor.batch_update_routes("172.16.1.146", hq2_ops)
                for s in b_subnets:
                    self.subnet_current_tunnel[('hq-edge-1', s['prefix'])] = 'tun-mpls'
                    self.violation_counts[('hq-edge-1', s['prefix'])] = 0
                    self.recovery_counts[('hq-edge-1', s['prefix'])] = 0
            else:
                # Đa chi nhánh động (Branch 2, Branch 3, ...): resolve route HQ <-> Branch mới (cả MPLS Primary & Internet Backup)
                import ipaddress as _ipmod
                ops_by_ip = {}
                hq_edges = self.sites.get('hq', {}).get('edges', [])
                b_edges_init = site_cfg.get("edges", [])
                b_tuns_init = b_edges_init[0].get("tunnels", []) if b_edges_init else []
                prim_tun_init = next((t for t in b_tuns_init if str(t.get("color", "")).lower() == "mpls" or "mpls" in t.get("name", "").lower()), (b_tuns_init[0] if b_tuns_init else {}))
                prim_tun_name = prim_tun_init.get("name", "tun-mpls")
                for s in b_subnets:
                    try:
                        plan = resolve_multisite_sdwan_endpoints({"sites": self.sites}, site_id, s['prefix'], 'mpls')
                        for op in plan.get("route_operations", []):
                            ops_by_ip.setdefault(op["mgmt_ip"], []).append(('add', op["subnet"], op["next_hop"]))
                        self.subnet_current_tunnel[('hq-edge-1', s['prefix'])] = prim_tun_name
                        self.violation_counts[('hq-edge-1', s['prefix'])] = 0
                        self.recovery_counts[('hq-edge-1', s['prefix'])] = 0
                    except Exception as exc:
                        log.debug(f"[Distribute] Bỏ qua resolve route {site_id}/{s.get('prefix')}: {exc}")

                # Đẩy trước đường Backup Internet trên HQ-Edge-2 (hoặc Hub Edge giữ tunnel public-internet) để Failover/AI Steering chạy ngay
                b_edges = site_cfg.get("edges", [])
                if b_edges and b_edges[0].get("tunnels"):
                    b_tuns = b_edges[0]["tunnels"]
                    prim_tun = next((t for t in b_tuns if str(t.get("color", "")).lower() == "mpls" or "mpls" in t.get("name", "").lower()), b_tuns[0])
                    inet_tun = next((t for t in b_tuns if str(t.get("color", "")).lower() in ("internet", "inet", "public-internet") or "inet" in t.get("name", "").lower()), None)

                    def _peer_ip_from_ov(ov_str):
                        if not ov_str:
                            return None
                        b_net = _ipmod.ip_interface(ov_str).network
                        b_loc = str(_ipmod.ip_interface(ov_str).ip)
                        return next((str(h) for h in b_net.hosts() if str(h) != b_loc), None)

                    hq_gw_ip = _peer_ip_from_ov(prim_tun.get("overlay_ip")) if prim_tun.get("overlay_ip") else None
                    if hq_gw_ip and b_edges[0].get("mgmt_ip"):
                        for hs in hq_subnets:
                            ops_by_ip.setdefault(b_edges[0]["mgmt_ip"], []).append(('add', hs['prefix'], hq_gw_ip))

                    if inet_tun and inet_tun.get("overlay_ip"):
                        spoke_inet_ip = str(inet_tun["overlay_ip"]).split("/")[0]
                        inet_net = _ipmod.ip_interface(inet_tun["overlay_ip"]).network
                        backup_hub_ip = None
                        for he in hq_edges:
                            for ht in he.get("tunnels", []):
                                if ht.get("overlay_ip") and _ipmod.ip_interface(ht["overlay_ip"]).network == inet_net:
                                    backup_hub_ip = he.get("mgmt_ip")
                                    break
                            if backup_hub_ip:
                                break
                        if not backup_hub_ip:
                            backup_hub_ip = next((he.get("mgmt_ip") for he in hq_edges if "2" in str(he.get("edge_id", ""))), "172.16.1.146")
                        if backup_hub_ip and spoke_inet_ip:
                            for s in b_subnets:
                                ops_by_ip.setdefault(backup_hub_ip, []).append(('add', s['prefix'], spoke_inet_ip))

                for mip, m_ops in ops_by_ip.items():
                    self.distributor.batch_update_routes(mip, m_ops)

        self._log_event("INITIAL_ROUTE", "Đã phân phối toàn bộ Overlay Route qua Primary Tunnel (Active/Backup)")

    # ─────────────────────────────────────────────
    # 4. GIÁM SÁT ĐƯỜNG TRUYỀN TỐC ĐỘ CAO + CPU & QUEUE TELEMETRY
    # ─────────────────────────────────────────────
    def _get_host_cpu_pct(self):
        """Đọc CPU % của máy chủ chạy Controller (hỗ trợ Windows & Linux bằng thư viện chuẩn)."""
        try:
            if os.name == 'nt':
                class _FILETIME(ctypes.Structure):
                    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]
                idle_t, kern_t, user_t = _FILETIME(), _FILETIME(), _FILETIME()
                if ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle_t), ctypes.byref(kern_t), ctypes.byref(user_t)):
                    idle = (idle_t.dwHighDateTime << 32) | idle_t.dwLowDateTime
                    kern = (kern_t.dwHighDateTime << 32) | kern_t.dwLowDateTime
                    user = (user_t.dwHighDateTime << 32) | user_t.dwLowDateTime
                    total = kern + user
                    pct = 0.0
                    if self._prev_host_cpu is not None:
                        p_idle, p_total = self._prev_host_cpu
                        d_tot = total - p_total
                        d_idle = idle - p_idle
                        if d_tot > 0:
                            pct = round(max(0.0, min(100.0, ((d_tot - d_idle) / d_tot) * 100.0)), 1)
                    self._prev_host_cpu = (idle, total)
                    return pct
            elif os.path.exists('/proc/stat'):
                with open('/proc/stat', 'r', encoding='utf-8') as f:
                    return self._parse_proc_stat_cpu('__host__', f.readline())
        except Exception:
            pass
        return 0.0

    def _parse_proc_stat_cpu(self, key, raw_text):
        """Tính % CPU sử dụng giữa 2 chu kỳ từ dòng đầu /proc/stat."""
        for line in (raw_text or '').splitlines():
            parts = line.strip().split()
            if len(parts) >= 5 and parts[0] == 'cpu':
                try:
                    vals = [int(x) for x in parts[1:8]]
                    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                    total = sum(vals)
                    pct = 0.0
                    if key in self._prev_router_cpu:
                        p_idle, p_total = self._prev_router_cpu[key]
                        d_tot = total - p_total
                        d_idle = idle - p_idle
                        if d_tot > 0:
                            pct = round(max(0.0, min(100.0, ((d_tot - d_idle) / d_tot) * 100.0)), 1)
                    self._prev_router_cpu[key] = (idle, total)
                    return pct
                except Exception:
                    pass
        return 0.0

    def _parse_tc_qdisc_stats(self, key, raw_text):
        """Phân tích /sbin/tc -s qdisc trả về delta queue_drops, queue_overlimits và backlog_bytes."""
        drops_total, overlimits_total, backlog_bytes = 0, 0, 0
        m_do = re.search(r'dropped\s+(\d+),\s+overlimits\s+(\d+)', raw_text or '')
        if m_do:
            drops_total = int(m_do.group(1))
            overlimits_total = int(m_do.group(2))
        m_bl = re.search(r'backlog\s+(\d+)([KMk]?)b', raw_text or '')
        if m_bl:
            val = int(m_bl.group(1))
            unit = m_bl.group(2).upper()
            if unit == 'K':
                val *= 1024
            elif unit == 'M':
                val *= 1024 * 1024
            backlog_bytes = val

        d_drops, d_over = 0, 0
        if key in self._prev_tc_counters:
            p_drops, p_over = self._prev_tc_counters[key]
            d_drops = max(0, drops_total - p_drops)
            d_over = max(0, overlimits_total - p_over)
        self._prev_tc_counters[key] = (drops_total, overlimits_total)
        return d_drops, d_over, backlog_bytes

    def _probe_router_cpu_and_queue(self, edge_id, mgmt_ip, wan_if="eth1"):
        """Thu thập nhẹ CPU % & tc queue stats trên Edge Router (vd HQ-Edge-1)."""
        try:
            tn = telnetlib.Telnet(mgmt_ip, 23, timeout=2)
            tn.write(b"\r\n")
            time.sleep(0.15)
            tn.read_very_eager()
            cmd = (
                'echo "__CP""U__"; head -n 1 /proc/stat 2>/dev/null; '
                f'echo "__QDI""SC__"; /sbin/tc -s qdisc show dev {wan_if} 2>/dev/null; '
                'echo "__EN""D__"\r\n'
            )
            tn.write(cmd.encode('ascii'))
            raw = b""
            for _ in range(15):
                time.sleep(0.12)
                chunk = tn.read_very_eager()
                if chunk:
                    raw += chunk
                    if b"\n__END__" in raw and b"# " in raw.split(b"\n__END__")[-1]:
                        break
            tn.close()
            out = raw.decode('utf-8', errors='ignore')
            cpu_part = out.split("\n__CPU__", 1)[1].split("\n__QDISC__", 1)[0] if "\n__CPU__" in out and "\n__QDISC__" in out else ""
            qd_part = out.split("\n__QDISC__", 1)[1].split("\n__END__", 1)[0] if "\n__QDISC__" in out else ""
            cpu_pct = self._parse_proc_stat_cpu(edge_id, cpu_part)
            qd, qo, qbl = self._parse_tc_qdisc_stats(f"{edge_id}:{wan_if}", qd_part)
            self.device_telemetry[edge_id] = {
                "edge_id": edge_id,
                "mgmt_ip": mgmt_ip,
                "cpu_pct": cpu_pct,
                "queue_drops": qd,
                "queue_overlimits": qo,
                "backlog_bytes": qbl,
                "status": "UP",
            }
            return self.device_telemetry[edge_id]
        except Exception:
            self.device_telemetry[edge_id] = {
                "edge_id": edge_id,
                "mgmt_ip": mgmt_ip,
                "cpu_pct": 0.0,
                "queue_drops": 0,
                "queue_overlimits": 0,
                "backlog_bytes": 0,
                "status": "DOWN",
            }
            return self.device_telemetry[edge_id]

    def _probe_path_fast(self, tunnel_name, overlay_ip, local_edge_ip, edge_id="br-edge", wan_if="eth1"):
        """Đo đạc trễ, mất gói, jitter, throughput, CPU router và hàng đợi tc trong cùng 1 phiên"""
        try:
            tn = telnetlib.Telnet(local_edge_ip, 23, timeout=TELNET_TIMEOUT)
            tn.write(b"\r\n")
            time.sleep(0.2)
            tn.read_very_eager()

            # Gửi 2 gói ping kèm thống kê GRE, CPU /proc/stat và tc qdisc (tách marker tránh echo khớp sớm)
            cmd = (
                f"ping -c 2 -W 1 {overlay_ip}; "
                f'echo "__STA""TS__"; '
                f"cat /sys/class/net/{tunnel_name}/statistics/rx_bytes "
                f"/sys/class/net/{tunnel_name}/statistics/tx_bytes 2>/dev/null; "
                f'echo "__CP""U__"; head -n 1 /proc/stat 2>/dev/null; '
                f'echo "__QDI""SC__"; /sbin/tc -s qdisc show dev {wan_if} 2>/dev/null; '
                f'echo "__EN""D__"\r\n'
            )
            tn.write(cmd.encode('ascii'))

            # Đọc động ngay khi toàn bộ lệnh kết thúc
            raw = b""
            for _ in range(30):
                time.sleep(0.2)
                chunk = tn.read_very_eager()
                if chunk:
                    raw += chunk
                    if b"\n__END__" in raw and b"# " in raw.split(b"\n__END__")[-1]:
                        break

            tn.close()
            output = raw.decode('utf-8', errors='ignore')

            latency = 9999.0
            loss = 100.0
            jitter = 0.0
            throughput_kbps = 0.0

            # Cắt từng section output thực sự (không khớp phần command echo)
            if "\n__STATS__" in output:
                ping_part, rest = output.split("\n__STATS__", 1)
                if "\n__CPU__" in rest:
                    stats_part_raw, after_cpu = rest.split("\n__CPU__", 1)
                else:
                    stats_part_raw, after_cpu = rest.split("\n__END__", 1)[0], ""
                if "\n__QDISC__" in after_cpu:
                    cpu_raw, qd_rest = after_cpu.split("\n__QDISC__", 1)
                    qdisc_raw = qd_rest.split("\n__END__", 1)[0]
                else:
                    cpu_raw, qdisc_raw = "", ""
            else:
                ping_part = output
                stats_part_raw, cpu_raw, qdisc_raw = "", "", ""

            for line in ping_part.split('\n'):
                line = line.strip()
                if 'packet loss' in line:
                    try:
                        for part in line.split(','):
                            if 'packet loss' in part:
                                loss = float(part.split('%')[0].strip())
                                break
                    except:
                        pass
                if 'min/avg/max' in line or 'round-trip' in line:
                    try:
                        stats_part = line.split('=')[1].strip().split()[0]
                        vals = stats_part.split('/')
                        min_lat = float(vals[0])
                        avg_lat = float(vals[1])
                        max_lat = float(vals[2])
                        latency = avg_lat
                        jitter = round(max(0.0, max_lat - min_lat), 3)
                    except:
                        pass

            # Tính throughput thực tế (Kb/s) từ rx_bytes + tx_bytes
            nums = [int(tok) for tok in stats_part_raw.split() if tok.isdigit()]
            if len(nums) >= 2:
                total_bytes = nums[0] + nums[1]
                now_ts = time.time()
                if tunnel_name in self._prev_tun_bytes:
                    prev_ts, prev_b = self._prev_tun_bytes[tunnel_name]
                    dt = now_ts - prev_ts
                    if dt > 0 and total_bytes >= prev_b:
                        throughput_kbps = round(((total_bytes - prev_b) * 8.0) / (1000.0 * dt), 2)
                self._prev_tun_bytes[tunnel_name] = (now_ts, total_bytes)

            cpu_pct = self._parse_proc_stat_cpu(edge_id, cpu_raw)
            qd, qo, qbl = self._parse_tc_qdisc_stats(f"{tunnel_name}:{wan_if}", qdisc_raw)
            self.device_telemetry[edge_id] = {
                "edge_id": edge_id,
                "mgmt_ip": local_edge_ip,
                "cpu_pct": cpu_pct,
                "queue_drops": qd,
                "queue_overlimits": qo,
                "backlog_bytes": qbl,
                "status": "UP",
            }

            self._last_probe_meta[tunnel_name] = {
                "jitter_ms": jitter,
                "throughput_kbps": throughput_kbps,
                "queue_drops": qd,
                "queue_overlimits": qo,
                "backlog_bytes": qbl,
            }
            return latency, loss
        except Exception as e:
            log.warning(f"  [BFD Probe] Khong the Telnet vao Router {local_edge_ip}: {e}")
            self._last_probe_meta[tunnel_name] = {
                "jitter_ms": 0.0, "throughput_kbps": 0.0,
                "queue_drops": 0, "queue_overlimits": 0, "backlog_bytes": 0,
            }
            return 9999.0, 100.0

    # ─────────────────────────────────────────────
    # 5. CHUYỂN ĐƯỜNG HAI CHIỀU THEO TỪNG VLAN (Bidirectional SLA Failover)
    # ─────────────────────────────────────────────
    def _sync_extra_branches_direction(self, hq_subnets_subset, target_is_failover, is_link_down=False):
        """Đồng bộ failover/recovery cho các chi nhánh mở rộng ngoài 'branch' (ví dụ 'branch2')."""
        hq_edges = self.sites.get("hq", {}).get("edges", [])
        hq1_ip = next((e.get("mgmt_ip") for e in hq_edges if "1" in str(e.get("edge_id", ""))), "172.16.1.144")
        violated_vlans = {s.get("vlan") for s in hq_subnets_subset if s.get("vlan")}
        violated_prios = {s.get("priority") for s in hq_subnets_subset if s.get("priority")}

        for b_id, b_info in self.sites.items():
            if b_id in ("hq", "branch"):
                continue
            b_edges = b_info.get("edges") or []
            if not b_edges:
                continue
            edge = b_edges[0]
            emgmt = edge.get("mgmt_ip")
            eid = edge.get("edge_id", f"{b_id}-edge")
            tuns = edge.get("tunnels") or []
            mpls_t = next((t for t in tuns if str(t.get("color", "")).lower() == "mpls" or "mpls" in t.get("name", "").lower()), None)
            inet_t = next((t for t in tuns if str(t.get("color", "")).lower() in ("internet", "inet", "public-internet") or "inet" in t.get("name", "").lower()), None)
            if not (emgmt and mpls_t and inet_t):
                continue

            import ipaddress as _ipmod

            def _resolve_peer_gw(tun_cfg):
                gw = tun_cfg.get("remote_overlay_ip") or tun_cfg.get("remote_tunnel_ip") or tun_cfg.get("peer_overlay_ip")
                if not gw and tun_cfg.get("overlay_ip"):
                    try:
                        iface = _ipmod.ip_interface(tun_cfg["overlay_ip"])
                        loc = str(iface.ip)
                        gw = next((str(h) for h in iface.network.hosts() if str(h) != loc), None)
                    except Exception:
                        gw = None
                return gw

            m_hq_gw = _resolve_peer_gw(mpls_t)
            i_hq_gw = _resolve_peer_gw(inet_t)
            m_br_ip = str(mpls_t.get("overlay_ip", "")).split("/")[0]
            tun_name = inet_t.get("name", "tun-inet") if target_is_failover else mpls_t.get("name", "tun-mpls")

            if m_hq_gw and i_hq_gw:
                ex_ops = []
                for s in hq_subnets_subset:
                    pfx = s["prefix"]
                    old_gw, new_gw = (m_hq_gw, i_hq_gw) if target_is_failover else (i_hq_gw, m_hq_gw)
                    ex_ops.append(("del", pfx, old_gw))
                    ex_ops.append(("add", pfx, new_gw))
                    self.subnet_current_tunnel[(eid, pfx)] = tun_name
                if ex_ops:
                    self.distributor.batch_update_routes(emgmt, ex_ops)

            b_subs = b_info.get("lan_subnets", [])
            if m_br_ip and b_subs:
                t_subs = b_subs if is_link_down else [
                    bs for bs in b_subs
                    if bs.get("vlan") in violated_vlans or bs.get("priority") in violated_prios
                ]
                hq1_extra = []
                for bs in t_subs:
                    bpfx = bs["prefix"]
                    old_gw, new_gw = (m_br_ip, "10.255.1.2") if target_is_failover else ("10.255.1.2", m_br_ip)
                    hq1_extra.append(("del", bpfx, old_gw))
                    hq1_extra.append(("add", bpfx, new_gw))
                    self.subnet_current_tunnel[("hq-edge-1", bpfx)] = tun_name
                if hq1_extra:
                    self.distributor.batch_update_routes(hq1_ip, hq1_extra)

    def _trigger_bidirectional_failover(self, subnets_to_switch, is_link_down=False):
        """
        Chuyển đường đồng bộ cả 2 đầu:
        - BR-Edge: Chuyển các subnet HQ vi phạm SLA sang 10.100.2.1 (tun-inet)
        - HQ-Edge-1: Chuyển các subnet Branch tương ứng sang HQ-Edge-2 (10.255.1.2)
        """
        if not subnets_to_switch:
            return

        # 1. Cập nhật BR-Edge
        br_ops = []
        for s in subnets_to_switch:
            prefix = s['prefix']
            br_ops.append(('del', prefix, '10.100.1.1'))
            br_ops.append(('add', prefix, '10.100.2.1'))
            self.subnet_current_tunnel[('br-edge', prefix)] = 'tun-inet'
            self.violation_counts[('br-edge', prefix)] = 0
            self.recovery_counts[('br-edge', prefix)] = 0

        self.distributor.batch_update_routes("172.16.1.145", br_ops)

        # 2. Cập nhật HQ-Edge-1 (chiều về từ HQ sang Branch)
        branch_subnets = self.sites.get('branch', {}).get('lan_subnets', [])
        hq1_ops = []

        if is_link_down:
            target_branch = branch_subnets
        else:
            violated_vlans = {s.get('vlan') for s in subnets_to_switch if s.get('vlan')}
            violated_prios = {s.get('priority') for s in subnets_to_switch if s.get('priority')}
            target_branch = [
                bs for bs in branch_subnets
                if (bs.get('vlan') in violated_vlans or bs.get('priority') in violated_prios)
                and self.subnet_current_tunnel.get(('hq-edge-1', bs['prefix'])) != 'tun-inet'
            ]

        for bs in target_branch:
            b_prefix = bs['prefix']
            hq1_ops.append(('del', b_prefix, '10.100.1.2'))
            hq1_ops.append(('add', b_prefix, '10.255.1.2'))
            self.subnet_current_tunnel[('hq-edge-1', b_prefix)] = 'tun-inet'

        if hq1_ops:
            self.distributor.batch_update_routes("172.16.1.144", hq1_ops)

        self._sync_extra_branches_direction(subnets_to_switch, target_is_failover=True, is_link_down=is_link_down)

        hq_names = ", ".join([s.get('name', s['prefix']) for s in subnets_to_switch])
        br_names = ", ".join([s.get('name', s['prefix']) for s in target_branch]) if target_branch else "Giữ nguyên"
        self._log_event("FAILOVER", f"SLA Violated: BR chuyển [{hq_names}] & HQ1 chuyển [{br_names}] sang INTERNET")

    def _trigger_bidirectional_recovery(self, subnets_to_restore, is_link_down=False):
        """
        Khôi phục về Primary cả 2 đầu:
        - BR-Edge: Chuyển các subnet HQ về 10.100.1.1 (tun-mpls)
        - HQ-Edge-1: Chuyển các subnet Branch tương ứng về 10.100.1.2 (tun-mpls)
        """
        if not subnets_to_restore:
            return

        # 1. Khôi phục BR-Edge
        br_ops = []
        for s in subnets_to_restore:
            prefix = s['prefix']
            br_ops.append(('del', prefix, '10.100.2.1'))
            br_ops.append(('add', prefix, '10.100.1.1'))
            self.subnet_current_tunnel[('br-edge', prefix)] = 'tun-mpls'
            self.violation_counts[('br-edge', prefix)] = 0
            self.recovery_counts[('br-edge', prefix)] = 0

        self.distributor.batch_update_routes("172.16.1.145", br_ops)

        # 2. Khôi phục chiều về tại HQ-Edge-1
        branch_subnets = self.sites.get('branch', {}).get('lan_subnets', [])
        hq1_ops = []

        if is_link_down:
            target_branch = branch_subnets
        else:
            restored_vlans = {s.get('vlan') for s in subnets_to_restore if s.get('vlan')}
            restored_prios = {s.get('priority') for s in subnets_to_restore if s.get('priority')}
            target_branch = [
                bs for bs in branch_subnets
                if (bs.get('vlan') in restored_vlans or bs.get('priority') in restored_prios)
                and self.subnet_current_tunnel.get(('hq-edge-1', bs['prefix'])) != 'tun-mpls'
            ]

        for bs in target_branch:
            b_prefix = bs['prefix']
            hq1_ops.append(('del', b_prefix, '10.255.1.2'))
            hq1_ops.append(('add', b_prefix, '10.100.1.2'))
            self.subnet_current_tunnel[('hq-edge-1', b_prefix)] = 'tun-mpls'

        if hq1_ops:
            self.distributor.batch_update_routes("172.16.1.144", hq1_ops)

        self._sync_extra_branches_direction(subnets_to_restore, target_is_failover=False, is_link_down=is_link_down)

        hq_names = ", ".join([s.get('name', s['prefix']) for s in subnets_to_restore])
        br_names = ", ".join([s.get('name', s['prefix']) for s in target_branch]) if target_branch else "Giữ nguyên"
        self._log_event("RECOVERY", f"SLA Restored: BR hồi phục [{hq_names}] & HQ1 hồi phục [{br_names}] về MPLS PRIMARY")

    # ─────────────────────────────────────────────
    # 6. ĐÁNH GIÁ SLA & ĐIỀU PHỐI TUYẾN (ĐỒNG BỘ OVERRIDE + BFD SAFETY)
    # ─────────────────────────────────────────────
    def _is_tunnel_healthy(self, tunnel_name):
        st = self.path_status.get(tunnel_name)
        if not st:
            return True  # Nếu simulator/test chưa populate tunnel phụ, không chặn giả
        return st.get('status') != 'DOWN' and st.get('loss_pct', 0.0) < 100.0 and st.get('latency_ms', 0.0) < 9999.0

    def _apply_override_route(self, site_id, prefix, target_wan_color, target_tunnel):
        """Áp dụng tuyến động theo Override thông qua resolve_multisite_sdwan_endpoints."""
        try:
            plan = resolve_multisite_sdwan_endpoints({"sites": self.sites}, site_id, prefix, target_wan_color)
            ok, errs = apply_dynamic_route_operations(plan["route_operations"])
            for op in plan["route_operations"]:
                self.subnet_current_tunnel[(op["edge_id"], prefix)] = target_tunnel
                self.subnet_owner[(op["edge_id"], prefix)] = "AI_DECISION_OVERRIDE"
                self.last_steer_time[(op["edge_id"], prefix)] = time.time()
            # Cập nhật tương thích ngược khóa ('br-edge', prefix) cho status API
            if site_id == "hq":
                self.subnet_current_tunnel[('br-edge', prefix)] = target_tunnel
                self.subnet_owner[('br-edge', prefix)] = "AI_DECISION_OVERRIDE"
                self.last_steer_time[('br-edge', prefix)] = time.time()
            if not ok:
                log.warning(f"[Override Steering] Lỗi đẩy route cho {prefix}: {errs}")
            return ok
        except Exception as e:
            log.warning(f"[Override Steering] Không thể resolve route cho {site_id}::{prefix}: {e}")
            return False

    def _evaluate_extra_branches(self, now_ts, pinned_prefixes):
        """Đánh giá SLA & Failover/Recovery độc lập cho các chi nhánh mở rộng (ví dụ branch2)."""
        import ipaddress as _ipmod

        hq_edges = self.sites.get("hq", {}).get("edges", [])
        hq1_ip = next((e.get("mgmt_ip") for e in hq_edges if "1" in str(e.get("edge_id", ""))), "172.16.1.144")
        hq_subnets = self.sites.get("hq", {}).get("lan_subnets", [])

        for b_id, b_info in self.sites.items():
            if b_id in ("hq", "branch"):
                continue
            b_edges = b_info.get("edges") or []
            b_subs = b_info.get("lan_subnets") or []
            if not b_edges or not b_subs:
                continue

            edge = b_edges[0]
            emgmt = edge.get("mgmt_ip")
            eid = edge.get("edge_id", f"{b_id}-edge")
            tuns = edge.get("tunnels") or []
            mpls_t = next((t for t in tuns if str(t.get("color", "")).lower() == "mpls" or "mpls" in t.get("name", "").lower()), None)
            inet_t = next((t for t in tuns if str(t.get("color", "")).lower() in ("internet", "inet", "public-internet") or "inet" in t.get("name", "").lower()), None)
            if not (emgmt and mpls_t and inet_t):
                continue

            mpls_name = mpls_t.get("name", f"tun-mpls-{b_id}")
            inet_name = inet_t.get("name", f"tun-inet-{b_id}")
            m_stat = self.path_status.get(mpls_name, {})
            i_stat = self.path_status.get(inet_name, {})
            if not m_stat or not i_stat:
                continue

            m_lat = float(m_stat.get("latency_ms", 9999.0))
            m_loss = float(m_stat.get("loss_pct", 100.0))
            i_lat = float(i_stat.get("latency_ms", 9999.0))
            i_loss = float(i_stat.get("loss_pct", 100.0))

            br_backup_alive = (i_loss < 100.0 and i_lat < 9999.0 and i_stat.get("status") != "DOWN")
            br_link_down = (m_loss >= 100.0 or m_lat >= 9999.0 or m_stat.get("status") == "DOWN")
            if not br_backup_alive:
                continue

            def _resolve_peer_gw(tun_cfg):
                gw = tun_cfg.get("remote_overlay_ip") or tun_cfg.get("remote_tunnel_ip") or tun_cfg.get("peer_overlay_ip")
                if not gw and tun_cfg.get("overlay_ip"):
                    try:
                        iface = _ipmod.ip_interface(tun_cfg["overlay_ip"])
                        loc = str(iface.ip)
                        gw = next((str(h) for h in iface.network.hosts() if str(h) != loc), None)
                    except Exception:
                        gw = None
                return gw

            m_hq_gw = _resolve_peer_gw(mpls_t)
            i_hq_gw = _resolve_peer_gw(inet_t)
            m_br_ip = str(mpls_t.get("overlay_ip", "")).split("/")[0]
            if not (m_hq_gw and i_hq_gw and m_br_ip):
                continue

            br_to_failover = []
            br_to_restore = []

            for sub in b_subs:
                bpfx = sub.get("prefix")
                if not bpfx:
                    continue
                if (b_id, bpfx) in pinned_prefixes:
                    continue
                prio = sub.get("priority", "normal")
                sla = dict(SLA_POLICIES.get(prio, SLA_POLICIES["normal"]))
                if "max_latency_ms" in sub:
                    try:
                        sla["max_latency_ms"] = float(sub["max_latency_ms"])
                    except Exception:
                        pass
                if "max_loss_pct" in sub:
                    try:
                        sla["max_loss_pct"] = float(sub["max_loss_pct"])
                    except Exception:
                        pass
                if "violation_limit" in sub:
                    try:
                        sla["violation_limit"] = int(sub["violation_limit"])
                    except Exception:
                        pass

                key = ("hq-edge-1", bpfx)
                current = str(self.subnet_current_tunnel.get(key, mpls_name))
                is_on_backup = ("inet" in current.lower() or current == inet_name)
                in_cooldown = (now_ts - self.last_steer_time.get(key, 0.0)) < 10.0

                if not is_on_backup:
                    if br_link_down:
                        br_to_failover.append(sub)
                    elif not in_cooldown:
                        if m_lat > sla["max_latency_ms"] or m_loss > sla["max_loss_pct"]:
                            self.violation_counts[key] = self.violation_counts.get(key, 0) + 1
                            if self.violation_counts[key] >= sla["violation_limit"]:
                                br_to_failover.append(sub)
                        else:
                            self.violation_counts[key] = 0
                else:
                    mpls_ok = (not br_link_down and m_lat <= sla["max_latency_ms"] and m_loss <= sla["max_loss_pct"])
                    if mpls_ok and not in_cooldown:
                        self.recovery_counts[key] = self.recovery_counts.get(key, 0) + 1
                        if self.recovery_counts[key] >= 2:
                            br_to_restore.append(sub)
                    elif not mpls_ok:
                        self.recovery_counts[key] = 0

            if br_to_failover:
                hq1_ops = []
                for sub in br_to_failover:
                    bpfx = sub["prefix"]
                    key = ("hq-edge-1", bpfx)
                    hq1_ops.append(("del", bpfx, m_br_ip))
                    hq1_ops.append(("add", bpfx, "10.255.1.2"))
                    self.subnet_current_tunnel[key] = inet_name
                    self.violation_counts[key] = 0
                    self.recovery_counts[key] = 0
                    self.last_steer_time[key] = now_ts
                    self.subnet_owner[key] = "BFD_FAILOVER" if br_link_down else "SLA_POLICY"
                self.distributor.batch_update_routes(hq1_ip, hq1_ops)

                # Chiều về trên Edge Router của chi nhánh (BR2-Edge -> HQ qua tun-inet-br2)
                br_ops = []
                for hs in hq_subnets:
                    hpfx = hs.get("prefix")
                    if not hpfx:
                        continue
                    br_ops.append(("del", hpfx, m_hq_gw))
                    br_ops.append(("add", hpfx, i_hq_gw))
                    self.subnet_current_tunnel[(eid, hpfx)] = inet_name
                if br_ops:
                    self.distributor.batch_update_routes(emgmt, br_ops)

                b_names = ", ".join(s.get("name", s["prefix"]) for s in br_to_failover)
                reason = f"{mpls_name} DOWN" if br_link_down else f"SLA Violated ({m_lat:.1f}ms, {m_loss:.0f}%)"
                self._log_event("FAILOVER", f"[{b_id.upper()}] {reason}: chuyển [{b_names}] sang {inet_name} (Backup)")

            if br_to_restore:
                hq1_ops = []
                for sub in br_to_restore:
                    bpfx = sub["prefix"]
                    key = ("hq-edge-1", bpfx)
                    hq1_ops.append(("del", bpfx, "10.255.1.2"))
                    hq1_ops.append(("add", bpfx, m_br_ip))
                    self.subnet_current_tunnel[key] = mpls_name
                    self.violation_counts[key] = 0
                    self.recovery_counts[key] = 0
                    self.last_steer_time[key] = now_ts
                    self.subnet_owner[key] = "SLA_POLICY"
                self.distributor.batch_update_routes(hq1_ip, hq1_ops)

                all_back_on_mpls = all(
                    "inet" not in str(self.subnet_current_tunnel.get(("hq-edge-1", s["prefix"]), mpls_name)).lower()
                    for s in b_subs if s.get("prefix")
                )
                if all_back_on_mpls:
                    br_ops = []
                    for hs in hq_subnets:
                        hpfx = hs.get("prefix")
                        if not hpfx:
                            continue
                        br_ops.append(("del", hpfx, i_hq_gw))
                        br_ops.append(("add", hpfx, m_hq_gw))
                        self.subnet_current_tunnel[(eid, hpfx)] = mpls_name
                    if br_ops:
                        self.distributor.batch_update_routes(emgmt, br_ops)

                b_names = ", ".join(s.get("name", s["prefix"]) for s in br_to_restore)
                self._log_event("RECOVERY", f"[{b_id.upper()}] SLA Restored: hồi phục [{b_names}] về {mpls_name} (Primary)")

    def evaluate_and_steer(self):
        self._sync_files_if_changed()
        now_ts = time.time()

        p_stat = self.path_status.get('tun-mpls', {})
        b_stat = self.path_status.get('tun-inet', {})

        p_lat = p_stat.get('latency_ms', 9999.0)
        p_loss = p_stat.get('loss_pct', 100.0)

        b_lat = b_stat.get('latency_ms', 9999.0)
        b_loss = b_stat.get('loss_pct', 100.0)

        # Kiểm tra nếu đường Backup còn sống
        backup_is_alive = (b_loss < 100.0 and b_lat < 9999.0)
        is_link_down = (p_loss >= 100.0 or p_lat >= 9999.0)

        # Cập nhật trạng thái Override trước (Priority 1: Hardware/BFD DOWN > Priority 2: Active Override)
        overrides_dirty = False
        pinned_prefixes = {}  # (site_id, prefix) -> override_dict

        for ov_key, ov in list(self.active_overrides.items()):
            if ov.get("status") != "ACTIVE":
                continue
            expires_at = float(ov.get("expires_at", 0))
            if now_ts >= expires_at:
                ov["status"] = "EXPIRED"
                overrides_dirty = True
                self._log_event(
                    "OVERRIDE_EXPIRED",
                    f"Hết hạn điều phối tạm thời {ov.get('prefix')} -> {ov.get('target_tunnel')}, chuyển về SLA Policy gốc."
                )
                continue

            tgt_tun = ov.get("target_tunnel", "tun-inet")
            if not self._is_tunnel_healthy(tgt_tun):
                # Ưu tiên 1: Nếu đường đích AI chọn bị DOWN -> BFD Safety Auto-Failover thắng ngay!
                ov["status"] = "SUSPENDED_TARGET_DOWN"
                overrides_dirty = True
                self._log_event(
                    "SAFETY_FAILOVER",
                    f"CẢNH BÁO: Tunnel đích '{tgt_tun}' của AI Override vừa DOWN -> Tạm hủy pin để BFD tự cứu!"
                )
                continue

            ov_site = ov.get("site", "hq")
            ov_pfx = ov.get("prefix")
            pinned_prefixes[(ov_site, ov_pfx)] = ov

            edge_key = ('br-edge', ov_pfx) if ov_site == 'hq' else (f"{ov_site}-edge", ov_pfx)
            cur_tun = self.subnet_current_tunnel.get(edge_key, 'tun-mpls')
            if cur_tun != tgt_tun or not ov.get("applied_by_controller"):
                ok = self._apply_override_route(ov_site, ov_pfx, ov.get("target_wan_color", "public-internet"), tgt_tun)
                ov["applied_by_controller"] = ok
                overrides_dirty = True
                self._log_event(
                    "AI_STEER_SYNC",
                    f"Controller đồng bộ AI Override [{ov.get('override_id')}]: {ov_pfx} -> {tgt_tun} (Owner: {ov.get('owner')})"
                )

        if overrides_dirty:
            self._save_overrides()

        if not backup_is_alive:
            self._evaluate_extra_branches(now_ts, pinned_prefixes)
            self._dump_status_to_json()
            return

        hq_subnets = self.sites.get('hq', {}).get('lan_subnets', [])
        subnets_to_switch = []
        subnets_to_restore = []

        for sub in hq_subnets:
            prefix = sub['prefix']
            key = ('br-edge', prefix)

            # Nếu subnet đang được AI/Admin Override ghim hợp lệ -> KHÔNG ghi đè bằng vòng lặp SLA!
            if ('hq', prefix) in pinned_prefixes:
                self.violation_counts[key] = 0
                self.recovery_counts[key] = 0
                self.subnet_owner[key] = "AI_DECISION_OVERRIDE"
                continue

            prio = sub.get('priority', 'normal')
            sla = dict(SLA_POLICIES.get(prio, SLA_POLICIES['normal']))
            if 'max_latency_ms' in sub:
                try: sla['max_latency_ms'] = float(sub['max_latency_ms'])
                except: pass
            if 'max_loss_pct' in sub:
                try: sla['max_loss_pct'] = float(sub['max_loss_pct'])
                except: pass
            if 'violation_limit' in sub:
                try: sla['violation_limit'] = int(sub['violation_limit'])
                except: pass

            current = self.subnet_current_tunnel.get(key, 'tun-mpls')
            last_steer = self.last_steer_time.get(key, 0.0)
            in_cooldown = (now_ts - last_steer) < 10.0  # Cooldown chống Route Flapping khi mới chuyển/hết TTL

            # Nếu đang ở PRIMARY (tun-mpls)
            if current == 'tun-mpls':
                if is_link_down:
                    subnets_to_switch.append(sub)
                elif not in_cooldown:
                    violated = (p_lat > sla['max_latency_ms'] or p_loss > sla['max_loss_pct'])
                    if violated:
                        self.violation_counts[key] = self.violation_counts.get(key, 0) + 1
                        if self.violation_counts[key] >= sla['violation_limit']:
                            subnets_to_switch.append(sub)
                    else:
                        self.violation_counts[key] = 0

            # Nếu đang ở BACKUP (tun-inet)
            elif current == 'tun-inet':
                mpls_ok = (not is_link_down and p_lat <= sla['max_latency_ms'] and p_loss <= sla['max_loss_pct'])
                if mpls_ok and not in_cooldown:
                    self.recovery_counts[key] = self.recovery_counts.get(key, 0) + 1
                    if self.recovery_counts[key] >= 2:
                        subnets_to_restore.append(sub)
                elif not mpls_ok:
                    self.recovery_counts[key] = 0

        if subnets_to_switch:
            self._trigger_bidirectional_failover(subnets_to_switch, is_link_down=is_link_down)
            for s in subnets_to_switch:
                k = ('br-edge', s['prefix'])
                self.last_steer_time[k] = now_ts
                self.subnet_owner[k] = "BFD_FAILOVER" if is_link_down else "SLA_POLICY"

        if subnets_to_restore:
            self._trigger_bidirectional_recovery(subnets_to_restore, is_link_down=is_link_down)
            for s in subnets_to_restore:
                k = ('br-edge', s['prefix'])
                self.last_steer_time[k] = now_ts
                self.subnet_owner[k] = "SLA_POLICY"

        # Đánh giá SLA & Failover/Recovery độc lập cho các chi nhánh mở rộng (branch2, ...)
        self._evaluate_extra_branches(now_ts, pinned_prefixes)

        self._dump_status_to_json()

    # ─────────────────────────────────────────────
    # 7. VÒNG LẶP CHÍNH
    # ─────────────────────────────────────────────
    def monitor_loop(self):
        log.info("BẮT ĐẦU VÒNG LẶP GIÁM SÁT TỐC ĐỘ CAO (BFD Simulation)...")
        while True:
            br_edge_ip = next(
                (e.get("mgmt_ip") for e in self.sites.get("branch", {}).get("edges", []) if e.get("mgmt_ip")),
                "172.16.1.145",
            )
            # 1. Probe tun-mpls (kèm CPU BR-Edge & tc qdisc eth1)
            lat_m, loss_m = self._probe_path_fast('tun-mpls', '10.100.1.1', br_edge_ip, edge_id='br-edge', wan_if='eth1')
            meta_m = self._last_probe_meta.get('tun-mpls', {})

            # 1b. Thu thập CPU & Queue Telemetry trên HQ-Edge-1 (eth1) + Host Controller
            hq1_ip = next(
                (e.get("mgmt_ip") for e in self.sites.get("hq", {}).get("edges", []) if e.get("mgmt_ip")),
                "172.16.1.144",
            )
            hq1_tele = self._probe_router_cpu_and_queue("hq-edge-1", hq1_ip, wan_if="eth1")
            ctrl_cpu = self._get_host_cpu_pct()
            self.device_telemetry["controller"] = {"edge_id": "controller", "cpu_pct": ctrl_cpu, "status": "UP"}

            qd_mpls = max(int(meta_m.get("queue_drops", 0)), int(hq1_tele.get("queue_drops", 0)))
            qo_mpls = max(int(meta_m.get("queue_overlimits", 0)), int(hq1_tele.get("queue_overlimits", 0)))
            qbl_mpls = max(int(meta_m.get("backlog_bytes", 0)), int(hq1_tele.get("backlog_bytes", 0)))

            self.path_status['tun-mpls'] = {
                "name": "tun-mpls",
                "color": "mpls",
                "latency_ms": lat_m,
                "loss_pct": loss_m,
                "jitter_ms": meta_m.get("jitter_ms", 0.0),
                "throughput_kbps": meta_m.get("throughput_kbps", 0.0),
                "queue_drops": qd_mpls,
                "queue_overlimits": qo_mpls,
                "backlog_bytes": qbl_mpls,
                "status": "UP" if (lat_m < 9999.0 and loss_m < 100.0) else "DOWN"
            }

            # 2. Probe tun-inet
            lat_i, loss_i = self._probe_path_fast('tun-inet', '10.100.2.1', br_edge_ip, edge_id='br-edge', wan_if='eth2')
            meta_i = self._last_probe_meta.get('tun-inet', {})
            self.path_status['tun-inet'] = {
                "name": "tun-inet",
                "color": "public-internet",
                "latency_ms": lat_i,
                "loss_pct": loss_i,
                "jitter_ms": meta_i.get("jitter_ms", 0.0),
                "throughput_kbps": meta_i.get("throughput_kbps", 0.0),
                "queue_drops": int(meta_i.get("queue_drops", 0)),
                "queue_overlimits": int(meta_i.get("queue_overlimits", 0)),
                "backlog_bytes": int(meta_i.get("backlog_bytes", 0)),
                "status": "UP" if (lat_i < 9999.0 and loss_i < 100.0) else "DOWN"
            }

            # 2b. Probe động các Branch bổ sung (Branch 2, Branch 3...) nếu có trong sdwan_sites.yaml
            for b_id, b_cfg in self.sites.items():
                if b_id in ('hq', 'branch'):
                    continue
                for ed in b_cfg.get("edges", []):
                    e_ip = ed.get("mgmt_ip")
                    e_id = ed.get("edge_id", b_id)
                    if not e_ip:
                        continue
                    for tun in ed.get("tunnels", []):
                        tname = tun.get("name")
                        if not tname or tname in ('tun-mpls', 'tun-inet'):
                            continue
                        ov_ip = tun.get("overlay_ip")
                        if ov_ip:
                            import ipaddress as _ipm
                            try:
                                net = _ipm.ip_interface(ov_ip).network
                                loc = str(_ipm.ip_interface(ov_ip).ip)
                                peer_ov = next((str(h) for h in net.hosts() if str(h) != loc), None)
                            except Exception:
                                peer_ov = None
                        else:
                            peer_ov = None
                        if peer_ov:
                            w_if = "eth1" if tun.get("color") == "mpls" else "eth2"
                            lt, ls = self._probe_path_fast(tname, peer_ov, e_ip, edge_id=e_id, wan_if=w_if)
                            mt = self._last_probe_meta.get(tname, {})
                            self.path_status[tname] = {
                                "name": tname,
                                "color": tun.get("color", "mpls"),
                                "latency_ms": lt,
                                "loss_pct": ls,
                                "jitter_ms": mt.get("jitter_ms", 0.0),
                                "throughput_kbps": mt.get("throughput_kbps", 0.0),
                                "queue_drops": int(mt.get("queue_drops", 0)),
                                "queue_overlimits": int(mt.get("queue_overlimits", 0)),
                                "backlog_bytes": int(mt.get("backlog_bytes", 0)),
                                "status": "UP" if (lt < 9999.0 and ls < 100.0) else "DOWN",
                            }

            st_m = self.path_status['tun-mpls']['status']
            st_i = self.path_status['tun-inet']['status']
            log.info(
                f"[BFD Probe] tun-mpls: {st_m} ({lat_m:.1f}ms, {loss_m:.0f}%) | "
                f"tun-inet: {st_i} ({lat_i:.1f}ms, {loss_i:.0f}%) | "
                f"CPU HQ1={hq1_tele.get('cpu_pct',0):.1f}% BR={self.device_telemetry.get('br-edge',{}).get('cpu_pct',0):.1f}% Ctrl={ctrl_cpu:.1f}%"
            )

            # Lưu lịch sử probe thật phục vụ đồ thị Realtime (tối đa 60 điểm)
            self.probe_history.append({
                "timestamp": time.strftime("%H:%M:%S"),
                "mpls_latency_ms": lat_m if lat_m < 9000.0 else None,
                "inet_latency_ms": lat_i if lat_i < 9000.0 else None,
                "mpls_loss_pct": loss_m,
                "inet_loss_pct": loss_i,
                "mpls_jitter_ms": meta_m.get("jitter_ms", 0.0),
                "inet_jitter_ms": meta_i.get("jitter_ms", 0.0),
                "mpls_throughput_kbps": meta_m.get("throughput_kbps", 0.0),
                "inet_throughput_kbps": meta_i.get("throughput_kbps", 0.0)
            })
            if len(self.probe_history) > 60:
                self.probe_history = self.probe_history[-60:]

            # Self-Heal: Nếu tunnel bị thiếu interface GRE (do GNS3 boot sau app.py), tự động dựng lại
            now_ts = time.time()
            any_tunnel_down = any(
                isinstance(v, dict) and v.get("status") == "DOWN"
                for v in self.path_status.values()
            )
            if any_tunnel_down and (now_ts - self._last_heal_check >= 15.0):
                self._last_heal_check = now_ts
                try:
                    created = self.tunnel_mgr.ensure_missing_tunnels(self.sites)
                    if created:
                        self.restore_all_interfaces()
                        self.distribute_routes()
                        self._log_event("TUNNEL_HEALED", f"Tự động khôi phục các GRE Tunnel bị thiếu: {', '.join(created)}")
                except Exception as he:
                    log.debug(f"[Self-Heal] Warning: {he}")

            # 3. Đánh giá SLA, chuyển đường và luôn xuất JSON
            self.evaluate_and_steer()
            self._dump_status_to_json()

            time.sleep(PROBE_INTERVAL)

    def start(self):
        log.info("╔════════════════════════════════════════════════════╗")
        log.info("║     SD-WAN Controller v2.0 (Bidirectional)         ║")
        log.info("║     Ultra-Fast BFD & Dual-End Path Steering        ║")
        log.info("╚════════════════════════════════════════════════════╝")

        self.tunnel_mgr.setup_all_tunnels(self.sites)
        self.distribute_routes()

        thread = threading.Thread(target=self.monitor_loop, daemon=True)
        thread.start()

        try:
            while True:
                time.sleep(10)
        except KeyboardInterrupt:
            log.info("Dừng Controller.")


if __name__ == "__main__":
    config_path = os.path.join(BASE_DIR, "..", "configs", "sdwan_sites.yaml")
    controller = SDWANController(config_path)
    controller.start()
