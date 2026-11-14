"""
SD-WAN Python Controller (Mô phỏng Cisco Catalyst SD-WAN vSmart)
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

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

from sdwan.route_distributor import RouteDistributor
from sdwan.tunnel_manager import TunnelManager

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

PROBE_INTERVAL = 3              # Chu kỳ đo đạc nhanh (3 giây)
WARM_UP_DELAY = 5               # Chờ khởi tạo
TELNET_TIMEOUT = 5


class SDWANController:
    def __init__(self, config_path):
        self.config_path = config_path
        self.sites = {}
        self.path_status = {}            # {tunnel_name: {"latency_ms": float, "loss_pct": float, "status": "UP"|"DOWN"}}
        self.subnet_current_tunnel = {}  # {(edge_id, prefix): current_tunnel_name}
        self.violation_counts = {}       # {(edge_id, prefix): int}
        self.recovery_counts = {}        # {(edge_id, prefix): int}
        self.event_log = []              # Danh sách sự kiện chuyển đường để hiển thị Web
        self.distributor = RouteDistributor()
        self.tunnel_mgr = TunnelManager()
        self._load_config()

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
            data = yaml.safe_load(f)
        self.sites = data.get('sites', {})
        log.info(f"Đã tải cấu hình Site Registry ({len(self.sites)} sites)")

        for site_id, site in self.sites.items():
            for edge in site['edges']:
                for tunnel in edge.get('tunnels', []):
                    self.path_status[tunnel['name']] = {
                        "name": tunnel['name'],
                        "color": tunnel.get('color', 'unknown'),
                        "latency_ms": 0.0,
                        "loss_pct": 0.0,
                        "status": "UP"
                    }
        self._dump_status_to_json()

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
                    "status": "PRIMARY" if current_tun == 'tun-mpls' else "BACKUP"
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
                        "status": "PRIMARY" if current_tun == 'tun-mpls' else "BACKUP"
                    })

            data = {
                "last_update": time.strftime("%Y-%m-%d %H:%M:%S"),
                "tunnels": self.path_status,
                "subnets": subnets_info,
                "events": self.event_log[:20]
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
        Khôi phục toàn bộ sub-interfaces cho các VLAN trên Edge Routers (HQ và Branch)
        để không bị mất cấu hình khi reboot GNS3!
        """
        log.info("Khôi phục toàn bộ Sub-interface VLAN trên các Router...")
        # 1. HQ-Edge-1 (172.16.1.144)
        hq_subnets = self.sites.get('hq', {}).get('lan_subnets', [])
        try:
            tn = telnetlib.Telnet("172.16.1.144", 23, timeout=TELNET_TIMEOUT)
            tn.write(b"\r\n")
            time.sleep(0.3)
            # Xóa default route thừa do DHCP trên eth0
            tn.write(b"ip route del default dev eth0 2>/dev/null\r\n")
            for sub in hq_subnets:
                vid = sub.get('vlan')
                if vid:
                    gw = f"10.0.{vid}.254/24"
                    cmd = f"ip link add link eth3 name eth3.{vid} type vlan id {vid} 2>/dev/null; ip addr add {gw} dev eth3.{vid} 2>/dev/null; ip link set eth3.{vid} up\r\n"
                    tn.write(cmd.encode('ascii'))
            time.sleep(0.5)
            tn.close()
            log.info("  [+] Đã khôi phục VLAN sub-interfaces trên HQ-Edge-1")
        except Exception as e:
            log.warning(f"  [-] Lỗi khôi phục HQ-Edge-1: {e}")

        # 2. BR-Edge (172.16.1.145)
        branch_subnets = self.sites.get('branch', {}).get('lan_subnets', [])
        try:
            tn = telnetlib.Telnet("172.16.1.145", 23, timeout=TELNET_TIMEOUT)
            tn.write(b"\r\n")
            time.sleep(0.3)
            tn.write(b"ip route del default dev eth0 2>/dev/null\r\n")
            for sub in branch_subnets:
                vid = sub.get('vlan')
                if vid:
                    gw = f"10.1.{vid}.254/24"
                    cmd = f"ip link add link eth3 name eth3.{vid} type vlan id {vid} 2>/dev/null; ip addr add {gw} dev eth3.{vid} 2>/dev/null; ip link set eth3.{vid} up\r\n"
                    tn.write(cmd.encode('ascii'))
            time.sleep(0.5)
            tn.close()
            log.info("  [+] Đã khôi phục VLAN sub-interfaces trên BR-Edge")
        except Exception as e:
            log.warning(f"  [-] Lỗi khôi phục BR-Edge: {e}")

    def distribute_routes(self):
        log.info("=" * 60)
        log.info("BẮT ĐẦU PHÂN PHỐI ROUTE OVERLAY BAN ĐẦU (Active/Backup)")
        log.info("=" * 60)

        # Tự động khôi phục interfaces nếu GNS3 vừa khởi động lại
        self.restore_all_interfaces()

        # 1. Phân phối route từ HQ sang Branch (BR-Edge trỏ sang tun-mpls 10.100.1.1)
        hq_subnets = self.sites.get('hq', {}).get('lan_subnets', [])
        br_ops = [('add', s['prefix'], '10.100.1.1') for s in hq_subnets]
        self.distributor.batch_update_routes("172.16.1.145", br_ops)
        for s in hq_subnets:
            self.subnet_current_tunnel[('br-edge', s['prefix'])] = 'tun-mpls'
            self.violation_counts[('br-edge', s['prefix'])] = 0
            self.recovery_counts[('br-edge', s['prefix'])] = 0

        # 2. Phân phối route từ Branch sang HQ (HQ-Edge-1 trỏ sang tun-mpls 10.100.1.2)
        # và HQ-Edge-2 trỏ sang tun-inet 10.100.2.2
        branch_subnets = self.sites.get('branch', {}).get('lan_subnets', [])
        hq1_ops = [('add', s['prefix'], '10.100.1.2') for s in branch_subnets]
        self.distributor.batch_update_routes("172.16.1.144", hq1_ops)

        hq2_ops = [('add', s['prefix'], '10.100.2.2') for s in branch_subnets]
        self.distributor.batch_update_routes("172.16.1.146", hq2_ops)

        for s in branch_subnets:
            self.subnet_current_tunnel[('hq-edge-1', s['prefix'])] = 'tun-mpls'
            self.violation_counts[('hq-edge-1', s['prefix'])] = 0
            self.recovery_counts[('hq-edge-1', s['prefix'])] = 0

        self._log_event("INITIAL_ROUTE", "Đã phân phối toàn bộ Overlay Route qua Primary Tunnel (Active/Backup)")

    # ─────────────────────────────────────────────
    # 4. GIÁM SÁT ĐƯỜNG TRUYỀN TỐC ĐỘ CAO (BFD Simulation)
    # ─────────────────────────────────────────────
    def _probe_path_fast(self, tunnel_name, overlay_ip, local_edge_ip):
        """Đo đạc trễ và mất gói với 4 gói ping, timeout 1s"""
        try:
            tn = telnetlib.Telnet(local_edge_ip, 23, timeout=TELNET_TIMEOUT)
            tn.write(b"\r\n")
            time.sleep(0.2)
            tn.read_very_eager()

            # Gửi 4 gói ping với timeout 1 giây
            tn.write(f"ping -c 4 -W 1 {overlay_ip}\r\n".encode('ascii'))

            # Đọc động ngay khi ping kết thúc
            raw = b""
            for _ in range(16):
                time.sleep(0.25)
                chunk = tn.read_very_eager()
                if chunk:
                    raw += chunk
                    if b"---" in raw and b"# " in raw:
                        break

            tn.close()
            output = raw.decode('utf-8', errors='ignore')

            latency = 9999.0
            loss = 100.0

            for line in output.split('\n'):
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
                        stats_part = line.split('=')[1].strip()
                        latency = float(stats_part.split('/')[1])
                    except:
                        pass

            return latency, loss
        except Exception as e:
            log.warning(f"  [BFD Probe] Khong the Telnet vao Router {local_edge_ip}: {e}")
            return 9999.0, 100.0

    # ─────────────────────────────────────────────
    # 5. CHUYỂN ĐƯỜNG HAI CHIỀU THEO TỪNG VLAN (Bidirectional SLA Failover)
    # ─────────────────────────────────────────────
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

        hq_names = ", ".join([s.get('name', s['prefix']) for s in subnets_to_restore])
        br_names = ", ".join([s.get('name', s['prefix']) for s in target_branch]) if target_branch else "Giữ nguyên"
        self._log_event("RECOVERY", f"SLA Restored: BR hồi phục [{hq_names}] & HQ1 hồi phục [{br_names}] về MPLS PRIMARY")

    # ─────────────────────────────────────────────
    # 6. ĐÁNH GIÁ SLA & ĐIỀU PHỐI TUYẾN
    # ─────────────────────────────────────────────
    def evaluate_and_steer(self):
        p_stat = self.path_status.get('tun-mpls', {})
        b_stat = self.path_status.get('tun-inet', {})

        p_lat = p_stat.get('latency_ms', 9999.0)
        p_loss = p_stat.get('loss_pct', 100.0)

        b_lat = b_stat.get('latency_ms', 9999.0)
        b_loss = b_stat.get('loss_pct', 100.0)

        # Kiểm tra nếu đường Backup còn sống
        backup_is_alive = (b_loss < 100.0 and b_lat < 9999.0)
        if not backup_is_alive:
            return

        is_link_down = (p_loss >= 100.0 or p_lat >= 9999.0)

        hq_subnets = self.sites.get('hq', {}).get('lan_subnets', [])
        subnets_to_switch = []
        subnets_to_restore = []

        for sub in hq_subnets:
            prefix = sub['prefix']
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
            key = ('br-edge', prefix)
            current = self.subnet_current_tunnel.get(key, 'tun-mpls')

            # Nếu đang ở PRIMARY (tun-mpls)
            if current == 'tun-mpls':
                if is_link_down:
                    # ĐỨT ĐƯỜNG VẬT LÝ -> CHUYỂN NGAY LẬP TỨC KHÔNG CHỜ!
                    subnets_to_switch.append(sub)
                else:
                    # Suy giảm chất lượng SLA (trễ hoặc mất gói)
                    violated = (p_lat > sla['max_latency_ms'] or p_loss > sla['max_loss_pct'])
                    if violated:
                        self.violation_counts[key] = self.violation_counts.get(key, 0) + 1
                        if self.violation_counts[key] >= sla['violation_limit']:
                            subnets_to_switch.append(sub)
                    else:
                        self.violation_counts[key] = 0

            # Nếu đang ở BACKUP (tun-inet)
            elif current == 'tun-inet':
                # Chỉ khôi phục khi MPLS đã hồi phục hoàn toàn và đạt SLA
                mpls_ok = (not is_link_down and p_lat <= sla['max_latency_ms'] and p_loss <= sla['max_loss_pct'])
                if mpls_ok:
                    self.recovery_counts[key] = self.recovery_counts.get(key, 0) + 1
                    if self.recovery_counts[key] >= 2:  # 2 chu kỳ ổn định
                        subnets_to_restore.append(sub)
                else:
                    self.recovery_counts[key] = 0

        if subnets_to_switch:
            self._trigger_bidirectional_failover(subnets_to_switch, is_link_down=is_link_down)

        if subnets_to_restore:
            self._trigger_bidirectional_recovery(subnets_to_restore, is_link_down=is_link_down)

        self._dump_status_to_json()

    # ─────────────────────────────────────────────
    # 7. VÒNG LẶP CHÍNH
    # ─────────────────────────────────────────────
    def monitor_loop(self):
        log.info("BẮT ĐẦU VÒNG LẶP GIÁM SÁT TỐC ĐỘ CAO (BFD Simulation)...")
        while True:
            # 1. Probe tun-mpls
            lat_m, loss_m = self._probe_path_fast('tun-mpls', '10.100.1.1', '172.16.1.145')
            self.path_status['tun-mpls'] = {
                "name": "tun-mpls",
                "color": "mpls",
                "latency_ms": lat_m,
                "loss_pct": loss_m,
                "status": "UP" if (lat_m < 9999.0 and loss_m < 100.0) else "DOWN"
            }

            # 2. Probe tun-inet
            lat_i, loss_i = self._probe_path_fast('tun-inet', '10.100.2.1', '172.16.1.145')
            self.path_status['tun-inet'] = {
                "name": "tun-inet",
                "color": "public-internet",
                "latency_ms": lat_i,
                "loss_pct": loss_i,
                "status": "UP" if (lat_i < 9999.0 and loss_i < 100.0) else "DOWN"
            }

            st_m = self.path_status['tun-mpls']['status']
            st_i = self.path_status['tun-inet']['status']
            log.info(f"[BFD Probe] tun-mpls: {st_m} ({lat_m:.1f}ms, {loss_m:.0f}%) | tun-inet: {st_i} ({lat_i:.1f}ms, {loss_i:.0f}%)")

            # 3. Đánh giá SLA và chuyển đường
            self.evaluate_and_steer()

            time.sleep(PROBE_INTERVAL)

    def start(self):
        log.info("╔════════════════════════════════════════════════════╗")
        log.info("║     SD-WAN Controller v2.0 (Bidirectional vSmart)  ║")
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
