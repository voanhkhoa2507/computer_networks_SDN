import os
import sys
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
import yaml
import json
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIGS_DIR = os.path.join(BASE_DIR, "..", "configs")
sys.path.append(BASE_DIR)

VLAN_CONFIG_PATH = os.path.join(CONFIGS_DIR, "vlan_config.yaml")
SDWAN_SITES_PATH = os.path.join(CONFIGS_DIR, "sdwan_sites.yaml")
SECURITY_POLICIES_PATH = os.path.join(CONFIGS_DIR, "security_policies.yaml")
VLAN_META_PATH = os.path.join(CONFIGS_DIR, "vlan_meta.yaml")

# 1. CLEAN VLAN_CONFIG
vlan_config = {
    "controller": {
        "api_port": 8080,
        "ip": "100.70.40.15"
    },
    "switches": [
        {
            "dpid": 1,
            "name": "OVS-Dist-1",
            "access_ports": [],
            "skip_ports": [3],
            "trunk_ports": [1, 2, 3, 4, 5, 6],
            "trunk_port_vlans": {
                "1": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "2": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "3": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "4": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "5": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "6": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]
            }
        },
        {
            "dpid": 2,
            "name": "OVS-Dist-2",
            "access_ports": [],
            "skip_ports": [3],
            "trunk_ports": [1, 2, 3, 4, 5, 6],
            "trunk_port_vlans": {
                "1": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "2": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "3": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "4": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "5": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100],
                "6": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]
            }
        },
        {
            "dpid": 3,
            "name": "OVS-A1 (Phòng IT — VLAN 10)",
            "trunk_ports": [1, 2],
            "access_ports": [
                {"port": 3, "vlan": 10, "desc": "PC-VLAN10-IT"},
                {"port": 4, "vlan": 10, "desc": "PC-VLAN10-IT-2"},
                {"port": 6, "vlan": 40, "desc": "Auto-detected (eth5)"},
                {"port": 7, "vlan": 80, "desc": "Auto-detected (eth6)"}
            ]
        },
        {
            "dpid": 4,
            "name": "OVS-A2 (Phòng HR — VLAN 20)",
            "trunk_ports": [1, 2],
            "access_ports": [
                {"port": 3, "vlan": 20, "desc": "PC-VLAN20-HR"},
                {"port": 4, "vlan": 20, "desc": "PC-VLAN20-HR-2"},
                {"port": 6, "vlan": 50, "desc": "Auto-detected (eth5)"},
                {"port": 7, "vlan": 60, "desc": "Auto-detected (eth6)"},
                {"port": 8, "vlan": 90, "desc": "Auto-detected (eth7)"}
            ]
        },
        {
            "dpid": 5,
            "name": "OVS-A3 (Server Farm — VLAN 30)",
            "trunk_ports": [1, 2],
            "access_ports": [
                {"port": 3, "vlan": 30, "desc": "SERVER-VLAN30"},
                {"port": 4, "vlan": 30, "desc": "SRV-VLAN30-2"},
                {"port": 6, "vlan": 70, "desc": "Auto-detected (eth5)"},
                {"port": 7, "vlan": 80, "desc": "Auto-detected (eth6)"}
            ]
        },
        {
            "dpid": 6,
            "name": "OVS-A4 (Edge Branch)",
            "trunk_ports": [1],
            "access_ports": [
                {"port": 2, "vlan": 10, "desc": "PC-VLAN10-Branch"},
                {"port": 3, "vlan": 20, "desc": "PC-VLAN20-Branch"},
                {"port": 4, "vlan": 30, "desc": "PC-VLAN30-Branch"}
            ]
        }
    ],
    "vlans": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]
}

# 2. CLEAN SDWAN_SITES
sdwan_sites = {
    "sites": {
        "hq": {
            "name": "Trụ sở chính (HQ)",
            "edges": [
                {
                    "edge_id": "hq-edge-1",
                    "mgmt_ip": "172.16.1.144",
                    "transports": [
                        {"color": "mpls", "gateway": "172.30.1.1", "wan_ip": "172.30.1.2"}
                    ],
                    "tunnels": [
                        {
                            "color": "mpls",
                            "local_wan_ip": "172.30.1.2",
                            "name": "tun-mpls",
                            "overlay_ip": "10.100.1.1/30",
                            "remote_wan_ip": "172.30.2.2"
                        }
                    ]
                },
                {
                    "edge_id": "hq-edge-2",
                    "mgmt_ip": "172.16.1.146",
                    "transports": [
                        {"color": "public-internet", "gateway": "192.168.1.1", "wan_ip": "192.168.1.2"}
                    ],
                    "tunnels": [
                        {
                            "color": "public-internet",
                            "local_wan_ip": "192.168.1.2",
                            "name": "tun-inet",
                            "overlay_ip": "10.100.2.1/30",
                            "remote_wan_ip": "192.168.2.2"
                        }
                    ]
                }
            ],
            "lan_subnets": [
                {"name": "IT", "prefix": "10.0.10.0/24", "priority": "normal", "vlan": 10},
                {"name": "HR", "prefix": "10.0.20.0/24", "priority": "normal", "vlan": 20},
                {"name": "Server Farm", "prefix": "10.0.30.0/24", "priority": "high", "vlan": 30},
                {"name": "Ban Giam Doc", "prefix": "10.0.40.0/24", "priority": "high", "vlan": 40},
                {"name": "Ke Toan", "prefix": "10.0.50.0/24", "priority": "normal", "vlan": 50},
                {"name": "Kinh Doanh", "prefix": "10.0.60.0/24", "priority": "normal", "vlan": 60},
                {"name": "Camera CCTV", "prefix": "10.0.70.0/24", "priority": "low", "vlan": 70},
                {
                    "name": "VoIP",
                    "prefix": "10.0.80.0/24",
                    "priority": "critical",
                    "max_latency_ms": 20.0,
                    "max_loss_pct": 1.0,
                    "violation_limit": 2,
                    "vlan": 80
                },
                {"name": "WiFi Noi Bo", "prefix": "10.0.90.0/24", "priority": "low", "vlan": 90},
                {"name": "Guest WiFi", "prefix": "10.0.100.0/24", "priority": "low", "vlan": 100}
            ]
        },
        "branch": {
            "name": "Chi nhánh (Branch)",
            "edges": [
                {
                    "edge_id": "br-edge",
                    "mgmt_ip": "172.16.1.145",
                    "transports": [
                        {"color": "mpls", "gateway": "172.30.2.1", "wan_ip": "172.30.2.2"},
                        {"color": "public-internet", "gateway": "192.168.2.1", "wan_ip": "192.168.2.2"}
                    ],
                    "tunnels": [
                        {
                            "color": "mpls",
                            "local_wan_ip": "172.30.2.2",
                            "name": "tun-mpls",
                            "overlay_ip": "10.100.1.2/30",
                            "remote_wan_ip": "172.30.1.2"
                        },
                        {
                            "color": "public-internet",
                            "local_wan_ip": "192.168.2.2",
                            "name": "tun-inet",
                            "overlay_ip": "10.100.2.2/30",
                            "remote_wan_ip": "192.168.1.2"
                        }
                    ]
                }
            ],
            "lan_subnets": [
                {"name": "IT Branch", "prefix": "10.1.10.0/24", "priority": "normal", "vlan": 10},
                {"name": "HR Branch", "prefix": "10.1.20.0/24", "priority": "normal", "vlan": 20},
                {"name": "Server Branch", "prefix": "10.1.30.0/24", "priority": "high", "vlan": 30},
                {
                    "name": "VoIP Branch",
                    "prefix": "10.1.80.0/24",
                    "priority": "critical",
                    "max_latency_ms": 55.0,
                    "max_loss_pct": 1.5,
                    "violation_limit": 2,
                    "vlan": 80
                }
            ]
        }
    }
}

# 3. CLEAN SECURITY_POLICIES
std_vlans = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]
hq_matrix = {}
for v1 in std_vlans:
    hq_matrix[v1] = {}
    for v2 in std_vlans:
        if v1 == v2:
            hq_matrix[v1][v2] = "allow"
        elif v1 in [10, 80, 90] and v2 in [10, 80, 90]:
            hq_matrix[v1][v2] = "allow"
        elif v1 == 10 and v2 in [20, 30]:
            hq_matrix[v1][v2] = "allow"
        elif v1 == 20 and v2 == 30:
            hq_matrix[v1][v2] = "allow"
        else:
            hq_matrix[v1][v2] = "deny"

br_vlans = [10, 20, 30, 80]
br_matrix = {}
for v1 in br_vlans:
    br_matrix[v1] = {}
    for v2 in br_vlans:
        if v1 == v2:
            br_matrix[v1][v2] = "allow"
        elif v1 == 10:
            br_matrix[v1][v2] = "allow"
        else:
            br_matrix[v1][v2] = "deny"

security_policies = {
    "vlans": std_vlans,
    "matrix": hq_matrix,
    "deployed_matrix": hq_matrix,
    "sites": {
        "hq": {
            "name": "Trụ sở chính (HQ)",
            "vlans": std_vlans,
            "matrix": hq_matrix,
            "deployed_matrix": hq_matrix
        },
        "branch": {
            "name": "Chi nhánh (Branch)",
            "vlans": br_vlans,
            "matrix": br_matrix,
            "deployed_matrix": br_matrix
        }
    }
}

# 4. CLEAN VLAN_META
vlan_meta = {
    10: {"color": "#3b82f6", "gateway": "10.0.10.254", "icon": "fa-laptop-code", "name": "Phòng IT", "priority": "normal", "site": "hq", "subnet": "10.0.10.0/24"},
    20: {"color": "#10b981", "gateway": "10.0.20.254", "icon": "fa-users", "name": "Phòng HR", "priority": "normal", "site": "hq", "subnet": "10.0.20.0/24"},
    30: {"color": "#8b5cf6", "gateway": "10.0.30.254", "icon": "fa-server", "name": "Server Farm", "priority": "high", "site": "hq", "subnet": "10.0.30.0/24"},
    40: {"color": "#f59e0b", "gateway": "10.0.40.254", "icon": "fa-user-tie", "name": "Ban Giám Đốc", "priority": "high", "site": "hq", "subnet": "10.0.40.0/24"},
    50: {"color": "#059669", "gateway": "10.0.50.254", "icon": "fa-calculator", "name": "Kế Toán", "priority": "normal", "site": "hq", "subnet": "10.0.50.0/24"},
    60: {"color": "#ea580c", "gateway": "10.0.60.254", "icon": "fa-chart-line", "name": "Kinh Doanh", "priority": "normal", "site": "hq", "subnet": "10.0.60.0/24"},
    70: {"color": "#dc2626", "gateway": "10.0.70.254", "icon": "fa-video", "name": "Camera CCTV", "priority": "low", "site": "hq", "subnet": "10.0.70.0/24"},
    80: {"color": "#06b6d4", "gateway": "10.0.80.254", "icon": "fa-phone", "name": "VoIP", "priority": "critical", "site": "hq", "subnet": "10.0.80.0/24"},
    90: {"color": "#6366f1", "gateway": "10.0.90.254", "icon": "fa-wifi", "name": "WiFi Nội Bộ", "priority": "low", "site": "hq", "subnet": "10.0.90.0/24"},
    100: {"color": "#64748b", "gateway": "10.0.100.254", "icon": "fa-wifi", "name": "Guest WiFi", "priority": "low", "site": "hq", "subnet": "10.0.100.0/24"},
    "branch_10": {"color": "#3b82f6", "gateway": "10.1.10.254", "icon": "fa-laptop-code", "name": "IT Branch", "priority": "normal", "site": "branch", "subnet": "10.1.10.0/24"},
    "branch_20": {"color": "#10b981", "gateway": "10.1.20.254", "icon": "fa-users", "name": "HR Branch", "priority": "normal", "site": "branch", "subnet": "10.1.20.0/24"},
    "branch_30": {"color": "#8b5cf6", "gateway": "10.1.30.254", "icon": "fa-server", "name": "Server Branch", "priority": "high", "site": "branch", "subnet": "10.1.30.0/24"},
    "branch_80": {"color": "#06b6d4", "gateway": "10.1.80.254", "icon": "fa-phone", "name": "VoIP Branch", "priority": "critical", "site": "branch", "subnet": "10.1.80.0/24"}
}

def save_configs():
    print("[*] Ghi file cau hinh chuan:")
    with open(VLAN_CONFIG_PATH, "w", encoding="utf-8") as f:
        yaml.dump(vlan_config, f, allow_unicode=True, default_flow_style=False)
    print("  [+] Da khoi phuc configs/vlan_config.yaml")

    with open(SDWAN_SITES_PATH, "w", encoding="utf-8") as f:
        yaml.dump(sdwan_sites, f, allow_unicode=True, default_flow_style=False)
    print("  [+] Da khoi phuc configs/sdwan_sites.yaml")

    with open(SECURITY_POLICIES_PATH, "w", encoding="utf-8") as f:
        yaml.dump(security_policies, f, allow_unicode=True, default_flow_style=False)
    print("  [+] Da khoi phuc configs/security_policies.yaml")

    with open(VLAN_META_PATH, "w", encoding="utf-8") as f:
        yaml.dump(vlan_meta, f, allow_unicode=True, default_flow_style=False)
    print("  [+] Da khoi phuc configs/vlan_meta.yaml")

def deploy_and_sync():
    print("\n[*] Trien khai L2 Flow Rules va ACL xuong Ryu Controller...")
    import auto_vlan
    rules = auto_vlan.main()
    print(f"  [+] Tong so L2 Flow Rules duoc tao: {rules}")

    print("\n[*] Dong bo Sub-interfaces va OSPF xuong tat ca Edge Routers...")
    from sdwan.vlan_router_sync import sync_all_vlans_to_routers
    sync_all_vlans_to_routers(vlan_config["vlans"])
    print("  [+] Hoan tat dong bo sub-interfaces tren HQ-Edge-1 va BR-Edge!")

    print("\n[*] Khoi phuc va phan phoi SD-WAN Overlay Routes...")
    from controller import SDWANController
    c = SDWANController(SDWAN_SITES_PATH)
    c.restore_all_interfaces()
    c.distribute_routes()
    c._dump_status_to_json()
    print("  [+] Hoan tat phan phoi Overlay Routes!")

if __name__ == "__main__":
    save_configs()
    deploy_and_sync()
    print("\n=======================================================")
    print("  HỆ THỐNG ĐÃ ĐƯỢC PHỤC HỒI NGUYÊN VẸN VỀ TRẠNG THÁI CHUẨN!")
    print("=======================================================")
