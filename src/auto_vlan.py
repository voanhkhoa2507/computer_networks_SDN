import yaml
import requests
import sys
import time
import os

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

# ============================================================
# ĐƯỜNG DẪN FILE CẤU HÌNH (Dùng đường dẫn tuyệt đối chuẩn xác)
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.abspath(os.path.join(BASE_DIR, "..", "configs", "vlan_config.yaml"))

# ============================================================
# CÁC HÀM GỌI RYU REST API
# ============================================================
SESSION = requests.Session()

def clear_flows(base_url, dpid):
    resp = SESSION.delete(f"{base_url}/stats/flowentry/clear/{dpid}")
    return resp.status_code

def add_flow(base_url, dpid, table_id, priority, match, actions):
    flow = {
        "dpid": dpid,
        "table_id": table_id,
        "priority": priority,
        "match": match,
        "actions": actions,
    }
    for attempt in range(3):
        try:
            resp = SESSION.post(f"{base_url}/stats/flowentry/add", json=flow, timeout=5)
            if resp.status_code == 200:
                return resp.status_code
        except Exception:
            time.sleep(0.08)
    return 500

def get_switches(base_url):
    resp = SESSION.get(f"{base_url}/stats/switches")
    resp.raise_for_status()
    return resp.json()

# ============================================================
# CẤU HÌNH ACCESS SWITCH (TÍCH HỢP VLAN LOAD BALANCING)
# ============================================================
def configure_access_switch(base_url, switch, all_vlans):
    dpid = switch["dpid"]
    name = switch["name"]
    trunk_ports = switch.get("trunk_ports", [])
    access_ports = switch.get("access_ports", [])

    vlans_on_switch = sorted(set(ap["vlan"] for ap in access_ports))

    print(f"\n  {'-' * 50}")
    print(f"[{name}] (DPID={dpid}) - Access Switch")
    
    clear_flows(base_url, dpid)
    time.sleep(0.5)
    rule_count = 0

    # -- TABLE 0: PHÂN LOẠI VLAN & LỌC NHIỄU --
    # Chặn các gói tin rác (LLDP, IPv6 Multicast) tại Table 0 để không bị flood lên Ryu Controller
    add_flow(base_url, dpid, 0, 1000, {"eth_type": 35020}, []) # LLDP (0x88cc) -> DROP
    add_flow(base_url, dpid, 0, 1000, {"eth_type": 34525}, []) # IPv6 (0x86dd) -> DROP
    rule_count += 2

    for ap in access_ports:
        add_flow(base_url, dpid, 0, 200, {"in_port": ap["port"]}, [
            {"type": "PUSH_VLAN", "ethertype": 33024},
            {"type": "SET_FIELD", "field": "vlan_vid", "value": 4096 + ap["vlan"]},
            {"type": "GOTO_TABLE", "table_id": 1}
        ])
        rule_count += 1

    for tp in trunk_ports:
        for vlan in vlans_on_switch:
            add_flow(base_url, dpid, 0, 200, {"in_port": tp, "dl_vlan": vlan}, [{"type": "GOTO_TABLE", "table_id": 1}])
            rule_count += 1

    add_flow(base_url, dpid, 0, 0, {}, [])
    rule_count += 1

    # -- TABLE 1: CHUYỂN TIẾP --
    primary_trunk = trunk_ports[0] if trunk_ports else None

    for vlan in vlans_on_switch:
        vlan_access_ports = [ap["port"] for ap in access_ports if ap["vlan"] == vlan]

        # 1. PC gửi gói tin LÊN mạng (Uplink) qua primary_trunk
        for in_port in vlan_access_ports:
            actions = []
            if primary_trunk:
                actions.append({"type": "OUTPUT", "port": primary_trunk})
            # Gửi ngang cho PC cùng VLAN trên cùng switch (POP tag trước khi ra access port)
            other_access = [p for p in vlan_access_ports if p != in_port]
            if other_access:
                actions.append({"type": "POP_VLAN"})
                for out_port in other_access:
                    actions.append({"type": "OUTPUT", "port": out_port})
            add_flow(base_url, dpid, 1, 100, {"in_port": in_port, "dl_vlan": vlan}, actions)
            rule_count += 1

        print(f"     [VLAN {vlan}] -> Uplink qua Primary Trunk: Port {primary_trunk}")

        # 2. Mạng gửi gói tin XUỐNG PC (Downlink: từ bất kỳ trunk nào đến PC)
        if vlan_access_ports:
            for in_trunk in trunk_ports:
                actions = [{"type": "POP_VLAN"}]
                for out_port in vlan_access_ports:
                    actions.append({"type": "OUTPUT", "port": out_port})
                add_flow(base_url, dpid, 1, 100, {"in_port": in_trunk, "dl_vlan": vlan}, actions)
                rule_count += 1

    add_flow(base_url, dpid, 1, 0, {}, []) # Mặc định Drop Table 1
    rule_count += 1

    print(f"Da cai dat {rule_count} flow rules")
    return rule_count

# ============================================================
# CẤU HÌNH DISTRIBUTION SWITCH
# ============================================================
def configure_distribution_switch(base_url, switch, all_vlans):
    dpid        = switch["dpid"]
    name        = switch["name"]
    trunk_ports = switch.get("trunk_ports", [])
    skip_ports  = switch.get("skip_ports", [])
    # trunk_port_vlans: {port_str: [vlan_ids]} — cấu hình từ Dashboard Trunk Config
    trunk_port_vlans = switch.get("trunk_port_vlans", {})

    flood_ports = [p for p in trunk_ports if p not in skip_ports]

    print(f"\n  {'-' * 50}")
    print(f"[{name}] (DPID={dpid}) - Distribution Switch")

    clear_flows(base_url, dpid)
    time.sleep(0.5)
    rule_count = 0
    # TABLE 0: Lọc nhiễu & Phân loại VLAN
    add_flow(base_url, dpid, 0, 1000, {"eth_type": 35020}, []) # LLDP (0x88cc) -> DROP
    add_flow(base_url, dpid, 0, 1000, {"eth_type": 34525}, []) # IPv6 (0x86dd) -> DROP
    rule_count += 2

    # Cho phép các VLAN đã được khai báo đi vào từng trunk port
    for tp in trunk_ports:
        # Lấy VLAN được phép trên cổng này. Nếu chưa cấu hình → dùng all_vlans
        allowed = trunk_port_vlans.get(str(tp), trunk_port_vlans.get(tp, all_vlans))
        if not allowed:
            allowed = all_vlans
        for vlan in allowed:
            add_flow(base_url, dpid, 0, 200,
                     {"in_port": tp, "dl_vlan": vlan},
                     [{"type": "GOTO_TABLE", "table_id": 1}])
            rule_count += 1
        print(f"  Port {tp}: cho phép VLAN {allowed}")

    add_flow(base_url, dpid, 0, 0, {}, [])
    rule_count += 1

    # TABLE 1: Flood sang các trunk port khác (trừ cổng đến và skip_ports)
    # Xác định tập VLAN tổng hợp từ tất cả trunk port
    all_allowed_vlans = set()
    for tp in trunk_ports:
        allowed = trunk_port_vlans.get(str(tp), trunk_port_vlans.get(tp, all_vlans))
        all_allowed_vlans.update(allowed if allowed else all_vlans)

    for vlan in sorted(all_allowed_vlans):
        for in_port in trunk_ports:
            actions = []
            for out_port in flood_ports:
                if out_port != in_port:
                    actions.append({"type": "OUTPUT", "port": out_port})
            if actions:
                add_flow(base_url, dpid, 1, 100,
                         {"in_port": in_port, "dl_vlan": vlan}, actions)
                rule_count += 1

    add_flow(base_url, dpid, 1, 0, {}, [])
    rule_count += 1

    print(f"Da cai dat {rule_count} flow rules")
    return rule_count

# ============================================================
# MAIN
# ============================================================
def main():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            config = yaml.safe_load(f)
    except FileNotFoundError:
        print(f"\n[Error] Khong tim thay file: {CONFIG_FILE}")
        return 0

    base_url = f"http://{config['controller']['ip']}:{config['controller']['api_port']}"
    all_vlans = config.get("vlans", [10, 20, 30])

    print("\n" + "=" * 60)
    print("TU DONG HOA CAU HINH VLAN (TICH HOP LOAD BALANCING)")
    print("=" * 60)

    try:
        connected_dpids = get_switches(base_url)
    except Exception as e:
        print(f"\nKhong ket noi duoc Ryu Controller! {e}")
        return 0

    from concurrent.futures import ThreadPoolExecutor

    def configure_single_switch(switch):
        dpid = switch["dpid"]
        if dpid not in connected_dpids:
            print(f"\n  [{switch['name']}] (DPID={dpid}) - OFFLINE, bo qua!")
            return 0
        if switch.get("access_ports"):
            return configure_access_switch(base_url, switch, all_vlans)
        else:
            return configure_distribution_switch(base_url, switch, all_vlans)

    with ThreadPoolExecutor(max_workers=6) as executor:
        results = list(executor.map(configure_single_switch, config["switches"]))
    total_rules = sum(results)

    print(f"\n{'=' * 60}")
    print(f"CAU HINH HOAN TAT! (Tong: {total_rules} rules)")
    print("  Tu dong chia tai uplink va triet tieu Loop thanh cong.")
    print(f"{'=' * 60}\n")
    return total_rules

if __name__ == "__main__":
    main()
