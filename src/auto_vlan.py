import yaml
import requests
import sys
import time

# ============================================================
# ĐƯỜNG DẪN FILE CẤU HÌNH
# ============================================================
CONFIG_FILE = "../configs/vlan_config.yaml"

# ============================================================
# CÁC HÀM GỌI RYU REST API
# ============================================================
def clear_flows(base_url, dpid):
    resp = requests.delete(f"{base_url}/stats/flowentry/clear/{dpid}")
    return resp.status_code

def add_flow(base_url, dpid, table_id, priority, match, actions):
    flow = {
        "dpid": dpid,
        "table_id": table_id,
        "priority": priority,
        "match": match,
        "actions": actions,
    }
    resp = requests.post(f"{base_url}/stats/flowentry/add", json=flow)
    if resp.status_code != 200:
        print(f"Lỗi thêm flow: {resp.status_code} — {resp.text}")
    return resp.status_code

def get_switches(base_url):
    resp = requests.get(f"{base_url}/stats/switches")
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

    print(f"\n  {'─' * 50}")
    print(f"{name} (DPID={dpid}) — Access Switch")
    
    clear_flows(base_url, dpid)
    time.sleep(0.5)
    rule_count = 0

    # ── TABLE 0: PHÂN LOẠI VLAN ──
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

    # ── TABLE 1: CHUYỂN TIẾP & LOAD BALANCING & CHỐNG LOOP ──
    for vlan in vlans_on_switch:
        # Tính toán đường Uplink Active cho VLAN này (PVST Load Balancing)
        vlan_idx = all_vlans.index(vlan)
        active_trunk = trunk_ports[vlan_idx % len(trunk_ports)] if trunk_ports else None
        
        print(f"     [VLAN {vlan}] -> Gắn luồng qua Active Uplink: Port {active_trunk}")
        
        vlan_access_ports = [ap["port"] for ap in access_ports if ap["vlan"] == vlan]

        # 1. PC gửi gói tin LÊN mạng (Uplink)
        for in_port in vlan_access_ports:
            actions = []
            if active_trunk:
                actions.append({"type": "OUTPUT", "port": active_trunk}) # Gửi lên Dist (Giữ Tag)
            
            other_access = [p for p in vlan_access_ports if p != in_port]
            if other_access:
                actions.append({"type": "POP_VLAN"}) # Gỡ Tag
                for out_port in other_access:
                    actions.append({"type": "OUTPUT", "port": out_port}) # Gửi ngang cho PC cùng VLAN
                    
            add_flow(base_url, dpid, 1, 100, {"in_port": in_port, "dl_vlan": vlan}, actions)
            rule_count += 1

        # 2. Mạng gửi gói tin XUỐNG PC (Downlink)
        if active_trunk and vlan_access_ports:
            actions = [{"type": "POP_VLAN"}]
            for out_port in vlan_access_ports:
                actions.append({"type": "OUTPUT", "port": out_port})
            add_flow(base_url, dpid, 1, 100, {"in_port": active_trunk, "dl_vlan": vlan}, actions)
            rule_count += 1
            
        # Gói tin đến từ Standby Trunk sẽ không có rule -> Rơi vào Priority 0 (DROP) -> Hết Loop!

    add_flow(base_url, dpid, 1, 0, {}, []) # Mặc định Drop Table 1
    rule_count += 1

    print(f"Đã cài đặt {rule_count} flow rules")
    return rule_count

# ============================================================
# CẤU HÌNH DISTRIBUTION SWITCH
# ============================================================
def configure_distribution_switch(base_url, switch, all_vlans):
    dpid = switch["dpid"]
    name = switch["name"]
    trunk_ports = switch.get("trunk_ports", [])
    skip_ports = switch.get("skip_ports", [])

    flood_ports = [p for p in trunk_ports if p not in skip_ports]

    print(f"\n  {'─' * 50}")
    print(f"{name} (DPID={dpid}) — Distribution Switch")
    
    clear_flows(base_url, dpid)
    time.sleep(0.5)
    rule_count = 0

    for tp in trunk_ports:
        for vlan in all_vlans:
            add_flow(base_url, dpid, 0, 200, {"in_port": tp, "dl_vlan": vlan}, [{"type": "GOTO_TABLE", "table_id": 1}])
            rule_count += 1

    add_flow(base_url, dpid, 0, 0, {}, [])
    rule_count += 1

    for vlan in all_vlans:
        for in_port in trunk_ports:
            actions = []
            for out_port in flood_ports:
                if out_port != in_port:
                    actions.append({"type": "OUTPUT", "port": out_port})

            if actions:
                add_flow(base_url, dpid, 1, 100, {"in_port": in_port, "dl_vlan": vlan}, actions)
                rule_count += 1

    add_flow(base_url, dpid, 1, 0, {}, [])
    rule_count += 1

    print(f"Đã cài đặt {rule_count} flow rules")
    return rule_count

# ============================================================
# MAIN
# ============================================================
def main():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            config = yaml.safe_load(f)
    except FileNotFoundError:
        print(f"\nKhông tìm thấy file: {CONFIG_FILE}")
        sys.exit(1)

    base_url = f"http://{config['controller']['ip']}:{config['controller']['api_port']}"
    all_vlans = config.get("vlans", [10, 20, 30])

    print("\n" + "=" * 60)
    print("TỰ ĐỘNG HÓA CẤU HÌNH VLAN (TÍCH HỢP LOAD BALANCING)")
    print("=" * 60)

    try:
        connected_dpids = get_switches(base_url)
    except Exception as e:
        print(f"\nKhông kết nối được Ryu Controller! {e}")
        sys.exit(1)

    total_rules = 0
    for switch in config["switches"]:
        dpid = switch["dpid"]
        if dpid not in connected_dpids:
            print(f"\n {switch['name']} (DPID={dpid}) — OFFLINE, bỏ qua!")
            continue

        if switch.get("access_ports"):
            rules = configure_access_switch(base_url, switch, all_vlans)
        else:
            rules = configure_distribution_switch(base_url, switch, all_vlans)
        total_rules += rules

    print(f"\n{'=' * 60}")
    print(f"CẤU HÌNH HOÀN TẤT! (Tổng: {total_rules} rules)")
    print(f"  Tự động chia tải uplink và triệt tiêu Loop thành công.")
    print(f"{'=' * 60}\n")

if __name__ == "__main__":
    main()
