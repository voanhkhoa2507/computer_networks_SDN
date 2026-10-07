import os

def fix():
    with open('app.py', 'r', encoding='utf-8') as f:
        content = f.read()

    old_code = """        dpids    = http_requests.get(f"{ryu_url}/stats/switches", timeout=5).json()
        all_info = get_all_vlan_info()
        for dpid in dpids:
            for src_str, dst_dict in matrix.items():
                for dst_str, action in dst_dict.items():
                    if action == "deny" and src_str != dst_str:
                        sv, dv = int(src_str), int(dst_str)
                        if sv in all_info and dv in all_info:
                            http_requests.post(f"{ryu_url}/stats/flowentry/add", json={
                                "dpid": dpid, "table_id": 0, "priority": 500,
                                "match": {"eth_type": 2048,
                                          "ipv4_src": all_info[sv]["subnet"],
                                          "ipv4_dst": all_info[dv]["subnet"]},
                                "actions": []
                            })
                            rule_count += 1"""

    new_code = """        dpids    = http_requests.get(f"{ryu_url}/stats/switches", timeout=5).json()
        all_info = get_all_vlan_info()
        
        from concurrent.futures import ThreadPoolExecutor
        
        def push_rule(dpid, src_sub, dst_sub):
            try:
                http_requests.post(f"{ryu_url}/stats/flowentry/add", json={
                    "dpid": dpid, "table_id": 0, "priority": 500,
                    "match": {"eth_type": 2048,
                              "ipv4_src": src_sub,
                              "ipv4_dst": dst_sub},
                    "actions": []
                }, timeout=5)
            except: pass

        tasks = []
        with ThreadPoolExecutor(max_workers=20) as executor:
            for dpid in dpids:
                for src_str, dst_dict in matrix.items():
                    for dst_str, action in dst_dict.items():
                        if action == "deny" and src_str != dst_str:
                            sv, dv = int(src_str), int(dst_str)
                            if sv in all_info and dv in all_info:
                                tasks.append(executor.submit(push_rule, dpid, all_info[sv]["subnet"], all_info[dv]["subnet"]))
                                rule_count += 1
                                
        # Wait for all tasks
        for t in tasks: t.result()"""

    if old_code in content:
        with open('app.py', 'w', encoding='utf-8') as f:
            f.write(content.replace(old_code, new_code))
        print("Success")
    else:
        print("Failed to find")

if __name__ == "__main__":
    fix()
