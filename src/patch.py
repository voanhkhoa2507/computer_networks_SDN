import os
import sys

def fix():
    with open('app.py', 'r', encoding='utf-8') as f:
        content = f.read()

    old_code = """        for sw in config.get("switches", []):
            dpid = sw["dpid"]
            if dpid not in asn_map: continue
            sw["access_ports"] = [
                {**ap, "vlan": asn_map[dpid][ap["port"]]["vlan"],
                 "desc": asn_map[dpid][ap["port"]].get("desc", ap.get("desc", ""))}
                if ap["port"] in asn_map[dpid] else ap
                for ap in sw.get("access_ports", [])
            ]
        save_config(config)

        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        subprocess.run(["python", os.path.join(BASE_DIR, "auto_vlan.py")],
                       capture_output=True, text=True, env=env)"""

    new_code = """        for sw in config.get("switches", []):
            dpid = sw["dpid"]
            if dpid in asn_map:
                new_ports = []
                for p_obj in asn_map[dpid].values():
                    new_ports.append({
                        "port": p_obj["port"],
                        "vlan": p_obj["vlan"],
                        "desc": p_obj.get("desc", "")
                    })
                sw["access_ports"] = sorted(new_ports, key=lambda x: x["port"])
            else:
                sw["access_ports"] = []
                
        save_config(config)
        _push_all_to_ryu()"""

    if old_code in content:
        with open('app.py', 'w', encoding='utf-8') as f:
            f.write(content.replace(old_code, new_code))
        print("Success")
    else:
        print("Failed to find")

if __name__ == "__main__":
    fix()
