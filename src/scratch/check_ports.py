import requests

for dpid in [1, 2, 3]:
    r = requests.get(f'http://100.70.40.15:8080/stats/portdesc/{dpid}')
    ports = r.json().get(str(dpid), [])
    print(f"=== Switch {dpid} Ports ===")
    for p in ports:
        print(f"  Port {p.get('port_no')}: name={p.get('name')} state={p.get('state')} config={p.get('config')}")
