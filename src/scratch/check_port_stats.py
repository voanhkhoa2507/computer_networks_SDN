import requests

for sw in [1, 2, 3, 6]:
    r = requests.get(f'http://100.70.40.15:8080/stats/port/{sw}')
    stats = r.json().get(str(sw), [])
    print(f"\n=== Switch {sw} Port Stats ===")
    for p in stats:
        pno = p.get('port_no')
        if isinstance(pno, int) and pno <= 8:
            print(f"  Port {pno}: rx={p.get('rx_packets')} tx={p.get('tx_packets')}")
