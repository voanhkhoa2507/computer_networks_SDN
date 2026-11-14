import requests

for sw in [1, 2, 6]:
    r = requests.get(f'http://100.70.40.15:8080/stats/flow/{sw}')
    flows = r.json().get(str(sw), [])
    print(f"\n=== Switch {sw} Flows ({len(flows)} rules) ===")
    for f in flows[:15]:
        t = f.get('table_id')
        p = f.get('priority')
        m = f.get('match')
        a = f.get('actions')
        print(f"Table {t} | Prio {p:4d} | Match: {m} | Actions: {a}")
    if len(flows) > 15:
        print(f"... and {len(flows) - 15} more rules")
