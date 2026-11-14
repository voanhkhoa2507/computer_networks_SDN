import requests

r = requests.get('http://100.70.40.15:8080/stats/flow/3')
flows = r.json().get('3', [])
print(f"=== Switch 3 (OVS-A1) Flows ({len(flows)} rules) ===")
for f in flows:
    t = f.get('table_id')
    p = f.get('priority')
    m = f.get('match')
    a = f.get('actions')
    print(f"Table {t} | Prio {p:4d} | Match: {m} | Actions: {a}")
