import requests

r = requests.get('http://100.70.40.15:8080/stats/flow/1')
flows = r.json().get('1', [])
print("=== Switch 1 flows matching in_port=1 ===")
for f in flows:
    m = f.get('match', {})
    if m.get('in_port') == 1 and m.get('dl_vlan') == '10':
        print(f"Table {f.get('table_id')} | Match: {m} | Actions: {f.get('actions')}")
