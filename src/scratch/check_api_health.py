import requests, json, sys
sys.stdout.reconfigure(encoding='utf-8')

s = requests.Session()
login_res = s.post('http://127.0.0.1:5005/login', data={'username': 'admin', 'password': 'admin'})
if login_res.status_code != 200:
    print('Login failed:', login_res.status_code)
    sys.exit(1)

# 1. VLANs
vlan_res = s.get('http://127.0.0.1:5005/api/vlans').json()
vlans = vlan_res.get('vlans', [])
vlan_ids = [v.get('id') for v in vlans]
print('=== 1. VLANS ===')
print('Total VLANs:', len(vlans))
print('VLAN IDs:', sorted(vlan_ids))
test_vlans = [vid for vid in vlan_ids if vid not in [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]]
print('Any test VLANs remaining?', test_vlans)

# 2. Policies
pol_res = s.get('http://127.0.0.1:5005/api/policies').json()
matrix = pol_res.get('matrix', {})
print('\n=== 2. ACL POLICIES ===')
print('Matrix VLAN rows:', list(matrix.keys()))

# 3. Switches and Flows
sw_res = s.get('http://127.0.0.1:5005/api/switches').json()
switches = sw_res.get('switches', [])
print('\n=== 3. SWITCHES & FLOW RULES ===')
total_flows = sum(sw.get('flow_count', 0) for sw in switches)
print(f'Switches count: {len(switches)}, Total flow rules: {total_flows}')
for sw in switches:
    print(f"  Switch DPID {sw.get('dpid')}: {sw.get('name')} -> {sw.get('flow_count')} flows")

# 4. SD-WAN status
sdwan_res = s.get('http://127.0.0.1:5005/api/sdwan/status').json()
print('\n=== 4. SD-WAN STATUS ===')
tunnels = sdwan_res.get('tunnels', {})
for tname, tdata in tunnels.items():
    print(f"  Tunnel {tname}: status={tdata.get('status')} latency={tdata.get('latency_ms')}ms loss={tdata.get('loss_percent')}%")

# 5. Topology diagram
topo_res = s.get('http://127.0.0.1:5005/api/topology-diagram').json()
print('\n=== 5. TOPOLOGY DIAGRAM ===')
nodes = topo_res.get('nodes', [])
edges = topo_res.get('edges', [])
print(f'Total nodes: {len(nodes)}, Total edges: {len(edges)}')
hosts = [n for n in nodes if n.get('type') == 'host']
print(f'Host nodes count: {len(hosts)}')
for h in hosts:
    print(f"  Host {h.get('id')}: label='{h.get('label')}'")
