import sys
sys.path.insert(0, r'D:\DuAn-DoAnTotNghiep\duan-cntt\src')
from controller import SDWANController
import os

config_path = r'D:\DuAn-DoAnTotNghiep\duan-cntt\configs\sdwan_sites.yaml'
ctrl = SDWANController(config_path)

# 1. Test probe for both tunnels
for site_id, site in ctrl.sites.items():
    if site_id == 'hq':
        continue
    for edge in site['edges']:
        for tunnel in edge.get('tunnels', []):
            tname = tunnel['name']
            remote_ip = ctrl._get_remote_overlay_ip(tunnel)
            print(f"Probing {tname} (remote={remote_ip}) from {edge['mgmt_ip']}...")
            lat, loss = ctrl._probe_path(tname, remote_ip, edge['mgmt_ip'])
            print(f"  -> Result: latency={lat:.2f}ms, loss={loss:.1f}%")
            ctrl.path_status[tname] = {'latency_ms': lat, 'loss_pct': loss, 'status': 'UP' if loss < 100 else 'DOWN'}

# 2. Test evaluate_sla_and_route
for site_id, site in ctrl.sites.items():
    if site_id == 'hq':
        continue
    for edge in site['edges']:
        print("Evaluating SLA and path selection...")
        ctrl._evaluate_sla_and_route(site_id, edge)
        print("SLA Evaluation completed successfully!")
