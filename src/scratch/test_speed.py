import sys
sys.path.insert(0, r'D:\DuAn-DoAnTotNghiep\duan-cntt\src')
from controller import SDWANController
import os, time

config_path = r'D:\DuAn-DoAnTotNghiep\duan-cntt\configs\sdwan_sites.yaml'
ctrl = SDWANController(config_path)

print('--- Testing single probe cycle ---')
t0 = time.time()
lat_m, loss_m = ctrl._probe_path_fast('tun-mpls', '10.100.1.1', '172.16.1.145')
lat_i, loss_i = ctrl._probe_path_fast('tun-inet', '10.100.2.1', '172.16.1.145')
t1 = time.time()

ctrl.path_status['tun-mpls'] = {
    'name': 'tun-mpls', 'color': 'mpls', 'latency_ms': lat_m, 'loss_pct': loss_m,
    'status': 'UP' if (lat_m < 9999.0 and loss_m < 100.0) else 'DOWN'
}
ctrl.path_status['tun-inet'] = {
    'name': 'tun-inet', 'color': 'public-internet', 'latency_ms': lat_i, 'loss_pct': loss_i,
    'status': 'UP' if (lat_i < 9999.0 and loss_i < 100.0) else 'DOWN'
}

st_m = ctrl.path_status['tun-mpls']['status']
st_i = ctrl.path_status['tun-inet']['status']
print(f"Probe took {t1 - t0:.2f}s | tun-mpls: {st_m} ({lat_m:.1f}ms, {loss_m:.0f}%) | tun-inet: {st_i} ({lat_i:.1f}ms, {loss_i:.0f}%)")

print('Evaluating steering...')
t2 = time.time()
ctrl.evaluate_and_steer()
t3 = time.time()
print(f"Steering took {t3 - t2:.2f}s!")
