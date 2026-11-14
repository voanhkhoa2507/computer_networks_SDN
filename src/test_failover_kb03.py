import sys, time, telnetlib
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
sys.path.append('duan-cntt/src')
from controller import SDWANController

c = SDWANController('duan-cntt/configs/sdwan_sites.yaml')

# Check current status
lat_before, loss_before = c._probe_path_fast('tun-mpls', '10.100.1.2', '172.16.1.144')
print(f'Before: MPLS loss={loss_before}%, latency={lat_before}ms')

# 1. Bring down tun-mpls on BR-Edge
tn = telnetlib.Telnet('172.16.1.145', 23, timeout=5)
tn.write(b'\n')
time.sleep(0.5)
tn.read_very_eager()
tn.write(b'ip link set dev tun-mpls down\n')
time.sleep(0.5)
tn.close()

# 2. Time failover evaluation
t0 = time.perf_counter()
lat, loss = c._probe_path_fast('tun-mpls', '10.100.1.2', '172.16.1.144')
c.path_status['tun-mpls'] = {'latency_ms': lat, 'loss_pct': loss, 'status': 'DOWN'}
c.evaluate_and_steer()
t1 = time.perf_counter()
failover_time = t1 - t0

# 3. Verify route on BR-Edge
tn = telnetlib.Telnet('172.16.1.145', 23, timeout=5)
tn.write(b'\n')
time.sleep(0.5)
tn.read_very_eager()
tn.write(b'ip route\n')
time.sleep(0.8)
routes = tn.read_very_eager().decode('utf-8', errors='ignore')

# 4. Restore tun-mpls
tn.write(b'ip link set dev tun-mpls up\n')
time.sleep(0.5)
tn.close()

# Restore controller state
c._load_config()
c.distribute_routes()

has_inet = ('10.100.2.1' in routes) or ('tun-inet' in routes)
print(f'Failover executed in {failover_time:.4f}s. Loss={loss}%. Tun-inet in routes: {has_inet}')
