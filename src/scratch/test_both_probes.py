import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import telnetlib
import time

def probe_path_test(local_edge_ip, overlay_ip, tunnel_name):
    print(f"\n--- Testing probe for {tunnel_name} ({overlay_ip}) from {local_edge_ip} ---")
    try:
        tn = telnetlib.Telnet(local_edge_ip, 23, timeout=8)
        tn.write(b"\r\n")
        time.sleep(0.5)
        tn.read_very_eager()

        tn.write(f"ping -c 3 -W 2 {overlay_ip}\r\n".encode('ascii'))
        time.sleep(9)

        raw = b""
        for _ in range(5):
            chunk = tn.read_very_eager()
            if chunk:
                raw += chunk
            time.sleep(0.3)

        tn.close()
        output = raw.decode('utf-8', errors='ignore')

        latency = 9999.0
        loss = 100.0
        for line in output.split('\n'):
            line = line.strip()
            if 'packet loss' in line:
                for part in line.split(','):
                    if 'packet loss' in part:
                        loss = float(part.split('%')[0].strip())
            if 'min/avg/max' in line or 'round-trip' in line:
                stats_part = line.split('=')[1].strip()
                latency = float(stats_part.split('/')[1])

        print(f"Result for {tunnel_name}: Latency={latency}ms, Loss={loss}%")
        return latency, loss
    except Exception as e:
        print(f"Error: {e}")
        return 9999.0, 100.0

# Probe tun-mpls: BR-Edge -> HQ-Edge-1 (10.100.1.1)
probe_path_test("172.16.1.145", "10.100.1.1", "tun-mpls")

# Probe tun-inet: BR-Edge -> HQ-Edge-2 (10.100.2.1)
probe_path_test("172.16.1.145", "10.100.2.1", "tun-inet")
