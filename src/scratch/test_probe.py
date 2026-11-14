"""Test probe v3: Dùng sleep + read_very_eager thay vì read_until"""
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import telnetlib
import time

def probe_v3(mgmt_ip, overlay_ip, label):
    print(f"\n=== Test probe v3: {label} | {mgmt_ip} -> ping {overlay_ip} ===")
    try:
        tn = telnetlib.Telnet(mgmt_ip, 23, timeout=8)
        
        # Flush prompt
        tn.write(b"\r\n")
        time.sleep(0.5)
        tn.read_very_eager()  # Đọc và bỏ tất cả dữ liệu pending
        
        # Gửi lệnh ping
        # -c 3: 3 gói, -W 2: timeout 2s/gói -> tổng tối đa 6-7s
        tn.write(f"ping -c 3 -W 2 {overlay_ip}\r\n".encode('ascii'))
        
        # Chờ đủ thời gian cho ping chạy xong
        # 3 packets * 2s timeout + 2s buffer = 8 giây
        time.sleep(9)
        
        # Đọc tất cả output
        output = b""
        while True:
            chunk = tn.read_very_eager()
            if not chunk:
                break
            output += chunk
            time.sleep(0.2)
        
        output_str = output.decode('utf-8', errors='ignore')
        print("=== FULL OUTPUT (repr) ===")
        print(repr(output_str[:500]))
        print("=== READABLE ===")
        print(output_str)
        
        tn.close()

        latency = 9999.0
        loss = 100.0
        for line in output_str.split('\n'):
            line = line.strip()
            if 'packet loss' in line:
                try:
                    for part in line.split(','):
                        if 'packet loss' in part:
                            loss = float(part.split('%')[0].strip())
                            print(f"  >> Loss parsed: {loss}%")
                except Exception as e:
                    print(f"  Loss parse error: {e}")
            if 'min/avg/max' in line or 'round-trip' in line:
                try:
                    stats_part = line.split('=')[1].strip()
                    latency = float(stats_part.split('/')[1])
                    print(f"  >> Latency parsed: {latency}ms")
                except Exception as e:
                    print(f"  Latency parse error: {e}, line={repr(line)}")

        print(f"==> KET QUA CUOI: latency={latency}ms, loss={loss}%")
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"LOI: {type(e).__name__}: {e}")

probe_v3("172.16.1.145", "10.100.1.1", "BR-Edge -> HQ-Edge1 (tun-mpls)")
