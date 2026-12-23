"""
wan_traffic_generator.py
========================
Kịch bản tự động hóa thực nghiệm WAN Telemetry đa dạng kịch bản trên GNS3.
Mở rộng từ 5 lên 14 phiên thử nghiệm độc lập:
  1. baseline_01, baseline_02: Traffic nhẹ (2 Mbps steady), mạng ổn định.
  2. congestion_ramp_01, congestion_ramp_02: Tải tăng dần (3 -> 6 -> 8.5 -> 12 -> 14.5 -> 2 Mbps).
  3. congestion_burst_01, congestion_burst_02: Xung đột biến 14 Mbps ngắt quãng.
  4. congestion_sustained_01: Tải nghẽn liên tục 13 Mbps kéo dài.
  5. bottleneck_5mbps_01, bottleneck_5mbps_02: Nút thắt 5 Mbps (TBF rate 5mbit), kiểm chứng tính độc lập với quy mô băng thông.
  6. link_degradation_01, link_degradation_02: Suy hao vật lý (netem loss 4%, delay 35ms) ở tải thấp 2 Mbps.
  7. link_failure_01: Mất kết nối hoàn toàn (netem loss 100%).
  8. test_independent_ramp_01: Phiên kiểm thử tăng tải độc lập hoàn toàn (Test set).
  9. test_independent_burst_01: Phiên kiểm thử xung tải độc lập hoàn toàn (Test set).
"""

import os
import sys
import time
import telnetlib
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)

from wan_telemetry_collector import WANTelemetryCollector, DEFAULT_RAW_CSV

ROUTER_HQ_IP = "172.16.1.144"
ROUTER_BR_IP = "172.16.1.145"
TARGET_OVERLAY_IP = "10.100.1.2"

class WANExperimentRunner:
    def __init__(self, output_csv=DEFAULT_RAW_CSV):
        self.output_csv = output_csv
        self.collector = WANTelemetryCollector(output_path=self.output_csv)
        
    def _exec_hq(self, cmd):
        try:
            tn = telnetlib.Telnet(ROUTER_HQ_IP, 23, timeout=3.5)
            tn.write(cmd.encode("ascii") + b"\r\n")
            time.sleep(0.15)
            tn.close()
        except Exception as e:
            print(f"[HQ Err] {e}")

    def _exec_br(self, cmd):
        try:
            tn = telnetlib.Telnet(ROUTER_BR_IP, 23, timeout=3.5)
            tn.write(cmd.encode("ascii") + b"\r\n")
            time.sleep(0.15)
            tn.close()
        except Exception as e:
            print(f"[BR Err] {e}")

    def setup_environment(self):
        print("\n=== [1/3] KHOI TAO MOI TRUONG THUC NGHIEM GNS3 ===")
        # 1. Start UDP Sink tren BR-Edge
        print("-> Khoi dong UDP Sink tren BR-Edge (172.16.1.145:9999)...")
        sink_script = (
            'cat << "EOF" > /tmp/udp_sink.py\n'
            'import socket\n'
            's = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n'
            's.bind(("0.0.0.0", 9999))\n'
            'while True:\n'
            '    s.recvfrom(65535)\n'
            'EOF\n'
            'killall -9 python3 2>/dev/null\n'
            'python3 /tmp/udp_sink.py >/dev/null 2>&1 &\n'
        )
        self._exec_br(sink_script)
        time.sleep(0.8)

        # 2. Deploy rate generator tren HQ-Edge-1
        print("-> Cai dat Rate Traffic Generator tren HQ-Edge-1...")
        gen_script = (
            'cat << "EOF" > /tmp/rate_generator.py\n'
            'import sys, socket, time\n'
            'target_ip = sys.argv[1] if len(sys.argv) > 1 else "10.100.1.2"\n'
            'rate_mbps = float(sys.argv[2]) if len(sys.argv) > 2 else 5.0\n'
            'duration = float(sys.argv[3]) if len(sys.argv) > 3 else 5.0\n'
            'batch_size = int(sys.argv[4]) if len(sys.argv) > 4 else 5\n'
            '\n'
            's = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n'
            'pkt = b"X" * 1350\n'
            'batch_bytes = 1350 * batch_size\n'
            'batch_bits = batch_bytes * 8.0\n'
            'interval = batch_bits / (rate_mbps * 1e6)\n'
            '\n'
            'start_time = time.time()\n'
            'end_time = start_time + duration\n'
            'sent_batches = 0\n'
            'next_batch_time = start_time\n'
            'while time.time() < end_time:\n'
            '    for _ in range(batch_size):\n'
            '        s.sendto(pkt, (target_ip, 9999))\n'
            '    sent_batches += 1\n'
            '    next_batch_time += interval\n'
            '    sleep_t = next_batch_time - time.time()\n'
            '    if sleep_t > 0:\n'
            '        time.sleep(sleep_t)\n'
            'EOF\n'
            'killall -9 python3 2>/dev/null\n'
        )
        self._exec_hq(gen_script)
        time.sleep(0.8)
        print("-> Moi truong GNS3 san sang!")

    def set_bottleneck(self, rate_mbit=10, burst_kbit=32, latency_ms=100):
        cmd = f"/sbin/tc qdisc replace dev eth1 root tbf rate {rate_mbit}mbit burst {burst_kbit}kbit latency {latency_ms}ms"
        self._exec_hq(cmd)

    def set_netem(self, loss_pct=4.0, delay_ms=35.0, jitter_ms=5.0):
        cmd = f"/sbin/tc qdisc replace dev eth1 root netem loss {loss_pct}% delay {delay_ms}ms {jitter_ms}ms"
        self._exec_hq(cmd)

    def set_failure(self):
        cmd = "/sbin/tc qdisc replace dev eth1 root netem loss 100%"
        self._exec_hq(cmd)

    def clear_qdisc(self):
        self._exec_hq("/sbin/tc qdisc del dev eth1 root 2>/dev/null; killall -9 python3 2>/dev/null")

    def run_traffic_step(self, rate_mbps, duration_sec):
        """Chay traffic generator ngam tren HQ router"""
        cmd = f"killall -9 python3 2>/dev/null; python3 /tmp/rate_generator.py {TARGET_OVERLAY_IP} {rate_mbps} {duration_sec} 5 >/dev/null 2>&1 &"
        self._exec_hq(cmd)

    def run_session(self, session_id, scenario, traffic_schedule, capacity_kbps=10000.0, setup_fn=None):
        print(f"\n-------------------------------------------------------")
        print(f"[*] PHIEN: {session_id} | SCENARIO: {scenario} | CAP: {capacity_kbps/1000:.1f} Mbps")
        print(f"-------------------------------------------------------")
        
        if setup_fn:
            setup_fn()
        else:
            self.set_bottleneck(int(capacity_kbps / 1000.0), 32, 100)

        # Warm-up baseline poll truoc khi bat dau ghi mau
        self.collector.reset_for_session(session_id=session_id, scenario=scenario, capacity_kbps=capacity_kbps)
        time.sleep(0.5)

        step_idx = 0
        total_steps = len(traffic_schedule)
        
        for duration, rate in traffic_schedule:
            step_idx += 1
            print(f"  -> Buoc {step_idx}/{total_steps}: Rate = {rate} Mbps, Thoi luong = {duration}s")
            self.run_traffic_step(rate, duration)
            
            t_end = time.time() + duration
            while time.time() < t_end:
                t0 = time.time()
                sample = self.collector.poll_once(session_id=session_id, scenario=scenario, capacity_kbps=capacity_kbps)
                print(f"     [{sample['timestamp']}] Util: {sample['utilization']:5.1f}% | RTT: {sample['delay']:5.2f}ms | MAD-Jitter: {sample['jitter']:5.3f}ms | Drops: {sample['queue_drops']:3d} | Congested: {sample['congestion_now']}")
                elapsed = time.time() - t0
                rem = max(0.2, 3.0 - elapsed)
                time.sleep(rem)

        # Ket thuc phien, gan nhan tuong lai da chan troi va luu file
        saved = self.collector.finalize_and_save_session(h15_steps=5, h30_steps=10)
        print(f"[OK] Da luu {saved} mau cho phien {session_id} vao {self.output_csv}")
        return saved

    def run_full_campaign(self):
        self.setup_environment()
        print("\n=== [2/3] BAT DAU CHIEN DICH THU THAP 14 PHIEN THUC NGHIEM ===")
        
        # 1. Baseline 01 & 02 (2 Mbps steady, 45s each)
        self.run_session("baseline_01", "baseline", [(45, 2.0)], capacity_kbps=10000.0)
        time.sleep(2)
        self.run_session("baseline_02", "baseline", [(45, 2.0)], capacity_kbps=10000.0)
        time.sleep(2)

        # 2. Ramp-up Congestion 01 & 02 (Train set) - 120s each
        ramp_schedule_1 = [
            (25, 3.0),   # Util ~30%
            (25, 6.5),   # Util ~65%
            (25, 8.8),   # Util ~88% (pre-congestion)
            (30, 13.0),  # Congestion!
            (15, 2.0),   # Recovery
        ]
        self.run_session("congestion_ramp_01", "rampup", ramp_schedule_1, capacity_kbps=10000.0)
        time.sleep(2)

        ramp_schedule_2 = [
            (25, 3.5),
            (25, 7.0),
            (25, 9.0),
            (30, 14.0),
            (15, 2.0),
        ]
        self.run_session("congestion_ramp_02", "rampup", ramp_schedule_2, capacity_kbps=10000.0)
        time.sleep(2)

        # 3. Sudden Traffic Burst 01 & 02 (Validation set) - 90s each
        burst_schedule_1 = [
            (20, 2.0),
            (15, 13.5),  # Burst 1
            (20, 2.0),
            (15, 14.0),  # Burst 2
            (20, 2.0),
        ]
        self.run_session("congestion_burst_01", "burst", burst_schedule_1, capacity_kbps=10000.0)
        time.sleep(2)

        burst_schedule_2 = [
            (20, 2.0),
            (15, 13.0),  # Burst 1
            (20, 2.0),
            (15, 14.5),  # Burst 2
            (20, 2.0),
        ]
        self.run_session("congestion_burst_02", "burst", burst_schedule_2, capacity_kbps=10000.0)
        time.sleep(2)

        # 4. Sustained Congestion (75s)
        sustained_schedule = [
            (20, 2.0),
            (40, 13.0),  # Keo dai 40s
            (15, 2.0),
        ]
        self.run_session("congestion_sustained_01", "sustained", sustained_schedule, capacity_kbps=10000.0)
        time.sleep(2)

        # 5. Bottleneck 5 Mbps 01 & 02 (Scale invariance validation) - 90s each
        b5m_schedule_1 = [
            (25, 1.5),  # Util ~30%
            (25, 3.5),  # Util ~70%
            (25, 6.5),  # Congestion tren bottleneck 5 Mbps!
            (15, 1.5),
        ]
        self.run_session("bottleneck_5mbps_01", "bottleneck_5m", b5m_schedule_1, capacity_kbps=5000.0,
                         setup_fn=lambda: self.set_bottleneck(5, 16, 100))
        time.sleep(2)

        b5m_schedule_2 = [
            (25, 1.5),
            (25, 3.8),
            (25, 7.0),
            (15, 1.5),
        ]
        self.run_session("bottleneck_5mbps_02", "bottleneck_5m", b5m_schedule_2, capacity_kbps=5000.0,
                         setup_fn=lambda: self.set_bottleneck(5, 16, 100))
        time.sleep(2)

        # 6. Link Degradation 01 & 02 (Test False Positive Rejection) - 60s each
        self.run_session("link_degradation_01", "degradation", [(60, 2.0)], capacity_kbps=10000.0,
                         setup_fn=lambda: self.set_netem(4.0, 35.0, 5.0))
        time.sleep(2)

        self.run_session("link_degradation_02", "degradation", [(60, 2.0)], capacity_kbps=10000.0,
                         setup_fn=lambda: self.set_netem(6.0, 45.0, 8.0))
        time.sleep(2)

        # 7. Link Failure (45s)
        self.run_session("link_failure_01", "failure", [(45, 2.0)], capacity_kbps=10000.0,
                         setup_fn=lambda: self.set_failure())
        time.sleep(2)

        # 8. Independent Test Ramp-up (120s) - Test set
        test_ramp = [
            (25, 3.2),
            (25, 7.2),
            (25, 9.2),   # Pre-congestion
            (30, 13.5),  # Congestion!
            (15, 2.0),
        ]
        self.run_session("test_independent_ramp_01", "rampup", test_ramp, capacity_kbps=10000.0,
                         setup_fn=lambda: self.set_bottleneck(10, 32, 100))
        time.sleep(2)

        # 9. Independent Test Burst (90s) - Test set
        test_burst = [
            (20, 2.0),
            (15, 13.8),  # Burst 1
            (20, 2.0),
            (15, 14.2),  # Burst 2
            (20, 2.0),
        ]
        self.run_session("test_independent_burst_01", "burst", test_burst, capacity_kbps=10000.0,
                         setup_fn=lambda: self.set_bottleneck(10, 32, 100))

        # Cleanup
        print("\n=== [3/3] HOAN TAT TOAN BO CHIEN DICH THU THAP ===")
        print("-> Don dep tc qdisc va khoi phuc trang thai mac dinh...")
        self.clear_qdisc()
        print("-> He thong da ve trang thai ban dau an toan.")

if __name__ == "__main__":
    runner = WANExperimentRunner()
    runner.run_full_campaign()
