"""
wan_traffic_generator.py
========================
Kich ban tu dong hoa tao traffic thuc te va thu thap WAN Telemetry trong GNS3.
Bao gom 5 phien thuc nghiem doc lap:
  1. session_1_baseline: Traffic nhe (2 Mbps), mang on dinh (Baseline)
  2. session_2_rampup_train: Tang dan 3 -> 6 -> 8.5 -> 12 -> 14.5 -> 2 Mbps (Train set)
  3. session_3_burst_val: Cac dot dot bien traffic 13-14 Mbps ngat quang (Validation set)
  4. session_4_degradation_test: Suy giam duong truyen (netem loss 4%, delay 35ms) KHONG co nghen (Test set False Positive)
  5. session_5_rampup_test: Tang dan doc lap 3.5 -> 7 -> 9 -> 13 -> 2 Mbps (Test set)
"""

import os
import sys
import time
import telnetlib
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)

from wan_telemetry_collector import WANTelemetryCollector, RAW_TELEMETRY_CSV

ROUTER_HQ_IP = "172.16.1.144"
ROUTER_BR_IP = "172.16.1.145"
TARGET_OVERLAY_IP = "10.100.1.2"

class WANExperimentRunner:
    def __init__(self, output_csv=RAW_TELEMETRY_CSV):
        self.output_csv = output_csv
        self.collector = WANTelemetryCollector(output_path=self.output_csv, horizon_steps=5)
        
    def _exec_hq(self, cmd):
        try:
            tn = telnetlib.Telnet(ROUTER_HQ_IP, 23, timeout=3)
            tn.write(cmd.encode("ascii") + b"\r\n")
            time.sleep(0.2)
            tn.close()
        except Exception as e:
            print(f"[HQ Err] {e}")

    def _exec_br(self, cmd):
        try:
            tn = telnetlib.Telnet(ROUTER_BR_IP, 23, timeout=3)
            tn.write(cmd.encode("ascii") + b"\r\n")
            time.sleep(0.2)
            tn.close()
        except Exception as e:
            print(f"[BR Err] {e}")

    def setup_environment(self):
        print("\n=== [1/4] KHOI TAO MOI TRUONG THUC NGHIEM ===")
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
        time.sleep(1)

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
        time.sleep(1)
        print("-> Moi truong san sang!")

    def set_bottleneck(self, rate_mbit=10, burst_kbit=32, latency_ms=100):
        cmd = f"/sbin/tc qdisc replace dev eth1 root tbf rate {rate_mbit}mbit burst {burst_kbit}kbit latency {latency_ms}ms"
        self._exec_hq(cmd)

    def set_netem(self, loss_pct=4.0, delay_ms=35.0, jitter_ms=5.0):
        cmd = f"/sbin/tc qdisc replace dev eth1 root netem loss {loss_pct}% delay {delay_ms}ms {jitter_ms}ms"
        self._exec_hq(cmd)

    def clear_qdisc(self):
        self._exec_hq("/sbin/tc qdisc del dev eth1 root 2>/dev/null; killall -9 python3 2>/dev/null")

    def run_traffic_step(self, rate_mbps, duration_sec):
        """Chay traffic generator ngam tren router"""
        cmd = f"killall -9 python3 2>/dev/null; python3 /tmp/rate_generator.py {TARGET_OVERLAY_IP} {rate_mbps} {duration_sec} 5 >/dev/null 2>&1 &"
        self._exec_hq(cmd)

    def run_session(self, session_id, traffic_schedule, setup_fn=None):
        """
        Chay mot phien thuc nghiem voi lich trinh traffic va thu thap telemetry.
        traffic_schedule: list of (duration_sec, rate_mbps)
        """
        print(f"\n=======================================================")
        print(f"[*] BAT DAU PHIEN: {session_id}")
        print(f"=======================================================")
        self.collector.reset_for_session()
        
        if setup_fn:
            setup_fn()
        else:
            self.set_bottleneck(10, 32, 100)

        step_idx = 0
        total_steps = len(traffic_schedule)
        
        for duration, rate in traffic_schedule:
            step_idx += 1
            print(f"  -> Buoc {step_idx}/{total_steps}: Rate = {rate} Mbps, Thoi luong = {duration}s")
            self.run_traffic_step(rate, duration)
            
            # Polling lap lai trong khoang duration
            t_end = time.time() + duration
            while time.time() < t_end:
                t0 = time.time()
                sample = self.collector.poll_once(session_id=session_id)
                print(f"     [{sample['timestamp']}] Util: {sample['utilization']:5.1f}% | Delay: {sample['delay']:5.1f}ms | Drops: {sample['queue_drops']:3d} | Congested: {sample['congestion_now']}")
                elapsed = time.time() - t0
                rem = max(0.5, 3.0 - elapsed)
                time.sleep(rem)

        # Ket thuc phien, gan nhan tuong lai va ghi file
        saved = self.collector.finalize_and_save_session()
        print(f"[OK] Da hoan tat va luu {saved} mau cho phien {session_id} vao {self.output_csv}")
        return saved

    def run_all(self):
        self.setup_environment()
        
        # 1. Session 1: Baseline (Traffic thap, khong nghen) - 60s
        self.run_session(
            session_id="session_1_baseline",
            traffic_schedule=[(60, 2.0)],
            setup_fn=lambda: self.set_bottleneck(10, 32, 100)
        )
        time.sleep(3)

        # 2. Session 2: Ramp-up Congestion (Train set) - 180s
        self.run_session(
            session_id="session_2_rampup_train",
            traffic_schedule=[
                (30, 3.0),   # Util ~30%
                (30, 6.0),   # Util ~60%
                (30, 8.5),   # Util ~85% (pre-congestion)
                (35, 12.0),  # Congestion! Delay tăng, bufferbloat drops
                (35, 14.5),  # Severe congestion!
                (20, 2.0),   # Cooldown recovery
            ],
            setup_fn=lambda: self.set_bottleneck(10, 32, 100)
        )
        time.sleep(3)

        # 3. Session 3: Traffic Burst (Validation set) - 120s
        self.run_session(
            session_id="session_3_burst_val",
            traffic_schedule=[
                (20, 2.0),   # Normal
                (15, 13.5),  # Burst 1
                (20, 2.0),   # Recovery
                (15, 14.0),  # Burst 2
                (20, 2.0),   # Recovery
                (15, 13.0),  # Burst 3
                (15, 2.0),   # Cooldown
            ],
            setup_fn=lambda: self.set_bottleneck(10, 32, 100)
        )
        time.sleep(3)

        # 4. Session 4: Link Degradation (Test False Alarm Rejection) - 60s
        # Loss 4%, Delay 35ms nhung traffic chi 2 Mbps (KHONG nghen bo dem)
        self.run_session(
            session_id="session_4_degradation_test",
            traffic_schedule=[(60, 2.0)],
            setup_fn=lambda: self.set_netem(4.0, 35.0, 5.0)
        )
        time.sleep(3)

        # 5. Session 5: Independent Ramp-up Test (Test set) - 150s
        self.run_session(
            session_id="session_5_rampup_test",
            traffic_schedule=[
                (30, 3.5),   # Normal
                (30, 7.0),   # Moderate
                (30, 9.0),   # Pre-congestion
                (35, 13.0),  # Congestion!
                (25, 2.0),   # Cooldown
            ],
            setup_fn=lambda: self.set_bottleneck(10, 32, 100)
        )

        # Cleanup
        print("\n=== HOAN TAT TOAN BO KICH BAN THUC NGHIEM ===")
        print("-> Don dep tc qdisc va khoi phuc trang thai goc...")
        self.clear_qdisc()
        print("-> He thong da tro ve trang thai ban dau an toan.")

if __name__ == "__main__":
    runner = WANExperimentRunner()
    runner.run_all()
