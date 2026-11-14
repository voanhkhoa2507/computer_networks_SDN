"""
wan_telemetry_collector.py
==========================
Module thu thap WAN Telemetry thuc te tu HQ-Edge-1 trong GNS3.
Trang bi:
  - Throughput (kbps) va Utilization (%) tu /proc/net/dev tren eth1 (MPLS WAN)
  - RTT (min, avg, max) va Jitter = max - min
  - Packet Loss (%)
  - Queue Drops (delta_drops tu tc qdisc)
  - Dac trung chuoi thoi gian: delta_util, delta_delay, delay_accel
  - Congestion Now: xac dinh nghien thuc te dua tren Saturation + Bufferbloat Drops
  - Congestion Risk 15s (Ground Truth): y(t) = 1 neu co nghien trong vong 15 giay tiep theo
"""

import os
import re
import csv
import time
import telnetlib
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
from collections import deque

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASETS_DIR = os.path.join(BASE_DIR, "datasets")
os.makedirs(DATASETS_DIR, exist_ok=True)
RAW_TELEMETRY_CSV = os.path.join(DATASETS_DIR, "real_wan_telemetry.csv")

ROUTER_HQ_IP = "172.16.1.144"
TARGET_OVERLAY_IP = "10.100.1.2"  # BR-Edge qua tun-mpls
LINK_CAPACITY_KBPS = 10000.0      # 10 Mbps bottleneck

class WANTelemetryCollector:
    def __init__(self, output_path=RAW_TELEMETRY_CSV, horizon_steps=5):
        self.output_path = output_path
        self.horizon_steps = horizon_steps  # 5 buoc x 3s = 15 giay prediction horizon
        
        self.last_time = None
        self.last_bytes_tx = None
        self.last_drops = None
        
        self.buffer = []  # Luu tru toan bo cac mau cua phien de gan nhan tuong lai chinh xac
        
        self.prev_delay = 0.0
        self.prev_delta_delay = 0.0
        self.prev_util = 0.0
        
        self.headers = [
            "timestamp", "session_id", "throughput_kbps", "utilization",
            "delay", "jitter", "packet_loss", "queue_drops",
            "delta_util", "delta_delay", "delay_accel",
            "congestion_now", "congestion_risk_15s"
        ]

    def reset_for_session(self):
        """Reset bo dem khi bat dau phien moi"""
        self.last_time = None
        self.last_bytes_tx = None
        self.last_drops = None
        self.prev_delay = 0.0
        self.prev_delta_delay = 0.0
        self.prev_util = 0.0
        self.buffer = []

    def _exec_router_cmds(self, cmds):
        try:
            tn = telnetlib.Telnet(ROUTER_HQ_IP, 23, timeout=3.5)
            tn.write(b"\r\n")
            time.sleep(0.15)
            tn.read_very_eager()
            for c in cmds:
                tn.write(c.encode("ascii") + b"\r\n")
            
            raw = b""
            # Cho ping 4 goi ket thuc (khoang 2.0s)
            for _ in range(12):
                time.sleep(0.2)
                chunk = tn.read_very_eager()
                if chunk:
                    raw += chunk
                    if b"round-trip" in raw or b"min/avg/max" in raw:
                        break
            tn.close()
            return raw.decode("utf-8", errors="ignore")
        except Exception:
            return ""

    def poll_once(self, session_id="baseline"):
        now = time.time()
        dt_str = time.strftime("%Y-%m-%d %H:%M:%S")
        
        # 1. Chay lenh doc net dev, tc drops va ping probe tren HQ-Edge-1
        cmd = (
            "cat /proc/net/dev | grep eth1; "
            "/sbin/tc -s qdisc show dev eth1 2>/dev/null; "
            f"ping -c 4 -W 1 {TARGET_OVERLAY_IP}"
        )
        output = self._exec_router_cmds([cmd])
        
        # 2. Parse Byte counters va cumulative drops tren eth1
        curr_bytes_tx = 0
        curr_drops_cum = 0
        for line in output.splitlines():
            if "eth1:" in line:
                parts = line.replace("eth1:", "").split()
                if len(parts) >= 9:
                    curr_bytes_tx = int(parts[8]) # transmit bytes
            if "dropped" in line:
                m = re.search(r'dropped\s+(\d+)', line)
                if m:
                    curr_drops_cum = int(m.group(1))

        # Tinh Throughput va Utilization
        throughput_kbps = 0.0
        utilization = 0.0
        if self.last_time is not None and self.last_bytes_tx is not None:
            dt = now - self.last_time
            if dt > 0:
                delta_bytes = max(0, curr_bytes_tx - self.last_bytes_tx)
                throughput_kbps = round((delta_bytes * 8.0) / (1000.0 * dt), 2)
                utilization = round(min(100.0, (throughput_kbps / LINK_CAPACITY_KBPS) * 100.0), 2)
                
        # Tinh Delta Drops trong chu ky nay
        if self.last_drops is None:
            delta_drops = 0
        else:
            delta_drops = max(0, curr_drops_cum - self.last_drops)

        self.last_time = now
        self.last_bytes_tx = curr_bytes_tx
        self.last_drops = curr_drops_cum

        # 3. Parse Ping RTT, Jitter va Loss
        delay = 0.5
        jitter = 0.1
        loss = 0.0
        
        for line in output.splitlines():
            if "packet loss" in line:
                m = re.search(r'(\d+)%\s+packet\s+loss', line)
                if m:
                    loss = float(m.group(1))
            if "min/avg/max" in line or "round-trip" in line:
                try:
                    parts = line.split("=")[1].strip().split("/")
                    d_min = float(parts[0])
                    d_avg = float(parts[1])
                    d_max = float(parts[2].split()[0])
                    delay = round(d_avg, 2)
                    jitter = round(max(0.05, d_max - d_min), 2)
                except Exception:
                    pass

        # 4. Tinh toan dac trung vi sai va gia toc
        delta_util = round(utilization - self.prev_util, 2)
        delta_delay = round(delay - self.prev_delay, 2)
        delay_accel = round(delta_delay - self.prev_delta_delay, 2)
        
        self.prev_util = utilization
        self.prev_delay = delay
        self.prev_delta_delay = delta_delay

        # 5. Xac dinh nghien tai thoi diem hien tai (Congestion Now)
        # Nghien mang (Congestion) xay ra khi:
        # Duong truyen chiu tai cao (utilization >= 80%) KEM THEO:
        # - Queue drops tren bo dem (delta_drops > 0), hoac
        # - Bufferbloat delay tang cao (delay >= 30ms), hoac
        # - Packet loss do tran bo dem (loss >= 5.0%)
        # Luu y: Neu utilization < 80%, cac drop hoac loss la do Suy giam duong truyen (Link Degradation),
        # KHONG duoc coi la nghien tai nguyen mang!
        is_congested = 1 if (utilization >= 80.0 and (delta_drops > 0 or delay >= 30.0 or loss >= 5.0)) else 0

        sample = {
            "timestamp": dt_str,
            "session_id": session_id,
            "throughput_kbps": throughput_kbps,
            "utilization": utilization,
            "delay": delay,
            "jitter": jitter,
            "packet_loss": loss,
            "queue_drops": delta_drops,
            "delta_util": delta_util,
            "delta_delay": delta_delay,
            "delay_accel": delay_accel,
            "congestion_now": is_congested,
            "congestion_risk_15s": 0  # Se duoc tinh toan khi ket thuc phien
        }

        self.buffer.append(sample)
        return sample

    def finalize_and_save_session(self):
        """
        Gan nhan du bao tuong lai y(t) = 1 neu trong vong H buoc (15 giay)
        xuat hien congestion_now == 1.
        Sau do ghi toan bo vao CSV tap trung.
        """
        N = len(self.buffer)
        if N == 0:
            return 0
            
        for i in range(N):
            # Kiem tra cua so tuong lai [i+1, min(N, i + 1 + self.horizon_steps)]
            future_window = self.buffer[i+1 : min(N, i + 1 + self.horizon_steps)]
            has_future_congestion = any(s["congestion_now"] == 1 for s in future_window)
            self.buffer[i]["congestion_risk_15s"] = 1 if has_future_congestion else 0

        # Ghi vao CSV
        file_exists = os.path.exists(self.output_path)
        with open(self.output_path, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(self.headers)
            for s in self.buffer:
                writer.writerow([
                    s["timestamp"], s["session_id"], s["throughput_kbps"], s["utilization"],
                    s["delay"], s["jitter"], s["packet_loss"], s["queue_drops"],
                    s["delta_util"], s["delta_delay"], s["delay_accel"],
                    s["congestion_now"], s["congestion_risk_15s"]
                ])
        
        saved_count = len(self.buffer)
        self.buffer = []
        return saved_count
