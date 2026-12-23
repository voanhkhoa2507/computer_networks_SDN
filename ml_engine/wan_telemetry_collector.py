"""
wan_telemetry_collector.py
==========================
Module thu thập WAN Telemetry chuẩn hóa khoa học từ Edge Routers trong GNS3.
Cải tiến toàn diện theo Audit:
  - Phân tách Offered Load vs Delivered Throughput & Utilization
  - Trích xuất Queue Drops, Overlimits, Backlog bytes/packets từ Linux kernel tc qdisc
  - Tính Jitter chuẩn hóa bằng Mean Absolute Difference (MAD) giữa các RTT kế tiếp
  - Sử dụng 10 probe ping/chu kỳ để đạt độ phân giải mất gói 10%
  - Tính đặc trưng chuỗi thời gian: delta_util, delta_delay, delay_accel, rolling_util_3
  - Khởi động warm-up counter loại bỏ lỗi biên ở mẫu đầu tiên
  - Gán nhãn đa chân trời dự báo: H = 15s và H = 30s
  - Đánh dấu tường minh cờ horizon_complete để loại bỏ mẫu cắt cụt ở đuôi phiên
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
RAW_DIR = os.path.join(DATASETS_DIR, "raw")
PROCESSED_DIR = os.path.join(DATASETS_DIR, "processed")

os.makedirs(RAW_DIR, exist_ok=True)
os.makedirs(PROCESSED_DIR, exist_ok=True)

DEFAULT_RAW_CSV = os.path.join(RAW_DIR, "real_wan_telemetry_raw.csv")

ROUTER_HQ_IP = "172.16.1.144"
TARGET_OVERLAY_IP = "10.100.1.2"  # BR-Edge qua tun-mpls

class WANTelemetryCollector:
    def __init__(self, output_path=DEFAULT_RAW_CSV):
        self.output_path = output_path
        
        self.last_time = None
        self.last_bytes_tx = None
        self.last_drops_cum = None
        self.last_overlimits_cum = None
        
        self.prev_delay = 0.0
        self.prev_delta_delay = 0.0
        self.prev_util = 0.0
        self.util_history = deque(maxlen=3)
        
        self.buffer = []  # Luu tru toan bo cac mau cua phien hien tai
        
        self.headers = [
            "timestamp", "session_id", "scenario", "capacity_kbps",
            "throughput_kbps", "utilization", "delay", "jitter", "packet_loss",
            "queue_drops", "queue_overlimits", "backlog_bytes", "backlog_pkts",
            "delta_util", "delta_delay", "delay_accel", "rolling_util_3",
            "congestion_now", "congestion_risk_15s", "congestion_risk_30s",
            "horizon_complete_15s", "horizon_complete_30s"
        ]

    def _exec_router_cmds(self, cmds, wait_sec=2.6):
        try:
            tn = telnetlib.Telnet(ROUTER_HQ_IP, 23, timeout=4.0)
            tn.write(b"\r\n")
            time.sleep(0.1)
            tn.read_very_eager()
            for c in cmds:
                tn.write(c.encode("ascii") + b"\r\n")
            
            raw = b""
            # Cho ping 10 goi ket thuc (~2.2 - 2.5s)
            t_end = time.time() + wait_sec
            while time.time() < t_end:
                time.sleep(0.15)
                chunk = tn.read_very_eager()
                if chunk:
                    raw += chunk
                    if b"round-trip" in raw or b"min/avg/max" in raw:
                        break
            tn.close()
            return raw.decode("utf-8", errors="ignore")
        except Exception as e:
            return ""

    def reset_for_session(self, session_id="session", scenario="baseline", capacity_kbps=10000.0):
        """Khởi động warm-up counter để mẫu đầu tiên không bị throughput = 0"""
        self.buffer = []
        self.prev_delay = 0.0
        self.prev_delta_delay = 0.0
        self.prev_util = 0.0
        self.util_history.clear()
        
        # Warm-up query baseline counter
        cmd = "cat /proc/net/dev | grep eth1; /sbin/tc -s qdisc show dev eth1 2>/dev/null"
        out = self._exec_router_cmds([cmd], wait_sec=0.5)
        
        self.last_time = time.time()
        self.last_bytes_tx = 0
        self.last_drops_cum = 0
        self.last_overlimits_cum = 0
        
        for line in out.splitlines():
            if "eth1:" in line:
                parts = line.replace("eth1:", "").split()
                if len(parts) >= 9:
                    self.last_bytes_tx = int(parts[8])
            if "dropped" in line:
                m_drop = re.search(r'dropped\s+(\d+)', line)
                if m_drop:
                    self.last_drops_cum = int(m_drop.group(1))
                m_over = re.search(r'overlimits\s+(\d+)', line)
                if m_over:
                    self.last_overlimits_cum = int(m_over.group(1))

    def poll_once(self, session_id="session", scenario="baseline", capacity_kbps=10000.0):
        now = time.time()
        dt_str = time.strftime("%Y-%m-%d %H:%M:%S")
        
        # 1. Thuc thi do doc net dev, tc qdisc stats va ping 10 goi
        cmd = (
            "cat /proc/net/dev | grep eth1; "
            "/sbin/tc -s qdisc show dev eth1 2>/dev/null; "
            f"ping -c 10 -i 0.2 -W 1 {TARGET_OVERLAY_IP}"
        )
        output = self._exec_router_cmds([cmd], wait_sec=2.6)
        
        # 2. Parse Byte counters va Qdisc statistics tren eth1
        curr_bytes_tx = self.last_bytes_tx or 0
        curr_drops_cum = self.last_drops_cum or 0
        curr_overlimits_cum = self.last_overlimits_cum or 0
        backlog_bytes = 0
        backlog_pkts = 0
        
        for line in output.splitlines():
            if "eth1:" in line:
                parts = line.replace("eth1:", "").split()
                if len(parts) >= 9:
                    curr_bytes_tx = int(parts[8])
            if "dropped" in line:
                m_drop = re.search(r'dropped\s+(\d+)', line)
                if m_drop:
                    curr_drops_cum = int(m_drop.group(1))
                m_over = re.search(r'overlimits\s+(\d+)', line)
                if m_over:
                    curr_overlimits_cum = int(m_over.group(1))
            if "backlog" in line:
                m_backlog = re.search(r'backlog\s+(\d+)b\s+(\d+)p', line)
                if m_backlog:
                    backlog_bytes = int(m_backlog.group(1))
                    backlog_pkts = int(m_backlog.group(2))

        # Tinh Throughput va Utilization
        throughput_kbps = 0.0
        utilization = 0.0
        if self.last_time is not None and self.last_bytes_tx is not None:
            dt = now - self.last_time
            if dt > 0:
                delta_bytes = max(0, curr_bytes_tx - self.last_bytes_tx)
                throughput_kbps = round((delta_bytes * 8.0) / (1000.0 * dt), 2)
                utilization = round(min(100.0, (throughput_kbps / capacity_kbps) * 100.0), 2)
                
        # Tinh Delta Drops va Delta Overlimits trong chu ky nay
        delta_drops = max(0, curr_drops_cum - (self.last_drops_cum or curr_drops_cum))
        delta_overlimits = max(0, curr_overlimits_cum - (self.last_overlimits_cum or curr_overlimits_cum))

        self.last_time = now
        self.last_bytes_tx = curr_bytes_tx
        self.last_drops_cum = curr_drops_cum
        self.last_overlimits_cum = curr_overlimits_cum

        # 3. Parse RTT, Jitter (Mean Absolute Difference) va Loss tu 10 probe ping
        rtts = [float(m) for m in re.findall(r'time=([\d\.]+)\s*ms', output)]
        
        if rtts:
            delay = round(sum(rtts) / len(rtts), 2)
            # RFC 3550 / RFC 4689 Mean Absolute Difference jitter
            diffs = [abs(rtts[i] - rtts[i-1]) for i in range(1, len(rtts))]
            jitter = round(sum(diffs) / len(diffs) if diffs else 0.05, 3)
        else:
            delay = 0.5
            jitter = 0.05

        # Packet Loss tu summary
        loss = 0.0
        m_loss = re.search(r'(\d+)%\s+packet\s+loss', output)
        if m_loss:
            loss = float(m_loss.group(1))
        elif len(rtts) < 10:
            loss = round(((10 - len(rtts)) / 10.0) * 100.0, 1)

        # 4. Tinh toan dac trung vi sai va rolling mean
        delta_util = round(utilization - self.prev_util, 2)
        delta_delay = round(delay - self.prev_delay, 2)
        delay_accel = round(delta_delay - self.prev_delta_delay, 2)
        
        self.util_history.append(utilization)
        rolling_util_3 = round(sum(self.util_history) / len(self.util_history), 2)
        
        self.prev_util = utilization
        self.prev_delay = delay
        self.prev_delta_delay = delta_delay

        # 5. Xac dinh nghien tai thoi diem hien tai (Congestion Now)
        # Nghien that su khi: Tai cao (>= 80%) KEM THEO drop goi, bufferbloat tre cao, hoac backlog hang doi tich luy
        # (Khi tai < 80%, loss hoac delay chi la suy hao kenh truyen - Link Degradation, khong phai nghien!)
        is_congested = 1 if (utilization >= 80.0 and (delta_drops > 0 or delay >= 30.0 or loss >= 5.0 or backlog_bytes > 0)) else 0

        sample = {
            "timestamp": dt_str,
            "session_id": session_id,
            "scenario": scenario,
            "capacity_kbps": capacity_kbps,
            "throughput_kbps": throughput_kbps,
            "utilization": utilization,
            "delay": delay,
            "jitter": jitter,
            "packet_loss": loss,
            "queue_drops": delta_drops,
            "queue_overlimits": delta_overlimits,
            "backlog_bytes": backlog_bytes,
            "backlog_pkts": backlog_pkts,
            "delta_util": delta_util,
            "delta_delay": delta_delay,
            "delay_accel": delay_accel,
            "rolling_util_3": rolling_util_3,
            "congestion_now": is_congested,
            "congestion_risk_15s": 0,
            "congestion_risk_30s": 0,
            "horizon_complete_15s": False,
            "horizon_complete_30s": False
        }

        self.buffer.append(sample)
        return sample

    def finalize_and_save_session(self, h15_steps=5, h30_steps=10):
        """
        Gan nhan tuong lai da chan troi va ghi vao file raw CSV.
        Danh dau ro horizon_complete de loc bo mau thieu thong tin o duoi phien.
        """
        N = len(self.buffer)
        if N == 0:
            return 0
            
        for i in range(N):
            # Horizon 15s (5 buoc x 3s)
            h15_end = min(N, i + 1 + h15_steps)
            future_w15 = self.buffer[i+1 : h15_end]
            self.buffer[i]["congestion_risk_15s"] = 1 if any(s["congestion_now"] == 1 for s in future_w15) else 0
            self.buffer[i]["horizon_complete_15s"] = True if (i + h15_steps < N) else False

            # Horizon 30s (10 buoc x 3s)
            h30_end = min(N, i + 1 + h30_steps)
            future_w30 = self.buffer[i+1 : h30_end]
            self.buffer[i]["congestion_risk_30s"] = 1 if any(s["congestion_now"] == 1 for s in future_w30) else 0
            self.buffer[i]["horizon_complete_30s"] = True if (i + h30_steps < N) else False

        # Ghi vao CSV
        file_exists = os.path.exists(self.output_path)
        with open(self.output_path, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(self.headers)
            for s in self.buffer:
                writer.writerow([s[k] for k in self.headers])
        
        saved_count = len(self.buffer)
        self.buffer = []
        return saved_count
