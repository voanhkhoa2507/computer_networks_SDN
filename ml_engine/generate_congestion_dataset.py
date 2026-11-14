"""
generate_congestion_dataset.py
==============================
Sinh tập dữ liệu telemetry WAN đa dạng phục vụ huấn luyện mô hình Dự báo Nguy cơ Nghẽn mạng
(Congestion Risk Prediction) cho SD-WAN.

Đặc trưng chuẩn (Input Features):
  1. utilization       : Tỷ lệ sử dụng băng thông (0 - 100%)
  2. delay             : Độ trễ round-trip (ms)
  3. jitter            : Biến thiên độ trễ (ms)
  4. packet_loss       : Tỷ lệ mất gói (0 - 100%)
  5. bandwidth_growth  : Tốc độ gia tăng băng thông (%/chu kỳ)
  6. delay_growth      : Tốc độ gia tăng độ trễ (ms/chu kỳ)

Nhãn mục tiêu (Target Label):
  congestion_risk      : 0 (Bình thường / An toàn), 1 (Nguy cơ nghẽn / Vi phạm SLA)
"""

import os
import csv
import random
import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASETS_DIR = os.path.join(BASE_DIR, "datasets")
os.makedirs(DATASETS_DIR, exist_ok=True)
OUTPUT_CSV = os.path.join(DATASETS_DIR, "wan_congestion_dataset.csv")

def generate_telemetry_dataset(num_samples=5000, random_seed=42):
    np.random.seed(random_seed)
    random.seed(random_seed)

    records = []

    # 1. Regime 1: Normal / Idle (40% mẫu) -> Label 0
    # Mạng thông thoáng, trễ thấp, không mất gói, tăng trưởng ổn định
    n1 = int(num_samples * 0.40)
    for _ in range(n1):
        util = np.random.uniform(5.0, 45.0)
        delay = np.random.normal(loc=12.0, scale=4.0)
        delay = max(1.0, min(delay, 30.0))
        jitter = np.random.exponential(scale=1.5)
        jitter = max(0.2, min(jitter, 6.0))
        loss = 0.0 if np.random.rand() > 0.05 else np.random.uniform(0.01, 0.2)
        bw_growth = np.random.normal(loc=0.0, scale=2.5)
        bw_growth = max(-10.0, min(bw_growth, 6.0))
        delay_growth = np.random.normal(loc=0.0, scale=1.5)
        delay_growth = max(-5.0, min(delay_growth, 4.0))

        records.append({
            "utilization": round(util, 2),
            "delay": round(delay, 2),
            "jitter": round(jitter, 2),
            "packet_loss": round(loss, 2),
            "bandwidth_growth": round(bw_growth, 2),
            "delay_growth": round(delay_growth, 2),
            "congestion_risk": 0
        })

    # 2. Regime 2: Moderate Load (25% mẫu) -> Label 0
    # Tải trung bình, chưa vi phạm SLA, trễ chấp nhận được
    n2 = int(num_samples * 0.25)
    for _ in range(n2):
        util = np.random.uniform(45.0, 72.0)
        delay = np.random.normal(loc=35.0, scale=8.0)
        delay = max(20.0, min(delay, 65.0))
        jitter = np.random.uniform(2.0, 8.0)
        loss = np.random.uniform(0.0, 0.4)
        bw_growth = np.random.normal(loc=1.0, scale=3.0)
        bw_growth = max(-5.0, min(bw_growth, 8.0))
        delay_growth = np.random.normal(loc=0.5, scale=2.0)
        delay_growth = max(-3.0, min(delay_growth, 6.0))

        records.append({
            "utilization": round(util, 2),
            "delay": round(delay, 2),
            "jitter": round(jitter, 2),
            "packet_loss": round(loss, 2),
            "bandwidth_growth": round(bw_growth, 2),
            "delay_growth": round(delay_growth, 2),
            "congestion_risk": 0
        })

    # 3. Regime 3: Predictive Pre-Congestion Ramp-Up (15% mẫu) -> Label 1
    # Tải tăng vọt đột ngột, trễ bắt đầu leo thang (báo hiệu sắp nghẽn trong 60s tới)
    n3 = int(num_samples * 0.15)
    for _ in range(n3):
        util = np.random.uniform(70.0, 92.0)
        delay = np.random.uniform(50.0, 95.0)
        jitter = np.random.uniform(6.0, 18.0)
        loss = np.random.uniform(0.3, 1.8)
        bw_growth = np.random.uniform(8.0, 25.0)       # Tăng tốc mạnh!
        delay_growth = np.random.uniform(7.0, 25.0)    # Trễ tăng vọt!

        records.append({
            "utilization": round(util, 2),
            "delay": round(delay, 2),
            "jitter": round(jitter, 2),
            "packet_loss": round(loss, 2),
            "bandwidth_growth": round(bw_growth, 2),
            "delay_growth": round(delay_growth, 2),
            "congestion_risk": 1
        })

    # 4. Regime 4: Severe Congestion / Bufferbloat (12% mẫu) -> Label 1
    # Đang nghẽn nghiêm trọng, trễ cao, rớt gói nặng
    n4 = int(num_samples * 0.12)
    for _ in range(n4):
        util = np.random.uniform(88.0, 100.0)
        delay = np.random.uniform(110.0, 280.0)
        jitter = np.random.uniform(18.0, 55.0)
        loss = np.random.uniform(2.5, 12.0)
        bw_growth = np.random.uniform(0.0, 15.0)
        delay_growth = np.random.uniform(5.0, 30.0)

        records.append({
            "utilization": round(util, 2),
            "delay": round(delay, 2),
            "jitter": round(jitter, 2),
            "packet_loss": round(loss, 2),
            "bandwidth_growth": round(bw_growth, 2),
            "delay_growth": round(delay_growth, 2),
            "congestion_risk": 1
        })

    # 5. Regime 5: Link Jitter / Degradation Spike (8% mẫu) -> Label 1
    # Đường truyền suy giảm chất lượng, loss/jitter cao bất thường dù tải thấp
    n5 = num_samples - (n1 + n2 + n3 + n4)
    for _ in range(n5):
        util = np.random.uniform(30.0, 65.0)
        delay = np.random.uniform(70.0, 140.0)
        jitter = np.random.uniform(25.0, 60.0)
        loss = np.random.uniform(2.0, 7.5)
        bw_growth = np.random.normal(loc=1.0, scale=3.0)
        delay_growth = np.random.uniform(4.0, 18.0)

        records.append({
            "utilization": round(util, 2),
            "delay": round(delay, 2),
            "jitter": round(jitter, 2),
            "packet_loss": round(loss, 2),
            "bandwidth_growth": round(bw_growth, 2),
            "delay_growth": round(delay_growth, 2),
            "congestion_risk": 1
        })

    # Xáo trộn dữ liệu (Shuffle)
    random.shuffle(records)

    df = pd.DataFrame(records)
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"[*] Da tao tap du lieu tai: {OUTPUT_CSV}")
    print(f"[*] Tong so mau: {len(df)}")
    print(f"[*] Phan bo nhan:\n{df['congestion_risk'].value_counts(normalize=True)}")
    return df

if __name__ == "__main__":
    generate_telemetry_dataset()
