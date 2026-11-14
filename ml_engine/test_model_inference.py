"""
test_model_inference.py
=======================
Kiem tra kha nang suy luan thoi gian thuc cua mo hinh congestion_model.pkl
tren cac mau dau vao tuong trung cho:
  1. Mang binh thuong (Normal baseline)
  2. Dang tang toc co nguy co nghen (Ramp-up pre-congestion risk)
  3. Nghen nghiem trong (Severe congestion)
  4. Suy giam duong truyen khong nghen (Link degradation without congestion)
"""

import os
import time
import joblib
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "saved_models", "congestion_model.pkl")

FEATURE_COLS = [
    "throughput_kbps",
    "utilization",
    "delay",
    "jitter",
    "packet_loss",
    "queue_drops",
    "delta_util",
    "delta_delay",
    "delay_accel"
]

def test_inference():
    print(f"[*] Dang load mo hinh tu: {MODEL_PATH}")
    model = joblib.load(MODEL_PATH)
    print(f"[OK] Da load thanh cong mo hinh: {type(model).__name__}")

    test_cases = [
        {
            "name": "1. Normal Baseline (2 Mbps, 0.5ms delay, 0 drops)",
            "data": [2100.0, 21.0, 0.5, 0.1, 0.0, 0, 0.2, 0.0, 0.0]
        },
        {
            "name": "2. Pre-Congestion Warning (8.8 Mbps, delta_util +25%, delay rising)",
            "data": [8800.0, 88.0, 25.0, 4.0, 0.0, 0, 25.0, 15.0, 5.0]
        },
        {
            "name": "3. Severe Congestion (13 Mbps, 100% util, 950 queue drops)",
            "data": [12800.0, 100.0, 65.0, 12.0, 8.0, 950, 5.0, 20.0, 0.0]
        },
        {
            "name": "4. Link Degradation (2 Mbps, Loss 4%, Delay 35ms, 0 queue drops)",
            "data": [2050.0, 20.5, 35.0, 5.0, 4.0, 0, 0.1, 0.0, 0.0]
        }
    ]

    print("\n--- KET QUA TEST SUY LUAN THOI GIAN THUC ---")
    for tc in test_cases:
        df_row = pd.DataFrame([tc["data"]], columns=FEATURE_COLS)
        
        t0 = time.time()
        pred = model.predict(df_row)[0]
        prob = model.predict_proba(df_row)[0][1] if hasattr(model, "predict_proba") else pred
        latency_us = (time.time() - t0) * 1e6

        status = "CANH BAO NGHEN (RISK 15s)" if pred == 1 else "AN TOAN (SAFE)"
        print(f"Case: {tc['name']}")
        print(f"  -> Ket qua: {status} | Xac suat: {prob*100:.1f}% | Do tre suy luan: {latency_us:.1f} us ({latency_us/1000:.3f} ms)\n")

if __name__ == "__main__":
    test_inference()
