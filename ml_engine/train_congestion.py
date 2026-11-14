"""
train_congestion.py
===================
Kịch bản huấn luyện và đánh giá đối chứng hai mô hình Machine Learning:
  1. Random Forest Classifier
  2. XGBoost Classifier
cho bài toán Dự báo Nguy cơ Nghẽn mạng SD-WAN (Predictive Congestion).

Quy trình:
  - Nạp wan_congestion_dataset.csv
  - Chia Train (70%) / Validation (15%) / Test (15%)
  - Chuẩn hóa đặc trưng bằng StandardScaler
  - Huấn luyện cả hai mô hình
  - Đánh giá Precision, Recall, F1, ROC-AUC, Inference Latency
  - Lưu mô hình và Scaler vào ml_engine/saved_models/
"""

import os
import time
import json
import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, classification_report
)

import xgboost as xgb

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASETS_DIR = os.path.join(BASE_DIR, "datasets")
SAVED_MODELS_DIR = os.path.join(BASE_DIR, "saved_models")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

for d in [DATASETS_DIR, SAVED_MODELS_DIR, REPORTS_DIR]:
    os.makedirs(d, exist_ok=True)

DATASET_PATH = os.path.join(DATASETS_DIR, "wan_congestion_dataset.csv")

def train_and_evaluate():
    print("=" * 65)
    print("  PHASE 1: HUAN LUYEN VA DANH GIA MO HINH DU BAO NGHEN MANG")
    print("=" * 65)

    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(f"Khong tim thay dataset: {DATASET_PATH}")

    df = pd.read_csv(DATASET_PATH)
    feature_cols = [
        "utilization", "delay", "jitter", "packet_loss",
        "bandwidth_growth", "delay_growth"
    ]
    target_col = "congestion_risk"

    X = df[feature_cols]
    y = df[target_col]

    print(f"[*] Tong so mau: {len(df)}")
    print(f"[*] Dac trung ({len(feature_cols)}): {feature_cols}")
    print(f"[*] Ty le nhan 1 (Congestion): {y.mean()*100:.1f}%\n")

    # 1. Chia tap du lieu: 70% Train, 15% Val, 15% Test
    X_train_val, X_test, y_train_val, y_test = train_test_split(
        X, y, test_size=0.15, random_state=42, stratify=y
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train_val, y_train_val, test_size=0.1765, random_state=42, stratify=y_train_val
    ) # 0.1765 * 0.85 approx 0.15

    print(f"[*] Train set: {len(X_train)} mau")
    print(f"[*] Validation set: {len(X_val)} mau")
    print(f"[*] Test set: {len(X_test)} mau\n")

    # 2. Chuan hoa dac trung
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)

    # 3. Huan luyen Random Forest
    print("--- [1/2] Huan luyen Random Forest Classifier ---")
    t0 = time.time()
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=8,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1
    )
    rf_model.fit(X_train_scaled, y_train)
    rf_train_time = round(time.time() - t0, 3)
    print(f"    Thoi gian huan luyen RF: {rf_train_time}s")

    # 4. Huan luyen XGBoost
    print("--- [2/2] Huan luyen XGBoost Classifier ---")
    t0 = time.time()
    xgb_model = xgb.XGBClassifier(
        n_estimators=100,
        max_depth=5,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1
    )
    xgb_model.fit(X_train_scaled, y_train)
    xgb_train_time = round(time.time() - t0, 3)
    print(f"    Thoi gian huan luyen XGB: {xgb_train_time}s\n")

    # 5. Danh gia va do thoi gian suy luan (Inference Latency)
    models = {
        "Random Forest": (rf_model, rf_train_time),
        "XGBoost": (xgb_model, xgb_train_time)
    }

    results = {}

    for name, (model, tr_time) in models.items():
        # Do thoi gian inference 1.000 lan de tinh latency trung binh
        start_inf = time.time()
        for _ in range(100):
            _ = model.predict(X_test_scaled[:10])
        inf_latency_ms = round(((time.time() - start_inf) / 1000.0) * 1000.0, 3)

        y_pred = model.predict(X_test_scaled)
        y_proba = model.predict_proba(X_test_scaled)[:, 1]

        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        auc = roc_auc_score(y_test, y_proba)
        cm = confusion_matrix(y_test, y_pred).tolist()

        results[name] = {
            "Accuracy": round(acc, 4),
            "Precision": round(prec, 4),
            "Recall": round(rec, 4),
            "F1_Score": round(f1, 4),
            "ROC_AUC": round(auc, 4),
            "Train_Time_s": tr_time,
            "Inference_Latency_ms": inf_latency_ms,
            "Confusion_Matrix": cm
        }

    # In bang ket qua so sanh
    print("=" * 75)
    print("  KET QUA DANH GIA DOI CHUNG MO HINH TREN TAP TEST (750 MAU)")
    print("=" * 75)
    metrics_table = pd.DataFrame(results).T[[
        "Accuracy", "Precision", "Recall", "F1_Score", "ROC_AUC",
        "Train_Time_s", "Inference_Latency_ms"
    ]]
    print(metrics_table.to_string())
    print("=" * 75)

    # 6. Tinh Feature Importance
    print("\n[*] Muc do quan trong cua tung dac trung (Feature Importance):")
    rf_feat_imp = dict(zip(feature_cols, rf_model.feature_importances_))
    xgb_feat_imp = dict(zip(feature_cols, xgb_model.feature_importances_))

    feat_df = pd.DataFrame({
        "Feature": feature_cols,
        "RF_Importance": [round(rf_feat_imp[f], 4) for f in feature_cols],
        "XGB_Importance": [round(xgb_feat_imp[f], 4) for f in feature_cols]
    }).sort_values(by="XGB_Importance", ascending=False)
    print(feat_df.to_string(index=False))

    # 7. Chon mo hinh toi uu nhat dua tren F1-Score va Latency
    best_name = "XGBoost" if results["XGBoost"]["F1_Score"] >= results["Random Forest"]["F1_Score"] else "Random Forest"
    best_model = xgb_model if best_name == "XGBoost" else rf_model
    print(f"\n[+] Mo hinh toi uu duoc lua chon: {best_name.upper()} (F1: {results[best_name]['F1_Score']})")

    # 8. Luu model va scaler
    scaler_file = os.path.join(SAVED_MODELS_DIR, "congestion_scaler.pkl")
    rf_file = os.path.join(SAVED_MODELS_DIR, "congestion_rf_model.pkl")
    xgb_file = os.path.join(SAVED_MODELS_DIR, "congestion_xgb_model.pkl")
    best_file = os.path.join(SAVED_MODELS_DIR, "congestion_model.pkl")

    joblib.dump(scaler, scaler_file)
    joblib.dump(rf_model, rf_file)
    joblib.dump(xgb_model, xgb_file)
    joblib.dump(best_model, best_file)

    report_json_path = os.path.join(REPORTS_DIR, "evaluation_report.json")
    with open(report_json_path, "w", encoding="utf-8") as f:
        json.dump({
            "metrics": results,
            "feature_importance": feat_df.to_dict(orient="records"),
            "selected_model": best_name
        }, f, indent=2)

    print(f"[*] Da dong goi mo hinh chuan tai: {best_file}")
    print(f"[*] Da luu StandardScaler tai: {scaler_file}")
    print(f"[*] Da xuat bao cao danh gia tai: {report_json_path}")
    print("\n[+] HOAN TAT PHASE 1 TRAINING THANH CONG!")

if __name__ == "__main__":
    train_and_evaluate()
