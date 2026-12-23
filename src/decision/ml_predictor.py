"""
ml_predictor.py
===============
Bộ chuyển đổi tích hợp trực tiếp mô hình Random Forest (congestion_model.pkl)
vào Incident Manager.

Đảm bảo:
  - Nạp đúng Production Model & Threshold từ ml_engine/saved_models/model_metadata.json.
  - Chuẩn hóa đúng thứ tự 12 đặc trưng đầu vào, không dùng số ngẫu nhiên hay dữ liệu giả.
  - Phân biệt rõ 6 trạng thái đường truyền:
      CONGESTION_RISK | LINK_DEGRADATION | LINK_FAILURE | TELEMETRY_MISSING | TELEMETRY_STALE | NORMAL
"""

import os
import json
import joblib
import numpy as np
import pandas as pd
from datetime import datetime
from typing import Dict, Any, Optional, List, Tuple

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ML_SAVED_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "ml_engine", "saved_models"))
MODEL_PKL_PATH = os.path.join(ML_SAVED_DIR, "congestion_model.pkl")
METADATA_JSON_PATH = os.path.join(ML_SAVED_DIR, "model_metadata.json")


class Phase1CongestionPredictor:
    """Wrapper suy luận thời gian thực sử dụng mô hình Random Forest production."""

    def __init__(self, model_path: str = MODEL_PKL_PATH, metadata_path: str = METADATA_JSON_PATH):
        self.model_path = model_path
        self.metadata_path = metadata_path
        self._model = None
        self._meta: Dict[str, Any] = {}
        self._history: Dict[Tuple[str, str], List[Dict[str, float]]] = {}
        self._load()

    def _load(self):
        if os.path.exists(self.metadata_path):
            with open(self.metadata_path, "r", encoding="utf-8") as f:
                self._meta = json.load(f)
        if os.path.exists(self.model_path):
            self._model = joblib.load(self.model_path)

    @property
    def is_loaded(self) -> bool:
        return self._model is not None and bool(self._meta.get("features"))

    @property
    def decision_threshold(self) -> float:
        return float(self._meta.get("decision_threshold", 0.4))

    @property
    def sampling_interval_sec(self) -> float:
        return float(self._meta.get("sampling_interval_sec", 3.0))

    @property
    def prediction_horizon_sec(self) -> float:
        return float(self._meta.get("prediction_horizon_sec", 15.0))

    @property
    def autonomous_freshness_limit_sec(self) -> float:
        """
        Ngưỡng tươi mới chặt cho quyết định tự động:
        4 * sampling_interval (12.0s) < prediction_horizon (15.0s) để đảm bảo dự báo còn giá trị hành động.
        """
        return min(self.prediction_horizon_sec - 1.0, max(10.0, self.sampling_interval_sec * 4.0))

    @property
    def model_version(self) -> str:
        return f"{self._meta.get('model_name', 'Random Forest')} (v{self._meta.get('version', '2.0')})"

    def evaluate_telemetry_sample(
        self,
        site_id: str,
        wan_tunnel: str,
        sample: Optional[Dict[str, Any]],
        sample_timestamp: Optional[str] = None,
        max_age_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Phân tích một mẫu WAN telemetry thật cho cặp (site_id, wan_tunnel).
        Phân biệt tường minh: TELEMETRY_MISSING, TELEMETRY_STALE, LINK_FAILURE,
        LINK_DEGRADATION, CONGESTION_RISK, NORMAL.
        """
        now = datetime.now()
        pred_ts = now.strftime("%Y-%m-%d %H:%M:%S")
        age_limit = max_age_seconds if max_age_seconds is not None else self.autonomous_freshness_limit_sec

        if not sample or not isinstance(sample, dict):
            return {
                "classification": "TELEMETRY_MISSING",
                "congestion_risk": 0.0,
                "prediction": 0,
                "site": site_id,
                "wan_tunnel": wan_tunnel,
                "model_version": self.model_version,
                "threshold": self.decision_threshold,
                "prediction_timestamp": pred_ts,
                "telemetry_timestamp": sample_timestamp,
                "is_stale": True,
                "reason": "Không nhận được dữ liệu WAN Telemetry cho đường hầm này.",
            }

        # Kiểm tra thiếu trường cốt lõi
        has_delay = ("delay" in sample or "latency_ms" in sample)
        has_load = ("utilization" in sample or "throughput_kbps" in sample)
        if not has_delay and not has_load:
            return {
                "classification": "TELEMETRY_MISSING",
                "congestion_risk": 0.0,
                "prediction": 0,
                "site": site_id,
                "wan_tunnel": wan_tunnel,
                "model_version": self.model_version,
                "threshold": self.decision_threshold,
                "prediction_timestamp": pred_ts,
                "telemetry_timestamp": sample_timestamp,
                "is_stale": True,
                "reason": "Mẫu telemetry thiếu các chỉ số bắt buộc (delay/latency_ms, utilization/throughput_kbps).",
            }

        # Kiểm tra độ tươi mới timestamp nếu được cung cấp
        age_sec = 0.0
        if sample_timestamp:
            try:
                ts_dt = datetime.strptime(sample_timestamp, "%Y-%m-%d %H:%M:%S")
                age_sec = max(0.0, (now - ts_dt).total_seconds())
            except ValueError:
                age_sec = 999999.0

        delay = float(sample.get("delay", sample.get("latency_ms", 0.0)) or 0.0)
        loss = float(sample.get("packet_loss", sample.get("loss_pct", 0.0)) or 0.0)
        throughput = float(sample.get("throughput_kbps", 0.0) or 0.0)
        util_raw = sample.get("utilization", sample.get("utilization_pct", sample.get("bw_util_pct")))
        util = float(util_raw if util_raw is not None else min(100.0, throughput / 100.0))
        jitter = float(sample.get("jitter", sample.get("jitter_ms", 0.0)) or 0.0)
        link_status = str(sample.get("status", "UP")).upper()

        # Phát hiện TELEMETRY_STALE trước khi kết luận tự động
        if sample_timestamp and age_sec > age_limit:
            return {
                "classification": "TELEMETRY_STALE",
                "congestion_risk": 0.0,
                "prediction": 0,
                "utilization_pct": round(util, 2),
                "delay_ms": round(delay, 3),
                "loss_pct": round(loss, 2),
                "site": site_id,
                "wan_tunnel": wan_tunnel,
                "model_version": self.model_version,
                "threshold": self.decision_threshold,
                "prediction_timestamp": pred_ts,
                "telemetry_timestamp": sample_timestamp,
                "age_seconds": round(age_sec, 2),
                "is_stale": True,
                "reason": f"Dữ liệu telemetry đã cũ ({age_sec:.1f}s > {age_limit:.1f}s).",
            }

        # Tính toán feature trượt từ lịch sử thực tế nếu chưa có sẵn trong sample
        hist_key = (site_id, wan_tunnel)
        hist = self._history.setdefault(hist_key, [])
        prev_u = hist[-1]["utilization"] if hist else util
        prev_d = hist[-1]["delay"] if hist else delay
        prev_du = hist[-1]["delta_delay"] if hist else 0.0

        delta_util = float(sample.get("delta_util", util - prev_u) or 0.0)
        delta_delay = float(sample.get("delta_delay", delay - prev_d) or 0.0)
        delay_accel = float(sample.get("delay_accel", delta_delay - prev_du) or 0.0)
        recent_utils = [h["utilization"] for h in hist[-2:]] + [util]
        rolling_util_3 = float(sample.get("rolling_util_3", sum(recent_utils) / len(recent_utils)) or util)

        hist.append({"utilization": util, "delay": delay, "delta_delay": delta_delay})
        if len(hist) > 10:
            hist.pop(0)

        # Kiểm tra LINK_FAILURE (đứt đường / mất gói 100%) - giao BFD xử lý ngay
        if link_status == "DOWN" or loss >= 100.0 or delay >= 9000.0:
            return {
                "classification": "LINK_FAILURE",
                "congestion_risk": 0.0,
                "prediction": 0,
                "utilization_pct": round(util, 2),
                "delay_ms": round(delay, 3),
                "loss_pct": round(loss, 2),
                "site": site_id,
                "wan_tunnel": wan_tunnel,
                "model_version": self.model_version,
                "threshold": self.decision_threshold,
                "prediction_timestamp": pred_ts,
                "telemetry_timestamp": sample_timestamp or pred_ts,
                "age_seconds": round(age_sec, 2),
                "is_stale": False,
                "reason": f"Đường truyền {wan_tunnel} bị đứt/DOWN (loss={loss}%, delay={delay}ms) — thuộc phạm vi BFD Auto-Failover.",
            }

        if not self.is_loaded:
            raise RuntimeError("Chưa nạp được mô hình Random Forest (congestion_model.pkl).")

        features = self._meta["features"]
        raw_row = {
            "throughput_kbps": throughput,
            "utilization": util,
            "delay": delay,
            "jitter": jitter,
            "packet_loss": loss,
            "queue_drops": float(sample.get("queue_drops", 0.0) or 0.0),
            "queue_overlimits": float(sample.get("queue_overlimits", 0.0) or 0.0),
            "backlog_bytes": float(sample.get("backlog_bytes", 0.0) or 0.0),
            "delta_util": delta_util,
            "delta_delay": delta_delay,
            "delay_accel": delay_accel,
            "rolling_util_3": rolling_util_3,
        }
        clean_row = {f: (0.0 if (raw_row.get(f) is None or np.isnan(float(raw_row.get(f)))) else float(raw_row[f])) for f in features}
        df_row = pd.DataFrame([clean_row], columns=features)

        prob = float(self._model.predict_proba(df_row)[0][1])
        pred = 1 if prob >= self.decision_threshold else 0

        if pred == 1:
            classification = "CONGESTION_RISK"
            reason = (
                f"Random Forest dự báo nguy cơ nghẽn đạt {prob * 100:.1f}% (>= ngưỡng {self.decision_threshold * 100:.0f}%) "
                f"trong chân trời {self.prediction_horizon_sec:.0f}s."
            )
        elif (loss >= 5.0 or delay >= 40.0) and util < 80.0:
            classification = "LINK_DEGRADATION"
            reason = (
                f"Suy hao vật lý đường truyền (delay={delay:.1f}ms, loss={loss:.1f}%) nhưng tải thấp ({util:.1f}%) "
                f"và RF prob={prob * 100:.1f}% < ngưỡng nghẽn."
            )
        else:
            classification = "NORMAL"
            reason = f"Đường truyền khỏe mạnh (RF prob={prob * 100:.1f}%, delay={delay:.1f}ms, loss={loss:.1f}%)."

        return {
            "classification": classification,
            "congestion_risk": round(prob, 4),
            "prediction": pred,
            "utilization_pct": round(util, 2),
            "delay_ms": round(delay, 3),
            "loss_pct": round(loss, 2),
            "site": site_id,
            "wan_tunnel": wan_tunnel,
            "model_version": self.model_version,
            "threshold": self.decision_threshold,
            "prediction_timestamp": pred_ts,
            "telemetry_timestamp": sample_timestamp or pred_ts,
            "age_seconds": round(age_sec, 2),
            "is_stale": False,
            "features_used": clean_row,
            "reason": reason,
        }
