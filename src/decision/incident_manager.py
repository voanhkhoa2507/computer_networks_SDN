"""
incident_manager.py
===================
Quản lý sự cố mạng (Incident Management) và Điều phối Tự động có Giám sát (Controlled Autonomous Remediation).
Tích hợp trực tiếp mô hình Random Forest, sinh đa phương án qua PolicyValidator & Ranking,
duy trì countdown bền vững ở backend, và thi hành cổng an toàn 10 điều kiện trước khi tự động thực thi.
"""

import os
import json
import threading
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime, timedelta

from .schemas import (
    Incident,
    IncidentSeverity,
    IncidentStatus,
    DecisionMode,
    ProposalState,
    ExecutionMode,
)
from .execution_gateway import ExecutionGateway
from .audit_logger import AuditLogger
from .ml_predictor import Phase1CongestionPredictor
from intent.schemas import StructuredIntent, IntentDomain, IntentOperation, IntentStatus, ValidationStatus
from intent.context_collector import ContextCollector
from intent.policy_validator import PolicyValidator
from intent.candidate_ranking import CandidateRanking
from intent.schemas import CandidateProposal, CandidateProposalSet, RiskLevel
import automation_service as auto_svc

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INCIDENTS_FILE = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "data", "decision", "incidents.json"))

# Chỉ các hành động chuyển tuyến TẠM THỜI có kiểm soát mới nằm trong Allowlist tự động!
AUTONOMOUS_ALLOWLIST = {"TEMPORARY_CONGESTION_STEERING"}


class IncidentManager:
    """Quản lý vòng đời sự cố mạng, sinh đa phương án ứng cứu và điều phối tự động có kiểm soát."""

    def __init__(
        self,
        storage_path: str = INCIDENTS_FILE,
        execution_gateway: Optional[ExecutionGateway] = None,
        default_mode: str = DecisionMode.APPROVAL_REQUIRED,
        audit_logger: Optional[AuditLogger] = None,
        predictor: Optional[Phase1CongestionPredictor] = None,
    ):
        self.storage_path = storage_path
        self.gateway = execution_gateway or ExecutionGateway()
        self.default_mode = default_mode
        self.audit_logger = audit_logger or AuditLogger()
        self.predictor = predictor or Phase1CongestionPredictor()
        self.collector = getattr(self.gateway, "collector", None) or ContextCollector()
        self.validator = PolicyValidator(self.collector)
        self.ranking = CandidateRanking()
        self._lock = threading.RLock()
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        if not os.path.exists(self.storage_path):
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump({}, f, ensure_ascii=False, indent=2)

    # ─────────────────────────────────────────────────────────
    # 1. KIỂM TRA ĐỘ TƯƠI TELEMETRY (THEO CHÂN TRỜI DỰ BÁO 15s)
    # ─────────────────────────────────────────────────────────
    def check_telemetry_freshness(self, max_age_seconds: Optional[float] = None) -> Dict[str, Any]:
        """
        Kiểm tra độ tươi mới của Telemetry từ data/sdwan_status.json.
        Mặc định max_age_seconds = 30s cho tương thích giám sát, còn cổng tự động dùng
        predictor.autonomous_freshness_limit_sec (12.0s < 15.0s prediction horizon).
        """
        effective_limit = max_age_seconds if max_age_seconds is not None else 30.0
        auto_limit = self.predictor.autonomous_freshness_limit_sec
        status_path = os.path.join(self.collector.data_dir, "sdwan_status.json")
        if not os.path.exists(status_path):
            return {
                "is_stale": True,
                "is_autonomous_fresh": False,
                "age_seconds": 999999.0,
                "last_update": None,
                "telemetry_running": False,
                "gns3_connected": False,
                "tunnels": {},
            }
        try:
            with open(status_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            last_upd_str = data.get("last_update")
            if not last_upd_str:
                return {
                    "is_stale": True,
                    "is_autonomous_fresh": False,
                    "age_seconds": 999999.0,
                    "last_update": None,
                    "telemetry_running": False,
                    "gns3_connected": False,
                    "tunnels": {},
                }
            last_dt = datetime.strptime(last_upd_str, "%Y-%m-%d %H:%M:%S")
            age = max(0.0, (datetime.now() - last_dt).total_seconds())
            is_stale = age > effective_limit
            is_auto_fresh = age <= auto_limit

            tunnels = data.get("tunnels", {})
            gns3_connected = any(t.get("status") == "UP" for t in tunnels.values()) if tunnels else False

            return {
                "is_stale": is_stale,
                "is_autonomous_fresh": is_auto_fresh,
                "autonomous_limit_seconds": auto_limit,
                "age_seconds": round(age, 2),
                "last_update": last_upd_str,
                "telemetry_running": not is_stale,
                "gns3_connected": gns3_connected and not is_stale,
                "tunnels": tunnels,
            }
        except Exception as e:
            return {
                "is_stale": True,
                "is_autonomous_fresh": False,
                "age_seconds": 999999.0,
                "last_update": None,
                "telemetry_running": False,
                "gns3_connected": False,
                "tunnels": {},
                "error": str(e),
            }

    # ─────────────────────────────────────────────────────────
    # 2. TÍCH HỢP TRỰC TIẾP MÔ HÌNH RANDOM FOREST
    # ─────────────────────────────────────────────────────────
    def ingest_telemetry_sample(
        self,
        site_id: str,
        wan_tunnel: str,
        sample: Optional[Dict[str, Any]],
        sample_timestamp: Optional[str] = None,
        lead_time_seconds: int = 30,
    ) -> Dict[str, Any]:
        """Chạy suy luận trực tiếp bằng mô hình Random Forest và xử lý theo 6 trạng thái."""
        eval_res = self.predictor.evaluate_telemetry_sample(
            site_id=site_id,
            wan_tunnel=wan_tunnel,
            sample=sample,
            sample_timestamp=sample_timestamp,
        )
        cls_state = eval_res["classification"]

        if cls_state == "CONGESTION_RISK":
            inc = self.ingest_congestion_prediction(
                wan_tunnel=wan_tunnel,
                congestion_risk=eval_res["congestion_risk"],
                utilization_pct=eval_res.get("utilization_pct", 0.0),
                lead_time_seconds=lead_time_seconds,
                model_version=eval_res["model_version"],
                telemetry_timestamp=eval_res.get("telemetry_timestamp"),
                site_id=site_id,
                classification=cls_state,
                extra_evidence=eval_res,
            )
            return {"evaluation": eval_res, "incident": inc}

        if cls_state in ("NORMAL", "LINK_DEGRADATION", "LINK_FAILURE"):
            resolved = self.ingest_congestion_prediction(
                wan_tunnel=wan_tunnel,
                congestion_risk=eval_res["congestion_risk"],
                utilization_pct=eval_res.get("utilization_pct", 0.0),
                lead_time_seconds=lead_time_seconds,
                model_version=eval_res["model_version"],
                telemetry_timestamp=eval_res.get("telemetry_timestamp"),
                site_id=site_id,
                classification=cls_state,
                extra_evidence=eval_res,
            )
            return {"evaluation": eval_res, "incident": resolved}

        # TELEMETRY_MISSING hoặc TELEMETRY_STALE -> Ghi audit nếu có incident đang chờ và không tạo hành động
        self.audit_logger.log(
            event_type="TELEMETRY_GUARD",
            description=f"{cls_state} cho {site_id}/{wan_tunnel}: {eval_res.get('reason')}",
            details=eval_res,
        )
        return {"evaluation": eval_res, "incident": None}

    def evaluate_live_telemetry(self) -> List[Dict[str, Any]]:
        """Đọc trực tiếp data/sdwan_status.json và chấm điểm Random Forest cho từng tunnel."""
        rt = self.collector.get_runtime_sdwan_status()
        if not rt or not rt.get("tunnels"):
            return [{"classification": "TELEMETRY_MISSING", "reason": "Chưa có dữ liệu trong data/sdwan_status.json"}]

        last_upd = rt.get("last_update")
        results = []
        for tname, tdata in rt.get("tunnels", {}).items():
            # Đọc site đầu tiên chứa tunnel này từ sdwan_sites.yaml
            target_site = "hq"
            for sid, sdata in self.collector.get_existing_sites().items():
                for edge in sdata.get("edges", []):
                    if any(t.get("name") == tname for t in edge.get("tunnels", [])):
                        target_site = sid
                        break
            res = self.ingest_telemetry_sample(
                site_id=target_site,
                wan_tunnel=tname,
                sample=tdata,
                sample_timestamp=last_upd,
            )
            results.append(res)
        return results

    # ─────────────────────────────────────────────────────────
    # 3. SINH ĐA PHƯƠNG ÁN ỨNG CỨU ĐƯỢC KIỂM ĐỊNH (MULTI-CANDIDATE REMEDIATION)
    # ─────────────────────────────────────────────────────────
    def _build_remediation_candidates(
        self,
        inc_id: str,
        site_id: str,
        congested_tunnel: str,
        evidence: Dict[str, Any],
        freshness: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """
        Sinh 2-3 phương án ứng cứu thực chất, không trùng lặp dựa trên topology & trạng thái WAN thật:
          - Chuyển nhóm mạng sắp chạm ngưỡng SLA sang WAN dự phòng (TEMPORARY_CONGESTION_STEERING - Allowlist).
          - Chuyển nhóm mạng ưu tiên thấp / tải nền để nhường băng thông (khi site có >= 3 subnet phân tầng).
          - Chuyển toàn bộ các mạng đang đi qua tunnel nghẽn sang WAN dự phòng (FULL_TUNNEL_OFFLOAD - Admin duyệt).
        """
        sites_cfg = self.collector.get_existing_sites()
        site_obj = sites_cfg.get(site_id, {})
        subnets = site_obj.get("lan_subnets", [])
        tunnels_runtime = freshness.get("tunnels", {})

        # Xác định màu WAN bị nghẽn & màu WAN dự phòng đang UP từ sdwan_sites.yaml
        congested_color = None
        backup_tunnel = None
        backup_color = None
        site_edges = site_obj.get("edges", [])
        if not site_edges:
            for _, sdata in sites_cfg.items():
                for ed in sdata.get("edges", []):
                    for t in ed.get("tunnels", []):
                        if t.get("name") == congested_tunnel:
                            congested_color = t.get("color")

        for ed in site_edges:
            for t in ed.get("tunnels", []):
                if t.get("name") == congested_tunnel:
                    congested_color = t.get("color")
                else:
                    rt_info = tunnels_runtime.get(t.get("name"), {})
                    if rt_info.get("status", "UP") == "UP" and not backup_tunnel:
                        backup_tunnel = t.get("name")
                        backup_color = t.get("color")

        if not backup_tunnel:
            for _, sdata in sites_cfg.items():
                for ed in sdata.get("edges", []):
                    for t in ed.get("tunnels", []):
                        if t.get("name") != congested_tunnel and tunnels_runtime.get(t.get("name"), {}).get("status", "UP") == "UP":
                            backup_tunnel = t.get("name")
                            backup_color = t.get("color")
                            break
                    if backup_tunnel:
                        break
                if backup_tunnel:
                    break

        congested_color = congested_color or ("mpls" if "mpls" in congested_tunnel else "public-internet")
        backup_tunnel = backup_tunnel or ("tun-inet" if congested_color == "mpls" else "tun-mpls")
        backup_color = backup_color or ("public-internet" if congested_color == "mpls" else "mpls")

        if not subnets:
            return []

        # Lấy trạng thái tunnel hiện tại của từng subnet tại site từ runtime telemetry
        rt_status = self.collector.get_runtime_sdwan_status()
        rt_sub_tun = {
            s.get("prefix"): s.get("current_tunnel")
            for s in rt_status.get("subnets", [])
            if s.get("site") == site_id and s.get("prefix")
        }
        active_subs = [
            s for s in subnets
            if rt_sub_tun.get(s.get("prefix"), congested_tunnel) == congested_tunnel
        ] or list(subnets)

        default_lat = {"critical": 40.0, "high": 80.0, "normal": 150.0, "low": 300.0}
        prio_rank = {"critical": 0, "high": 1, "normal": 2, "low": 3}
        lat_now = float((tunnels_runtime.get(congested_tunnel) or {}).get("latency_ms", 0.0) or 0.0)

        def _lat_limit(sub: Dict[str, Any]) -> float:
            raw = sub.get("max_latency_ms")
            return float(raw) if raw is not None else default_lat.get(sub.get("priority", "normal"), 150.0)

        # Sắp xếp theo mức độ sát ngưỡng SLA (headroom nhỏ nhất & ưu tiên cao nhất đứng trước)
        sorted_by_sla = sorted(
            active_subs,
            key=lambda s: (_lat_limit(s) - lat_now, prio_rank.get(s.get("priority", "normal"), 2), str(s.get("prefix", ""))),
        )

        # 1) Nhóm mạng sắp chạm ngưỡng SLA (subset chặt chẽ khi có >= 2 subnet)
        near_sla_subs = [
            s for s in sorted_by_sla
            if s.get("priority") in ("critical", "high") or _lat_limit(s) <= 80.0
        ]
        if not near_sla_subs or len(near_sla_subs) >= len(active_subs):
            near_sla_subs = sorted_by_sla[: max(1, len(sorted_by_sla) // 2)] if len(active_subs) >= 2 else list(active_subs)

        near_pfxs = {s["prefix"] for s in near_sla_subs}

        # 2) Nhóm mạng ưu tiên thấp / tải nền để nhường băng thông (chỉ tách riêng khi site >= 3 subnet)
        low_prio_subs: List[Dict[str, Any]] = []
        if len(active_subs) >= 3:
            low_prio_subs = [
                s for s in active_subs
                if s["prefix"] not in near_pfxs and s.get("priority") == "low"
            ]
            if not low_prio_subs:
                low_prio_subs = [s for s in active_subs if s["prefix"] not in near_pfxs]
            # Tránh trùng với full offload nếu near_sla rỗng (không xảy ra nhưng bảo vệ)
            if len(low_prio_subs) >= len(active_subs):
                low_prio_subs = []

        base_hash = self.collector.compute_snapshot_hash()
        devices_all = [e.get("edge_id", "edge") for s in sites_cfg.values() for e in s.get("edges", [])]
        candidates_objs: List[Tuple[CandidateProposal, Dict[str, Any]]] = []
        seen_prefix_sets = set()

        def _summarize_subs(group: List[Dict[str, Any]]) -> str:
            names = [f"{s.get('name', 'VLAN ' + str(s.get('vlan')))} ({s['prefix']})" for s in group]
            if len(names) <= 3:
                return ", ".join(names)
            return ", ".join(names[:3]) + f" (+{len(names) - 3} mạng)"

        def _make_steering_option(
            suffix: str,
            strategy_type: str,
            action_category: str,
            autonomous_allowed: bool,
            group: List[Dict[str, Any]],
            scope_title: str,
            desc_text: str,
            risk_lvl: RiskLevel,
        ):
            pfxs = tuple(s["prefix"] for s in group)
            if not pfxs or pfxs in seen_prefix_sets:
                return
            seen_prefix_sets.add(pfxs)

            lead_sub = group[0]
            lead_pfx = lead_sub["prefix"]
            lead_name = scope_title if len(group) > 1 else lead_sub.get("name", f"VLAN {lead_sub.get('vlan')}")
            lead_lat = _lat_limit(lead_sub)

            intent_ctx = StructuredIntent(
                intent_id=f"INC-INT-{inc_id[-6:]}",
                original_request=scope_title,
                domain=IntentDomain.SDWAN,
                operation=IntentOperation.MODIFY,
                target_site=site_id,
                status=IntentStatus.VALID,
                explicit_parameters={
                    "target_application": lead_name,
                    "source_wan": congested_color,
                    "destination_wan": backup_color,
                    "preferred_wan": backup_color,
                    "change_type": "IMMEDIATE_STEERING",
                    "metric": "latency",
                    "threshold": lead_lat,
                },
            )
            cand = CandidateProposal(
                candidate_id=f"REMED-{inc_id[-8:]}-{suffix}",
                intent_id=intent_ctx.intent_id,
                candidate_name=f"Phương án {suffix}",
                strategy_type=strategy_type,
                description=desc_text,
                base_config_hash=base_hash,
                configuration_diff={
                    "sdwan_sites": {
                        "change_type": "IMMEDIATE_STEERING",
                        "site": site_id,
                        "prefix": lead_pfx,
                        "prefixes": list(pfxs),
                        "vlan": lead_sub.get("vlan"),
                        "vlans": [s.get("vlan") for s in group],
                        "subnet_name": lead_name,
                        "subnets": [
                            {
                                "prefix": s["prefix"],
                                "vlan": s.get("vlan"),
                                "name": s.get("name"),
                                "priority": s.get("priority", "normal"),
                            }
                            for s in group
                        ],
                        "steering_policy": {
                            "traffic_class": lead_name,
                            "primary_wan": congested_color,
                            "failover_wan": backup_color,
                            "target_tunnel": backup_tunnel,
                            "ttl_seconds": 300,
                            "cooldown_seconds": 30,
                        },
                        "sla_delta": {
                            "priority": lead_sub.get("priority", "normal"),
                            "max_latency_ms": lead_lat,
                            "max_loss_pct": 1.0,
                            "violation_limit": 2,
                        },
                    }
                },
                affected_devices=devices_all,
                affected_sites=[site_id],
                preconditions_and_dependencies=[f"Đường hầm đích {backup_tunnel} phải đang UP."],
                advantages=[scope_title],
                risk_level=risk_lvl,
            )
            self.validator.validate_candidate(cand, intent_ctx)
            candidates_objs.append((cand, {
                "incident_id": inc_id,
                "action_category": action_category,
                "autonomous_allowed": autonomous_allowed,
                "telemetry_evidence": evidence,
                "model_prediction": {"risk": evidence.get("congestion_risk"), "model_version": evidence.get("model_version")},
                "impact_scope": scope_title,
                "preconditions": [
                    f"Telemetry tươi mới <= {self.predictor.autonomous_freshness_limit_sec}s"
                    if autonomous_allowed else "Quản trị viên phê duyệt thủ công.",
                    f"Tunnel {backup_tunnel} UP",
                ],
                "expected_outcome": f"Chuyển {len(group)} mạng sang {backup_tunnel}, giải tỏa nghẽn trên {congested_tunnel}.",
                "verification_method": "vtysh show ip route + interface counters + kiểm tra đồng bộ SDWANController",
                "rollback_plan": f"Gỡ override và khôi phục {len(group)} mạng về {congested_tunnel} (nếu UP) qua Dynamic Rollback.",
            }))

        # Option A: Chuyển nhóm mạng sắp chạm ngưỡng SLA
        _make_steering_option(
            suffix="NEARSLA",
            strategy_type="NEAR_SLA_SELECTIVE_STEERING",
            action_category="TEMPORARY_CONGESTION_STEERING",
            autonomous_allowed=True,
            group=near_sla_subs,
            scope_title=f"Chỉ chuyển {len(near_sla_subs)} mạng sát ngưỡng SLA sang {backup_tunnel}: {_summarize_subs(near_sla_subs)}",
            desc_text=f"Chuyển sớm nhóm mạng có ngưỡng SLA chặt ({_summarize_subs(near_sla_subs)}) sang {backup_tunnel} trong 300s trước khi trễ vượt giới hạn.",
            risk_lvl=RiskLevel.LOW,
        )

        # Option B: Chuyển nhóm mạng ưu tiên thấp / tải nền để nhường băng thông
        if low_prio_subs:
            _make_steering_option(
                suffix="LOWPRIO",
                strategy_type="LOW_PRIORITY_OFFLOAD_STEERING",
                action_category="TEMPORARY_CONGESTION_STEERING",
                autonomous_allowed=True,
                group=low_prio_subs,
                scope_title=f"Chuyển {len(low_prio_subs)} mạng tải nền/ưu tiên thấp sang {backup_tunnel}: {_summarize_subs(low_prio_subs)}",
                desc_text=f"Giảm tải cho {congested_tunnel} bằng cách đẩy các mạng tải nền ({_summarize_subs(low_prio_subs)}) sang {backup_tunnel} trong 300s.",
                risk_lvl=RiskLevel.LOW,
            )

        # Option C: Chuyển toàn bộ các mạng đang chạy trên tunnel nghẽn
        if len(active_subs) >= 2:
            _make_steering_option(
                suffix="ALL",
                strategy_type="FULL_TUNNEL_STEERING",
                action_category="FULL_TUNNEL_OFFLOAD",
                autonomous_allowed=False,
                group=active_subs,
                scope_title=f"Chuyển toàn bộ {len(active_subs)}/{len(subnets)} mạng từ {congested_tunnel} sang {backup_tunnel}",
                desc_text=f"Chuyển toàn bộ các mạng tại '{site_id}' khỏi {congested_tunnel} sang {backup_tunnel} trong 300s để tránh gián đoạn diện rộng.",
                risk_lvl=RiskLevel.MEDIUM,
            )

        # Xếp hạng toàn bộ phương án qua MCDA CandidateRanking
        if candidates_objs:
            rank_intent = StructuredIntent(
                intent_id=f"INC-INT-{inc_id[-6:]}",
                original_request=f"Ứng cứu nghẽn {congested_tunnel}",
                domain=IntentDomain.SDWAN,
                operation=IntentOperation.MODIFY,
                target_site=site_id,
                status=IntentStatus.VALID,
                explicit_parameters={
                    "source_wan": congested_color,
                    "destination_wan": backup_color,
                    "preferred_wan": backup_color,
                    "change_type": "IMMEDIATE_STEERING",
                },
            )
            to_rank = [c for c, _ in candidates_objs]
            pset = CandidateProposalSet(
                intent_id=rank_intent.intent_id,
                original_request=rank_intent.original_request,
                base_config_hash=base_hash,
                candidates=to_rank,
                total_generated=len(to_rank),
            )
            self.ranking.rank_candidates(pset, rank_intent)

        out_list: List[Dict[str, Any]] = []
        for c, meta_extra in candidates_objs:
            d = c.to_dict()
            d.update(meta_extra)
            out_list.append(d)
        out_list.sort(key=lambda x: (not x.get("autonomous_allowed", False), -float(x.get("ranking_score", 0.0))))
        for idx, item in enumerate(out_list):
            letter = chr(ord("A") + idx)
            item["candidate_name"] = f"Phương án {letter}"
        return out_list

    # ─────────────────────────────────────────────────────────
    # 4. TIẾP NHẬN DỰ BÁO & QUẢN LÝ INCIDENT
    # ─────────────────────────────────────────────────────────
    def ingest_congestion_prediction(
        self,
        wan_tunnel: str,
        congestion_risk: float,
        utilization_pct: float,
        lead_time_seconds: int = 30,
        model_version: str = "rf_real_v1",
        telemetry_timestamp: Optional[str] = None,
        site_id: str = "hq",
        classification: Optional[str] = None,
        extra_evidence: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Tiếp nhận kết quả dự báo nghẽn từ mô hình ML (ngưỡng production từ metadata = 0.40,
        và tương thích với các giá trị test >= 0.50).
        Sinh đa phương án ứng cứu và lưu deadline bền vững ở backend.
        """
        threshold = self.predictor.decision_threshold
        with self._lock:
            incidents = self._read_all()
            inc_id = f"INC-CONGESTION-{wan_tunnel.upper()}"
            freshness = self.check_telemetry_freshness(max_age_seconds=30.0)
            pred_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            telemetry_time = telemetry_timestamp or freshness.get("last_update") or pred_time

            if congestion_risk >= threshold and classification not in ("LINK_FAILURE", "LINK_DEGRADATION"):
                is_stale_flag = freshness["is_stale"]
                deadline_dt = datetime.now() + timedelta(seconds=lead_time_seconds)
                deadline = deadline_dt.strftime("%Y-%m-%d %H:%M:%S")

                evidence = {
                    "site": site_id,
                    "wan_tunnel": wan_tunnel,
                    "classification": classification or "CONGESTION_RISK",
                    "congestion_risk": round(congestion_risk, 4),
                    "model_threshold": threshold,
                    "utilization_pct": round(utilization_pct, 2),
                    "lead_time_seconds": lead_time_seconds,
                    "model_version": model_version,
                    "timestamp": pred_time,
                    "telemetry_timestamp": telemetry_time,
                    "telemetry_age_seconds": freshness.get("age_seconds", 0.0),
                    "is_stale": is_stale_flag,
                }
                if extra_evidence:
                    evidence.update({k: v for k, v in extra_evidence.items() if k not in evidence})

                remediation_candidates = self._build_remediation_candidates(inc_id, site_id, wan_tunnel, evidence, freshness)
                top_cand = next((c for c in remediation_candidates if c.get("autonomous_allowed") and c.get("validation_status") == "VALID"), None)
                if not top_cand and remediation_candidates:
                    top_cand = remediation_candidates[0]

                if is_stale_flag:
                    init_status = IncidentStatus.STALE
                    init_severity = IncidentSeverity.LOW
                    desc = (
                        f"[DỮ LIỆU CŨ - STALE] Mô hình AI ({model_version}) báo nguy cơ {congestion_risk * 100:.1f}%, "
                        f"nhưng dữ liệu telemetry đã mất cập nhật ({freshness['age_seconds']}s > 30s). "
                        f"Treo cảnh báo và tạm dừng tự động thực thi để bảo đảm an toàn mạng."
                    )
                else:
                    init_status = IncidentStatus.PENDING_DECISION
                    init_severity = IncidentSeverity.HIGH if congestion_risk >= 0.80 else IncidentSeverity.MEDIUM
                    desc = (
                        f"Mô hình AI ({model_version}) dự báo nguy cơ nghẽn đạt {congestion_risk * 100:.1f}% "
                        f"trên đường truyền {wan_tunnel} ({site_id.upper()}, tải: {utilization_pct:.1f}%). "
                        f"Sinh {len(remediation_candidates)} phương án ứng cứu. Thời gian chờ phản hồi: {lead_time_seconds}s."
                    )

                incident = Incident(
                    incident_id=inc_id,
                    source="CONGESTION_PREDICTION",
                    title=f"Cảnh báo Dự báo sớm Nghẽn Mạng trên đường truyền {wan_tunnel}",
                    description=desc,
                    severity=init_severity,
                    status=init_status,
                    evidence=evidence,
                    detected_at=pred_time,
                    deadline_at=deadline,
                    deadline_seconds_remaining=float(lead_time_seconds) if not is_stale_flag else 0.0,
                    decision_mode=self.default_mode,
                    recommended_candidate_id=top_cand.get("candidate_id") if top_cand else None,
                    last_telemetry_timestamp=telemetry_time,
                    is_stale=is_stale_flag,
                    prediction_timestamp=pred_time,
                )
                inc_dict = incident.to_dict()
                inc_dict["deadline_epoch"] = deadline_dt.timestamp()
                inc_dict["remediation_candidates"] = remediation_candidates
                inc_dict["auto_execution_count"] = 0
                inc_dict["admin_rejected"] = False

                incidents[inc_id] = inc_dict
                self._write_all(incidents)

                self.audit_logger.log(
                    event_type="INCIDENT_TRIGGER",
                    description=f"Phát hiện nguy cơ nghẽn ({congestion_risk*100:.1f}%) trên {wan_tunnel}. Stale={is_stale_flag}.",
                    incident_id=inc_id,
                    details={"evidence": evidence, "candidates_count": len(remediation_candidates)},
                )
                return inc_dict

            else:
                if inc_id in incidents and incidents[inc_id]["status"] in [IncidentStatus.PENDING_DECISION, IncidentStatus.STALE]:
                    incidents[inc_id]["status"] = IncidentStatus.RESOLVED
                    incidents[inc_id]["resolution_notes"] = (
                        f"Nguy cơ nghẽn đã tự động giải tỏa ({congestion_risk*100:.1f}% < {threshold*100:.0f}% / {classification or 'NORMAL'})."
                    )
                    incidents[inc_id]["deadline_seconds_remaining"] = 0.0
                    self._write_all(incidents)
                    self.audit_logger.log(
                        event_type="INCIDENT_RESOLVED",
                        description=f"Sự cố {inc_id} đã được tự động giải tỏa do lưu lượng trở về an toàn.",
                        incident_id=inc_id,
                    )
                    return incidents[inc_id]

            return None

    # ─────────────────────────────────────────────────────────
    # 5. CỔNG KIỂM TRA 10 ĐIỀU KIỆN AN TOÀN CHO CONDITIONAL_AUTONOMOUS
    # ─────────────────────────────────────────────────────────
    def _check_autonomous_safety_gate(
        self,
        inc: Dict[str, Any],
        freshness: Dict[str, Any],
        strict_freshness: bool = True,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Kiểm tra đủ 10 điều kiện an toàn trước khi tự động thực thi khi hết hạn:
          1. Chế độ phải là CONDITIONAL_AUTONOMOUS
          2. Incident chưa bị Admin reject/resolve
          3. Có phương án ứng cứu thuộc AUTONOMOUS_ALLOWLIST
          4. Telemetry tươi mới & đáng tin cậy (12s cho tự động; không stale)
          5. Nguy cơ nghẽn vẫn còn tồn tại
          6. Candidate chưa bị STALE (hash cấu hình hiện tại khớp)
          7. WAN đích dự phòng đang UP & khỏe mạnh
          8. Candidate đã vượt qua PolicyValidator 5 tầng (VALID)
          9. Execution lock không bị chiếm bởi tiến trình khác
          10. Có rollback_plan hợp lệ & auto_execution_count < 1
        """
        if inc.get("decision_mode") != DecisionMode.CONDITIONAL_AUTONOMOUS:
            return False, "Không ở chế độ CONDITIONAL_AUTONOMOUS.", None

        if inc.get("admin_rejected"):
            return False, "Admin đã từ chối xử lý sự cố này trước đó.", None

        if int(inc.get("auto_execution_count", 0)) >= 1:
            return False, "Sự cố này đã từng được tự động thực thi (chặn thực thi lặp).", None

        # Kiểm tra độ tươi mới Telemetry
        if freshness.get("is_stale", True):
            return False, f"Telemetry đã stale ({freshness.get('age_seconds')}s).", None
        if strict_freshness and not freshness.get("is_autonomous_fresh", False):
            limit_s = freshness.get("autonomous_limit_seconds", 12.0)
            return False, f"Telemetry quá cũ cho quyết định tự động ({freshness.get('age_seconds')}s > {limit_s}s).", None

        # Tìm phương án tự động ưu tiên
        cands = inc.get("remediation_candidates", [])
        target_cid = inc.get("recommended_candidate_id")
        chosen = next((c for c in cands if c.get("candidate_id") == target_cid), None)
        if not chosen and cands:
            chosen = cands[0]
        if not chosen:
            return False, "Không có phương án ứng cứu nào gắn với sự cố.", None

        if chosen.get("action_category") not in AUTONOMOUS_ALLOWLIST or not chosen.get("autonomous_allowed"):
            return False, f"Hành động '{chosen.get('action_category')}' không nằm trong Allowlist tự động.", chosen

        if chosen.get("validation_status") != ValidationStatus.VALID:
            errs = "; ".join((chosen.get("validation_details") or {}).get("error_messages", []))
            return False, f"Phương án không ở trạng thái VALID ({chosen.get('validation_status')}): {errs}", chosen

        # Kiểm tra Stale Candidate
        cur_hash = self.collector.compute_snapshot_hash()
        if chosen.get("base_config_hash") != cur_hash:
            return False, "Candidate đã bị STALE do cấu hình nền thay đổi trước thời điểm timeout.", chosen

        # Kiểm tra đường truyền đích đang UP
        tgt_tun = chosen.get("configuration_diff", {}).get("sdwan_sites", {}).get("steering_policy", {}).get("target_tunnel")
        tunnels_rt = freshness.get("tunnels", {})
        if tgt_tun and tgt_tun in tunnels_rt:
            t_st = tunnels_rt[tgt_tun]
            if t_st.get("status") != "UP" or float(t_st.get("loss_pct", 0.0)) >= 100.0 or float(t_st.get("latency_ms", 0.0)) >= 9999.0:
                return False, f"Đường truyền WAN đích '{tgt_tun}' hiện đang DOWN/không đạt điều kiện ({t_st}).", chosen

        if not chosen.get("rollback_plan"):
            return False, "Phương án thiếu Rollback Plan hợp lệ.", chosen

        if getattr(self.gateway, "_execution_lock", None) and self.gateway._execution_lock.locked():
            return False, "ExecutionGateway đang bận thực thi một tác vụ khác.", chosen

        return True, "Đạt toàn bộ 10 điều kiện an toàn tự động thực thi.", chosen

    def evaluate_deadlines(self, dry_run_only: bool = True) -> List[Dict[str, Any]]:
        """Kiểm tra countdown ở Backend (chạy liên tục độc lập với trình duyệt)."""
        with self._lock:
            incidents = self._read_all()
            freshness = self.check_telemetry_freshness(max_age_seconds=30.0)
            now = datetime.now()
            now_epoch = now.timestamp()
            actions_taken: List[Dict[str, Any]] = []

            for inc_id, inc in incidents.items():
                if inc["status"] != IncidentStatus.PENDING_DECISION:
                    continue

                remaining = -1.0
                if inc.get("deadline_epoch") is not None:
                    remaining = float(inc["deadline_epoch"]) - now_epoch
                    inc["deadline_seconds_remaining"] = max(0.0, round(remaining, 1))
                elif inc.get("deadline_at"):
                    try:
                        d_dt = datetime.strptime(inc["deadline_at"], "%Y-%m-%d %H:%M:%S")
                        remaining = (d_dt - now).total_seconds()
                        inc["deadline_seconds_remaining"] = max(0.0, round(remaining, 1))
                    except Exception:
                        remaining = -1.0

                # 1. Nếu Telemetry bị stale -> chuyển sang STALE, TUYỆT ĐỐI không auto-execute
                if freshness.get("is_stale", False):
                    inc["is_stale"] = True
                    inc["status"] = IncidentStatus.STALE
                    inc["resolution_notes"] = (
                        f"Dữ liệu Telemetry bị mất cập nhật ({freshness.get('age_seconds', 999)}s > 30s). Tạm dừng xử lý tự động."
                    )
                    self.audit_logger.log(
                        event_type="INCIDENT_STALE",
                        description=f"Sự cố {inc_id} chuyển sang STALE do mất kết nối Telemetry.",
                        incident_id=inc_id,
                    )
                    actions_taken.append({
                        "incident_id": inc_id,
                        "action": "SUSPENDED_DUE_TO_STALE_DATA",
                        "status": "STALE",
                    })
                    continue

                # 2. Khi hết hạn Deadline
                if remaining <= 0:
                    mode = inc.get("decision_mode", DecisionMode.APPROVAL_REQUIRED)
                    if mode == DecisionMode.CONDITIONAL_AUTONOMOUS:
                        gate_ok, gate_reason, chosen = self._check_autonomous_safety_gate(
                            inc, freshness, strict_freshness=(not dry_run_only)
                        )
                        if not gate_ok:
                            inc["status"] = IncidentStatus.BLOCKED
                            inc["resolution_notes"] = f"TỰ ĐỘNG BỊ CHẶN: {gate_reason}"
                            self.audit_logger.log(
                                event_type="AUTONOMOUS_BLOCKED",
                                description=f"Chặn tự động thực thi cho {inc_id}: {gate_reason}",
                                incident_id=inc_id,
                                status="BLOCKED",
                            )
                            actions_taken.append({
                                "incident_id": inc_id,
                                "action": "AUTO_REMEDIATION_BLOCKED",
                                "status": IncidentStatus.BLOCKED,
                                "reason": gate_reason,
                            })
                            continue

                        # Chuyển trạng thái nguyên tử & tăng biến đếm chống lặp
                        inc["status"] = IncidentStatus.AUTO_EXECUTING
                        inc["auto_execution_count"] = int(inc.get("auto_execution_count", 0)) + 1
                        inc["resolution_notes"] = f"Hết hạn chờ (Timeout): {gate_reason} -> Tự động kích hoạt {chosen['candidate_id']}."

                        exec_mode = ExecutionMode.DRY_RUN if dry_run_only else ExecutionMode.LIVE_EXECUTION
                        job = self.gateway.execute_candidate(
                            chosen,
                            mode=exec_mode,
                            user="autonomous_engine",
                            authorized_autonomous=True,
                        )
                        inc["applied_job_id"] = job.job_id

                        self.audit_logger.log(
                            event_type="AUTONOMOUS_DECISION",
                            description=f"Hết hạn không phản hồi: Tự động thực thi [{chosen['candidate_id']}] ({exec_mode}).",
                            incident_id=inc_id,
                            candidate_id=chosen["candidate_id"],
                            job_id=job.job_id,
                            details={"reason": gate_reason, "job_state": job.state},
                        )
                        actions_taken.append({
                            "incident_id": inc_id,
                            "action": "AUTO_REMEDIATION_TRIGGERED",
                            "mode": exec_mode,
                            "job_id": job.job_id,
                            "job_state": job.state,
                        })
                    else:
                        inc["status"] = IncidentStatus.EXPIRED
                        inc["resolution_notes"] = (
                            "Hết thời gian chờ (Timeout): Không có phê duyệt từ Admin. Giữ nguyên trạng thái để SD-WAN reactive xử lý."
                        )
                        self.audit_logger.log(
                            event_type="INCIDENT_EXPIRED",
                            description=f"Sự cố {inc_id} đã hết hạn chờ phê duyệt. Không tự ý thay đổi mạng.",
                            incident_id=inc_id,
                        )
                        actions_taken.append({
                            "incident_id": inc_id,
                            "action": "EXPIRED_WITHOUT_ACTION",
                            "status": "EXPIRED",
                        })

            self._write_all(incidents)
            return actions_taken

    # ─────────────────────────────────────────────────────────
    # 6. ADMIN PHÊ DUYỆT / TỪ CHỐI PHƯƠNG ÁN SỰ CỐ (ATOMIC LOCK)
    # ─────────────────────────────────────────────────────────
    def approve_incident_remediation(
        self,
        incident_id: str,
        candidate_id: Optional[str] = None,
        user: str = "admin",
        mode: str = ExecutionMode.LIVE_EXECUTION,
    ) -> Dict[str, Any]:
        """Admin chọn & phê duyệt một phương án khắc phục cho Incident (ngăn race condition với Timeout)."""
        with self._lock:
            incidents = self._read_all()
            if incident_id not in incidents:
                raise ValueError(f"Không tìm thấy Incident '{incident_id}'.")
            inc = incidents[incident_id]
            if inc["status"] not in (IncidentStatus.PENDING_DECISION, IncidentStatus.EXPIRED, IncidentStatus.BLOCKED):
                raise ValueError(f"Incident '{incident_id}' đang ở trạng thái '{inc['status']}', không thể phê duyệt lại.")

            cands = inc.get("remediation_candidates", [])
            chosen = next((c for c in cands if c.get("candidate_id") == (candidate_id or inc.get("recommended_candidate_id"))), None)
            if not chosen:
                raise ValueError(f"Không tìm thấy phương án '{candidate_id}' thuộc Incident '{incident_id}'.")

            if chosen.get("action_category") == "HOLD_AND_MONITOR":
                inc["status"] = IncidentStatus.RESOLVED
                inc["resolution_notes"] = f"Admin [{user}] chọn giữ nguyên tuyến & theo dõi (Hold & Monitor)."
                self._write_all(incidents)
                return {"incident": inc, "job": None}

            # Đánh dấu APPROVED nguyên tử trước khi chạy Gateway
            inc["status"] = IncidentStatus.APPROVED
            inc["approved_by"] = user
            inc["auto_execution_count"] = int(inc.get("auto_execution_count", 0)) + 1
            self._write_all(incidents)

            chosen_exec = dict(chosen)
            chosen_exec["state"] = ProposalState.APPROVED
            chosen_exec["approved_by"] = user
            job = self.gateway.execute_candidate(chosen_exec, mode=mode, user=user)

            incidents = self._read_all()
            inc = incidents[incident_id]
            inc["applied_job_id"] = job.job_id
            inc["status"] = IncidentStatus.MITIGATED if job.state == ProposalState.SUCCEEDED else IncidentStatus.PENDING_DECISION
            inc["resolution_notes"] = f"Admin [{user}] phê duyệt {chosen['candidate_id']} ({mode}) -> {job.state}."
            self._write_all(incidents)

            self.audit_logger.log(
                event_type="INCIDENT_ADMIN_APPROVED",
                description=inc["resolution_notes"],
                user=user,
                incident_id=incident_id,
                candidate_id=chosen["candidate_id"],
                job_id=job.job_id,
            )
            return {"incident": inc, "job": job.to_dict()}

    def reject_incident(self, incident_id: str, reason: str = "Admin hủy xử lý", user: str = "admin") -> Dict[str, Any]:
        """Admin từ chối/hủy Incident trước khi hết hạn -> chặn tuyệt đối tự động thực thi."""
        with self._lock:
            incidents = self._read_all()
            if incident_id not in incidents:
                raise ValueError(f"Không tìm thấy Incident '{incident_id}'.")
            inc = incidents[incident_id]
            if inc["status"] in (IncidentStatus.AUTO_EXECUTING, IncidentStatus.APPROVED, IncidentStatus.MITIGATED):
                raise ValueError(f"Không thể hủy Incident đang ở trạng thái '{inc['status']}'.")
            inc["status"] = IncidentStatus.CANCELLED
            inc["admin_rejected"] = True
            inc["deadline_seconds_remaining"] = 0.0
            inc["resolution_notes"] = f"Admin [{user}] đã từ chối/hủy: {reason}"
            self._write_all(incidents)
            self.audit_logger.log(
                event_type="INCIDENT_REJECTED",
                description=inc["resolution_notes"],
                user=user,
                incident_id=incident_id,
            )
            return inc

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._read_all().get(incident_id)

    def list_incidents(self, active_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            self.evaluate_deadlines()
            all_inc = list(self._read_all().values())
            if active_only:
                return [i for i in all_inc if i["status"] in [IncidentStatus.DETECTED, IncidentStatus.PENDING_DECISION]]
            return all_inc

    def set_decision_mode(self, mode: str):
        if mode in [DecisionMode.ADVISORY, DecisionMode.APPROVAL_REQUIRED, DecisionMode.CONDITIONAL_AUTONOMOUS]:
            self.default_mode = mode
            with self._lock:
                incidents = self._read_all()
                changed = False
                for inc in incidents.values():
                    if inc.get("status") == IncidentStatus.PENDING_DECISION:
                        inc["decision_mode"] = mode
                        changed = True
                if changed:
                    self._write_all(incidents)

    def _read_all(self) -> Dict[str, Any]:
        try:
            if os.path.exists(self.storage_path):
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    return json.load(f)
        except Exception:
            pass
        return {}

    def _write_all(self, data: Dict[str, Any]):
        with open(self.storage_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
