"""
routes_phase3.py
================
Flask Blueprint cung cấp toàn bộ REST API cho:
1. Quản trị đa chi nhánh động (Inventory, Sites, Switches, Dynamic WANs, Ports Layout).
2. AI Decision Engine, Approval Workflow, Execution Gateway, Incident Manager & Audit Logs.
"""

import os
import json
import time
import threading
from datetime import datetime
from flask import Blueprint, jsonify, request, session
from typing import Dict, Any

from inventory.inventory_manager import InventoryManager
from inventory.schemas import PortStatus, PortType, SiteStatus
from decision.approval_manager import ApprovalManager
from decision.execution_gateway import ExecutionGateway, ExecutionMode
from decision.incident_manager import IncidentManager
from decision.audit_logger import AuditLogger
from decision.config_drift_detector import ConfigDriftDetector
from decision.schemas import ProposalState, IncidentStatus, DecisionMode
from intent.intent_parser import IntentParser
from intent.context_collector import ContextCollector
from intent.candidate_generator import CandidateGenerator
from intent.policy_validator import PolicyValidator
from intent.candidate_ranking import CandidateRanking

phase3_bp = Blueprint("phase3", __name__)

# Singletons
_audit_logger = AuditLogger()
_context_collector = ContextCollector()
_approval_manager = ApprovalManager(collector=_context_collector, audit_logger=_audit_logger)
_execution_gateway = ExecutionGateway(collector=_context_collector, audit_logger=_audit_logger)
_incident_manager = IncidentManager(audit_logger=_audit_logger, execution_gateway=_execution_gateway)
_config_drift_detector = ConfigDriftDetector(collector=_context_collector, gateway=_execution_gateway, audit_logger=_audit_logger)
_inventory_manager = InventoryManager()

_intent_parser = IntentParser(context_collector=_context_collector)
_candidate_generator = CandidateGenerator(_context_collector)
_policy_validator = PolicyValidator(_context_collector)
_ranking_engine = CandidateRanking()

# Cache candidate dicts in memory for quick lookup
_cached_candidates: Dict[str, Dict[str, Any]] = {}
_deadline_worker_started = False


def _ensure_incident_deadline_worker():
    global _deadline_worker_started
    if _deadline_worker_started:
        return
    _deadline_worker_started = True

    def _loop():
        while True:
            time.sleep(2.0)
            try:
                _incident_manager.evaluate_deadlines(dry_run_only=False)
            except Exception:
                pass

    t = threading.Thread(target=_loop, daemon=True, name="IncidentDeadlineTicker")
    t.start()


@phase3_bp.record_once
def _on_blueprint_register(state):
    _ensure_incident_deadline_worker()


# =====================================================================
# 1. MULTI-SITE INVENTORY APIS
# =====================================================================

@phase3_bp.route("/api/inventory/overview", methods=["GET"])
def api_inventory_overview():
    """
    Trả về tổng quan toàn mạng (Global Network Overview)
    Số site, số switch, số WAN link, số site online/alerting/offline, SD-WAN health %.
    """
    try:
        summary = _inventory_manager.get_live_inventory()
        return jsonify({
            "status": "ok",
            "data": summary.to_dict()
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/inventory/sites", methods=["GET"])
def api_inventory_sites():
    """
    Trả về danh sách tất cả các Site cho Network Selector Dropdown.
    Mỗi site gồm: site_id, name, status, location, total_wans, total_switches.
    """
    try:
        summary = _inventory_manager.get_live_inventory()
        sites_list = [
            {
                "site_id": s.site_id,
                "name": s.name,
                "status": s.status,
                "location": s.location,
                "total_wans": s.total_wans,
                "total_switches": s.total_switches,
                "total_routers": s.total_routers
            }
            for s in summary.sites
        ]
        return jsonify({
            "status": "ok",
            "total": len(sites_list),
            "sites": sites_list
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/inventory/sites/<site_id>", methods=["GET"])
def api_inventory_site_detail(site_id):
    """
    Trả về thông tin chi tiết đầy đủ của một site cụ thể (Switches, WANs, Routers, Subnets).
    """
    try:
        site = _inventory_manager.get_site(site_id)
        if not site:
            return jsonify({"status": "error", "message": f"Site '{site_id}' not found"}), 404
        return jsonify({
            "status": "ok",
            "site": site.to_dict()
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/inventory/sites/<site_id>/switches", methods=["GET"])
def api_inventory_site_switches(site_id):
    """
    Trả về danh sách Switches thuộc site được chọn.
    """
    try:
        site = _inventory_manager.get_site(site_id)
        if not site:
            return jsonify({"status": "error", "message": f"Site '{site_id}' not found"}), 404
        return jsonify({
            "status": "ok",
            "site_id": site_id,
            "switches": [sw.to_dict() for sw in site.switches]
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/inventory/sites/<site_id>/wans", methods=["GET"])
def api_inventory_site_wans(site_id):
    """
    Trả về danh sách WAN Links động cùng các chỉ số Telemetry (latency, loss, jitter, throughput) của site.
    """
    try:
        site = _inventory_manager.get_site(site_id)
        if not site:
            return jsonify({"status": "error", "message": f"Site '{site_id}' not found"}), 404
        return jsonify({
            "status": "ok",
            "site_id": site_id,
            "wan_links": [w.to_dict() for w in site.wan_links]
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/inventory/switches/<int:dpid>/ports", methods=["GET"])
def api_inventory_switch_ports(dpid):
    """
    Trả về bố cục cổng trực quan (2 hàng) của switch:
    - top_row: các cổng số lẻ [1, 3, 5, ...]
    - bottom_row: các cổng số chẵn [2, 4, 6, ...]
    """
    try:
        sw = _inventory_manager.get_switch(dpid)
        if not sw:
            return jsonify({"status": "error", "message": f"Switch DPID {dpid} not found"}), 404

        top_row = [p.to_dict() for p in sw.ports if p.port_no % 2 != 0]
        bottom_row = [p.to_dict() for p in sw.ports if p.port_no % 2 == 0]

        return jsonify({
            "status": "ok",
            "dpid": dpid,
            "name": sw.name,
            "total_ports": sw.total_ports,
            "ports": [p.to_dict() for p in sw.ports],
            "top_row": top_row,
            "bottom_row": bottom_row
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# =====================================================================
# 2. AI DECISION ENGINE & INTENT APIS
# =====================================================================

@phase3_bp.route("/api/decision/intent/parse", methods=["POST"])
def api_decision_intent_parse():
    """
    Tiếp nhận yêu cầu tự nhiên (NL Prompt) từ người dùng.
    Chạy pipeline: Parse Intent -> Collect Context -> Generate Multi-Candidates -> Validate -> Rank -> Tạo Proposals.
    """
    global _cached_candidates
    try:
        data = request.get_json() or {}
        prompt = data.get("prompt", "").strip()

        if not prompt:
            return jsonify({"status": "error", "message": "Vui lòng nhập nội dung Intent!"}), 400

        # Refresh context mỗi lần phân tích Intent mới
        _context_collector.load_full_snapshot(refresh=True)

        # 1. Parse Intent
        intent = _intent_parser.parse(prompt)

        # 2. Generate Candidates
        proposal_set = _candidate_generator.generate_candidates(intent)

        # 3. Validate Candidates
        for cand in proposal_set.candidates:
            _policy_validator.validate_candidate(cand, intent)

        # 4. Rank Candidates
        ranked_set = _ranking_engine.rank_candidates(proposal_set, intent)

        # Lưu cache & đăng ký Proposals vào ApprovalManager
        created_proposals = []
        for cand in ranked_set.candidates:
            cand_dict = cand.to_dict()
            _cached_candidates[cand.candidate_id] = cand_dict
            try:
                proposal = _approval_manager.register_proposal(
                    candidate_dict=cand_dict,
                    intent_dict=intent.to_dict(),
                )
                created_proposals.append(proposal)
            except Exception as pe:
                print(f"[Phase3 API] Warning registering proposal: {pe}")

        return jsonify({
            "status": "ok",
            "intent": intent.to_dict(),
            "summary": ranked_set.summary,
            "candidates_count": len(ranked_set.candidates),
            "valid_count": ranked_set.valid_count,
            "candidates": [c.to_dict() for c in ranked_set.candidates],
            "proposals": created_proposals,
        })
    except Exception as e:
        return jsonify({"status": "error", "message": f"Lỗi xử lý Intent: {str(e)}"}), 500


@phase3_bp.route("/api/decision/proposals", methods=["GET"])
def api_decision_list_proposals():
    """Lấy danh sách các đề xuất (hỗ trợ lọc theo intent_id hoặc latest_only=1)."""
    try:
        intent_id = (request.args.get("intent_id") or "").strip() or None
        latest_only = request.args.get("latest_only", "0").strip() in ("1", "true", "yes")
        proposals = _approval_manager.list_proposals(intent_id=intent_id, latest_only=latest_only)
        return jsonify({
            "status": "ok",
            "proposals": proposals
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/proposals/clear", methods=["POST"])
def api_decision_clear_proposals():
    """Dọn các phương án cũ khỏi danh sách AI Đề xuất (giữ an toàn lịch sử Audit Log)."""
    try:
        removed = _approval_manager.clear_proposals(include_non_executing=True)
        return jsonify({"status": "ok", "removed": removed, "message": f"Đã dọn {removed} phương án cũ."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/proposals/<candidate_id>/approve", methods=["POST"])
def api_decision_approve_proposal(candidate_id):
    """Phê duyệt một phương án (Admin Approval)."""
    try:
        data = request.get_json() or {}
        user = session.get("user", data.get("approved_by", "admin"))

        proposal = _approval_manager.approve_proposal(candidate_id, user=user)
        return jsonify({
            "status": "ok",
            "message": f"Đã phê duyệt đề xuất {candidate_id} thành công!",
            "proposal": proposal
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/proposals/<candidate_id>/reject", methods=["POST"])
def api_decision_reject_proposal(candidate_id):
    """Từ chối một phương án (Admin Rejection)."""
    try:
        data = request.get_json() or {}
        user = session.get("user", data.get("rejected_by", "admin"))
        reason = data.get("reason", "Từ chối bởi quản trị viên")

        proposal = _approval_manager.reject_proposal(candidate_id, reason=reason, user=user)
        return jsonify({
            "status": "ok",
            "message": f"Đã từ chối đề xuất {candidate_id}!",
            "proposal": proposal
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/dry-run/<candidate_id>", methods=["GET"])
def api_decision_dry_run(candidate_id):
    """Tạo bản xem trước chi tiết (Dry-Run Preview) không thay đổi cấu hình mạng."""
    try:
        prop = _approval_manager.get_proposal(candidate_id)
        cand_dict = (prop.get("candidate") or prop) if prop else _cached_candidates.get(candidate_id)
        if not cand_dict:
            return jsonify({"status": "error", "message": f"Candidate '{candidate_id}' not found"}), 404

        dry_run = _execution_gateway.generate_dry_run(cand_dict)
        return jsonify({"status": "ok", "dry_run": dry_run.to_dict()})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/execute/<candidate_id>", methods=["POST"])
def api_decision_execute(candidate_id):
    """
    Thực thi đề xuất qua Execution Gateway (yêu cầu đã APPROVED, chống thực thi lặp).
    """
    try:
        data = request.get_json() or {}
        mode_str = data.get("mode", ExecutionMode.DRY_RUN)
        user = session.get("user", "admin")

        prop = _approval_manager.get_proposal(candidate_id)
        if prop:
            claimed = _approval_manager.claim_for_execution(candidate_id, user=user, execution_mode=mode_str)
            cand_payload = dict(claimed.get("candidate") or claimed)
            cand_payload["state"] = claimed.get("state")
            cand_payload["approved_by"] = claimed.get("approved_by")
        else:
            cand_payload = _cached_candidates.get(candidate_id)

        if not cand_payload:
            return jsonify({"status": "error", "message": f"Candidate '{candidate_id}' not found"}), 404

        try:
            job = _execution_gateway.execute_candidate(
                candidate_dict=cand_payload,
                mode=mode_str,
                user=user,
            )
            if prop and mode_str != ExecutionMode.DRY_RUN:
                _approval_manager.update_execution_outcome(candidate_id, job.state, job.to_dict())
        except Exception:
            if prop and mode_str != ExecutionMode.DRY_RUN:
                # Khôi phục trạng thái APPROVED nếu lỗi trước khi chạy (VD: busy lock)
                proposals = _approval_manager._read_all()
                if candidate_id in proposals and proposals[candidate_id].get("state") == ProposalState.EXECUTING:
                    proposals[candidate_id]["state"] = ProposalState.APPROVED
                    _approval_manager._write_all(proposals)
            raise

        return jsonify({"status": "ok", "job": job.to_dict()})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/rollback", methods=["POST"])
def api_decision_rollback():
    """Rollback một ExecutionJob theo job_id."""
    try:
        data = request.get_json() or {}
        job_id = data.get("job_id", "").strip()
        if not job_id:
            return jsonify({"status": "error", "message": "Thiếu job_id để rollback."}), 400
        user = session.get("user", "admin")
        job_info = _execution_gateway.get_job(job_id)
        res = _execution_gateway.rollback_job(job_id, user=user)
        if job_info and job_info.get("candidate_id"):
            cid = job_info["candidate_id"]
            if _approval_manager.get_proposal(cid):
                _approval_manager.update_execution_outcome(cid, res["state"], _execution_gateway.get_job(job_id) or {})
        return jsonify({"status": "ok" if res["success"] else "error", **res}), (200 if res["success"] else 409)
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/jobs", methods=["GET"])
def api_decision_list_jobs():
    """Trả về lịch sử ExecutionJobs kèm VerificationResult và Rollback state."""
    try:
        limit = int(request.args.get("limit", 20))
        jobs = _execution_gateway.list_jobs()[:limit]
        return jsonify({"status": "ok", "jobs": jobs})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/incidents", methods=["GET"])
def api_decision_list_incidents():
    """Lấy danh sách các sự cố nghẽn mạng từ mô hình ML cùng trạng thái độ tươi dữ liệu."""
    try:
        active_only = request.args.get("active", "false").lower() == "true"
        incidents = _incident_manager.list_incidents(active_only=active_only)
        freshness = _incident_manager.check_telemetry_freshness()
        return jsonify({
            "status": "ok",
            "decision_mode": _incident_manager.default_mode,
            "incidents": incidents,
            "freshness": freshness,
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/incidents/mode", methods=["POST"])
def api_decision_set_mode():
    """Chuyển đổi chế độ ra quyết định: ADVISORY / APPROVAL_REQUIRED / CONDITIONAL_AUTONOMOUS."""
    try:
        data = request.get_json() or {}
        mode = data.get("mode", "")
        if mode not in (DecisionMode.ADVISORY, DecisionMode.APPROVAL_REQUIRED, DecisionMode.CONDITIONAL_AUTONOMOUS):
            return jsonify({"status": "error", "message": f"DecisionMode '{mode}' không hợp lệ."}), 400
        _incident_manager.set_decision_mode(mode)
        _audit_logger.log(
            event_type="DECISION_MODE_CHANGED",
            description=f"Chuyển chế độ Incident Decision Mode sang '{mode}'.",
            user=session.get("user", "admin"),
        )
        return jsonify({"status": "ok", "decision_mode": _incident_manager.default_mode})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/incidents/evaluate-telemetry", methods=["POST"])
def api_decision_evaluate_telemetry():
    """Chạy suy luận Random Forest trực tiếp trên dữ liệu telemetry hiện tại."""
    try:
        results = _incident_manager.evaluate_live_telemetry()
        return jsonify({"status": "ok", "results": results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/incidents/<incident_id>/approve", methods=["POST"])
def api_decision_approve_incident(incident_id):
    """Admin chọn & phê duyệt một phương án ứng cứu cho Incident."""
    try:
        data = request.get_json() or {}
        cid = data.get("candidate_id")
        mode = data.get("mode", ExecutionMode.LIVE_EXECUTION)
        user = session.get("user", "admin")
        res = _incident_manager.approve_incident_remediation(incident_id, candidate_id=cid, user=user, mode=mode)
        return jsonify({"status": "ok", **res})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/incidents/<incident_id>/reject", methods=["POST"])
def api_decision_reject_incident(incident_id):
    """Admin từ chối/hủy Incident trước khi hết hạn timeout."""
    try:
        data = request.get_json() or {}
        reason = data.get("reason", "Quản trị viên hủy xử lý")
        user = session.get("user", "admin")
        inc = _incident_manager.reject_incident(incident_id, reason=reason, user=user)
        return jsonify({"status": "ok", "incident": inc})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/incidents/simulate-alert", methods=["POST"])
def api_decision_simulate_incident():
    """Mô phỏng gửi cảnh báo nghẽn mạng ML (dành cho demo & kiểm thử)."""
    try:
        data = request.get_json() or {}
        link_id = data.get("link_id", "tun-mpls")
        prob = float(data.get("congestion_prob", 0.88))
        util = float(data.get("utilization_pct", 92.5))
        lead_time = int(data.get("lead_time_seconds", 30))

        incident = _incident_manager.ingest_congestion_prediction(
            wan_tunnel=link_id,
            congestion_risk=prob,
            utilization_pct=util,
            lead_time_seconds=lead_time
        )

        if incident:
            return jsonify({
                "status": "ok",
                "message": f"Đã kích hoạt sự cố nghẽn mạng ({link_id}) với xác suất {prob*100:.1f}%!",
                "incident": incident
            })
        else:
            return jsonify({
                "status": "ignored",
                "message": "Xác suất nghẽn dưới ngưỡng 50% hoặc sự cố đã được giải tỏa."
            })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/incidents/<incident_id>/remediate", methods=["POST"])
def api_decision_remediate_incident(incident_id):
    """Kích hoạt khắc phục tự động / bán tự động cho sự cố."""
    try:
        data = request.get_json() or {}
        user = session.get("user", data.get("authorized_by", "admin"))

        results = _incident_manager.evaluate_deadlines(dry_run_only=False)
        return jsonify({
            "status": "ok",
            "message": f"Đã đánh giá thời hạn và kích hoạt ứng cứu sự cố {incident_id}!",
            "results": results
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/drift", methods=["GET"])
def api_decision_get_drift():
    """Trả về danh sách lỗi cấu hình runtime hiện hành."""
    try:
        data = _config_drift_detector.get_findings(active_only=True)
        return jsonify({"status": "ok", **data})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/drift/scan", methods=["POST"])
def api_decision_scan_drift():
    """Quét phát hiện lỗi cấu hình runtime (OVS Flows, Trunk Mismatch, Router Gateway, SD-WAN Route, Telemetry)."""
    try:
        res = _config_drift_detector.scan_runtime_drift(include_router_live=True)
        return jsonify({"status": "ok", **res})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/decision/drift/<finding_id>/remediate", methods=["POST"])
def api_decision_remediate_drift(finding_id):
    """Khắc phục có kiểm soát một lỗi cấu hình được Admin phê duyệt."""
    try:
        user = session.get("user", "admin")
        res = _config_drift_detector.remediate_finding(finding_id, user=user)
        return jsonify({"status": "ok" if res.get("success") else "error", **res}), (200 if res.get("success") else 400)
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/drift/<finding_id>/dismiss", methods=["POST"])
def api_decision_dismiss_drift(finding_id):
    """Bỏ qua cảnh báo lỗi cấu hình."""
    try:
        user = session.get("user", "admin")
        f = _config_drift_detector.dismiss_finding(finding_id, user=user)
        return jsonify({"status": "ok", "finding": f})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@phase3_bp.route("/api/decision/audit-logs", methods=["GET"])
def api_decision_audit_logs():
    """Lấy danh sách nhật ký kiểm toán không thể sửa đổi (Audit Trail)."""
    try:
        limit = int(request.args.get("limit", 50))
        logs = _audit_logger.get_logs(limit)
        return jsonify({
            "status": "ok",
            "count": len(logs),
            "logs": logs
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# =====================================================================
# 3. REALTIME TELEMETRY & SYSTEM HEALTH APIS
# =====================================================================

@phase3_bp.route("/api/system/status", methods=["GET"])
def api_system_status():
    """
    Trả về trạng thái hoạt động tách bạch của hệ thống:
    - telemetry_running: tiến trình thu thập có đang sống và cập nhật hay không
    - recording: chế độ lưu file CSV on/off
    - gns3_connected: kết nối tới các router/tunnel GNS3
    - last_packet_time: thời điểm cập nhật gói tin cuối cùng
    - is_stale: cờ dữ liệu mất cập nhật (>30s)
    - age_seconds: tuổi của gói tin cuối
    """
    try:
        freshness = _incident_manager.check_telemetry_freshness()
        tele_state_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "telemetry_state.json"))
        rec_status = False
        rec_session = "Idle"
        if os.path.exists(tele_state_path):
            try:
                with open(tele_state_path, "r", encoding="utf-8") as f:
                    st = json.load(f)
                    rec_status = bool(st.get("recording", False))
                    rec_session = st.get("session", "Idle")
            except Exception:
                pass

        return jsonify({
            "status": "ok",
            "telemetry_running": freshness.get("telemetry_running", False),
            "recording": rec_status,
            "session": rec_session,
            "gns3_connected": freshness.get("gns3_connected", False),
            "last_packet_time": freshness.get("last_update"),
            "is_stale": freshness.get("is_stale", True),
            "age_seconds": freshness.get("age_seconds", 999999)
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/sdwan/telemetry/live", methods=["GET"])
def api_sdwan_telemetry_live():
    """
    Trả về số liệu Telemetry SD-WAN Live thực tế từ data/sdwan_status.json (không mock, không Math.random).
    Bao gồm metrics từng tunnel, device CPU/queue, bảng phân bổ VLAN/subnet hiện thời, và trạng thái tươi mới.
    """
    try:
        status_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "sdwan_status.json"))
        freshness = _incident_manager.check_telemetry_freshness()

        tunnels_data = {}
        device_telemetry = {}
        subnets_data = []
        history_data = []
        last_update = freshness.get("last_update")

        if os.path.exists(status_path):
            with open(status_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            tunnels_data = raw.get("tunnels", {})
            device_telemetry = raw.get("device_telemetry", {})
            subnets_data = raw.get("subnets", [])
            history_data = raw.get("history", [])
            last_update = raw.get("last_update", last_update)

        return jsonify({
            "status": "ok",
            "data_source": "GNS3_LIVE" if not freshness["is_stale"] else "STALE_CACHE",
            "is_stale": freshness["is_stale"],
            "age_seconds": freshness["age_seconds"],
            "last_update": last_update,
            "tunnels": tunnels_data,
            "device_telemetry": device_telemetry,
            "subnets": subnets_data,
            "history": history_data
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@phase3_bp.route("/api/sdwan/telemetry/historical", methods=["GET"])
def api_sdwan_telemetry_historical():
    """
    Trả về dữ liệu chuỗi thời gian lịch sử thật từ data/sdwan_status.json (history)
    và data/telemetry_dataset.csv (không sinh số ngẫu nhiên).
    """
    try:
        csv_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "telemetry_dataset.csv"))
        status_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "sdwan_status.json"))

        tunnel_history = []
        if os.path.exists(status_path):
            try:
                with open(status_path, "r", encoding="utf-8") as f:
                    s_raw = json.load(f)
                tunnel_history = s_raw.get("history", [])
            except Exception:
                pass

        records = []
        if os.path.exists(csv_path):
            import csv
            from collections import deque
            with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
                header_line = f.readline()
                tail_lines = deque(f, maxlen=1200)
            if header_line and tail_lines:
                reader = csv.DictReader([header_line] + list(tail_lines))
                for r in reader:
                    records.append({
                        "timestamp": r.get("Timestamp", ""),
                        "dpid": r.get("DPID", ""),
                        "switch_name": r.get("Switch_Name", ""),
                        "port": r.get("Port", ""),
                        "rx_kbps": float(r.get("RX_Kbps", 0.0) or 0.0),
                        "tx_kbps": float(r.get("TX_Kbps", 0.0) or 0.0),
                        "flow_count": int(r.get("Flow_Count", 0) or 0)
                    })
        return jsonify({
            "status": "ok",
            "count": len(records),
            "records": records,
            "tunnel_history": tunnel_history
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500
