"""
approval_manager.py
===================
Quản lý vòng đời phê duyệt phương án (Approval Workflow State Machine).
Đảm bảo:
  - Phương án do AI đề xuất chỉ được triển khai khi có phê duyệt hợp lệ (APPROVED).
  - Không thực thi lặp (Single-Execution Idempotency) ngay cả khi 2 Admin cùng bấm duyệt/thực thi.
  - Lưu trữ đầy đủ cả candidate và intent để phục hồi sau restart backend.
"""

import os
import json
import threading
from typing import Dict, List, Any, Optional
from datetime import datetime

from .schemas import ProposalState
from .execution_readiness import ExecutionReadinessValidator
from .audit_logger import AuditLogger
from intent.context_collector import ContextCollector

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROPOSALS_FILE = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "data", "decision", "proposals.json"))

_EXEC_TERMINAL_STATES = {
    ProposalState.SUCCEEDED,
    ProposalState.ROLLED_BACK,
    ProposalState.PARTIAL_FAILURE,
    ProposalState.ROLLBACK_FAILED,
    ProposalState.REJECTED,
    ProposalState.STALE,
    ProposalState.EXPIRED,
}


class ApprovalManager:
    """Quản lý quy trình phê duyệt cấu hình mạng an toàn đa luồng."""

    def __init__(
        self,
        storage_path: str = PROPOSALS_FILE,
        collector: Optional[ContextCollector] = None,
        audit_logger: Optional[AuditLogger] = None,
    ):
        self.storage_path = storage_path
        self.collector = collector or ContextCollector()
        self.audit_logger = audit_logger or AuditLogger()
        self._lock = threading.RLock()
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        if not os.path.exists(self.storage_path):
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump({}, f, ensure_ascii=False, indent=2)

    def register_proposal(self, candidate_dict: Dict[str, Any], intent_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Đăng ký một phương án đề xuất mới vào quy trình phê duyệt."""
        with self._lock:
            proposals = self._read_all()
            cid = candidate_dict["candidate_id"]

            readiness = ExecutionReadinessValidator.check_readiness(
                type("TempCand", (), candidate_dict)()
            )

            record = {
                "candidate_id": cid,
                "intent_id": intent_dict.get("intent_id"),
                "domain": intent_dict.get("domain"),
                "target_site": intent_dict.get("target_site", "hq"),
                "candidate_name": candidate_dict.get("candidate_name"),
                "strategy_type": candidate_dict.get("strategy_type"),
                "description": candidate_dict.get("description"),
                "base_config_hash": candidate_dict.get("base_config_hash"),
                "configuration_diff": candidate_dict.get("configuration_diff"),
                "affected_devices": candidate_dict.get("affected_devices", []),
                "affected_sites": candidate_dict.get("affected_sites", []),
                "ranking_score": candidate_dict.get("ranking_score", 0.0),
                "score_breakdown": candidate_dict.get("score_breakdown", {}),
                "validation_status": candidate_dict.get("validation_status"),
                "validation_details": candidate_dict.get("validation_details", {}),
                "recommendation_reason": candidate_dict.get("recommendation_reason", ""),
                "risk_level": candidate_dict.get("risk_level", "LOW"),
                "candidate": candidate_dict,
                "intent": intent_dict,
                "state": ProposalState.PENDING_APPROVAL,
                "readiness": readiness,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "approved_by": None,
                "approved_at": None,
                "rejection_reason": None,
                "rejection_at": None,
                "executed_job_id": None,
                "execution_count": 0,
                "last_error": None,
            }

            proposals[cid] = record
            self._write_all(proposals)

            self.audit_logger.log(
                event_type="PROPOSAL_CREATED",
                description=f"Khởi tạo phương án [{record['candidate_name']}] chờ người quản trị phê duyệt.",
                candidate_id=cid,
                details={"ranking_score": record["ranking_score"], "readiness": readiness["readiness_status"]},
            )
            return record

    def approve_proposal(self, candidate_id: str, user: str = "admin") -> Dict[str, Any]:
        """Người quản trị xác nhận phê duyệt phương án (nguyên tử, chặn double-approve)."""
        with self._lock:
            proposals = self._read_all()
            if candidate_id not in proposals:
                raise ValueError(f"Không tìm thấy phương án với ID: {candidate_id}")

            prop = proposals[candidate_id]
            curr_state = prop["state"]

            if curr_state == ProposalState.APPROVED:
                raise ValueError(
                    f"Phương án {candidate_id} đã được phê duyệt bởi '{prop.get('approved_by')}' lúc {prop.get('approved_at')}."
                )
            if curr_state != ProposalState.PENDING_APPROVAL:
                raise ValueError(f"Không thể phê duyệt phương án đang ở trạng thái '{curr_state}'.")

            current_hash = self.collector.compute_snapshot_hash()
            if prop["base_config_hash"] != current_hash:
                prop["state"] = ProposalState.STALE
                self._write_all(proposals)
                self.audit_logger.log(
                    event_type="PROPOSAL_STALE",
                    description=f"Phương án [{candidate_id}] bị từ chối phê duyệt do cấu hình nền đã thay đổi (STALE).",
                    candidate_id=candidate_id,
                    status="REJECTED",
                )
                raise ValueError("Phương án đã bị lỗi thời (STALE) do cấu hình mạng vừa bị thay đổi. Cần phân tích lại Intent!")

            readiness = prop.get("readiness", {})
            if not readiness.get("is_ready"):
                raise ValueError(f"Phương án chưa sẵn sàng thực thi: {'; '.join(readiness.get('reasons', []))}")

            prop["state"] = ProposalState.APPROVED
            prop["approved_by"] = user
            prop["approved_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._write_all(proposals)

            self.audit_logger.log(
                event_type="PROPOSAL_APPROVED",
                description=f"Người quản trị [{user}] đã chính thức phê duyệt phương án [{prop['candidate_name']}].",
                user=user,
                candidate_id=candidate_id,
            )
            return prop

    def claim_for_execution(self, candidate_id: str, user: str = "admin", execution_mode: str = "LIVE_EXECUTION") -> Dict[str, Any]:
        """
        Kiểm tra quyền thực thi & chuyển nguyên tử APPROVED -> EXECUTING để bảo đảm Single-Execution.
        Chặn triệt để việc chạy đề xuất chưa phê duyệt, đã chạy rồi, đã bị từ chối hoặc bị STALE.
        """
        with self._lock:
            proposals = self._read_all()
            if candidate_id not in proposals:
                raise ValueError(f"Không tìm thấy phương án với ID: {candidate_id}")

            prop = proposals[candidate_id]
            curr_state = prop["state"]

            if curr_state == ProposalState.EXECUTING:
                raise RuntimeError(f"Phương án {candidate_id} đang được thực thi bởi phiên khác.")
            if curr_state in _EXEC_TERMINAL_STATES or prop.get("execution_count", 0) >= 1:
                if execution_mode != "DRY_RUN":
                    raise ValueError(
                        f"Phương án {candidate_id} đã ở trạng thái kết thúc '{curr_state}' (đã thực thi {prop.get('execution_count', 0)} lần). "
                        f"Không cho phép thực thi lặp!"
                    )

            if execution_mode != "DRY_RUN" and curr_state != ProposalState.APPROVED:
                raise ValueError(
                    f"Không thể thực thi ({execution_mode}): Phương án {candidate_id} chưa được phê duyệt "
                    f"(Trạng thái hiện tại: '{curr_state}')."
                )

            current_hash = self.collector.compute_snapshot_hash()
            if prop.get("base_config_hash") and prop["base_config_hash"] != current_hash:
                prop["state"] = ProposalState.STALE
                self._write_all(proposals)
                raise ValueError("Phương án đã bị lỗi thời (STALE) trước khi thực thi do cấu hình nền vừa thay đổi.")

            if execution_mode != "DRY_RUN":
                prop["state"] = ProposalState.EXECUTING
                prop["execution_started_by"] = user
                prop["execution_started_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self._write_all(proposals)

            return dict(prop)

    def update_execution_outcome(self, candidate_id: str, final_state: str, job_dict: Dict[str, Any]):
        """Cập nhật trạng thái kết quả thực thi và job_id bền vững vào proposals.json."""
        with self._lock:
            proposals = self._read_all()
            if candidate_id not in proposals:
                return
            prop = proposals[candidate_id]
            prop["state"] = final_state
            prop["executed_job_id"] = job_dict.get("job_id")
            prop["execution_count"] = int(prop.get("execution_count", 0)) + 1
            prop["last_error"] = job_dict.get("error_message") or ""
            prop["last_job"] = job_dict
            self._write_all(proposals)

    def reject_proposal(self, candidate_id: str, reason: str, user: str = "admin") -> Dict[str, Any]:
        """Người quản trị từ chối phương án."""
        with self._lock:
            proposals = self._read_all()
            if candidate_id not in proposals:
                raise ValueError(f"Không tìm thấy phương án với ID: {candidate_id}")

            prop = proposals[candidate_id]
            if prop["state"] in (ProposalState.EXECUTING, ProposalState.SUCCEEDED):
                raise ValueError(f"Không thể từ chối phương án đang ở trạng thái '{prop['state']}'.")

            prop["state"] = ProposalState.REJECTED
            prop["rejection_reason"] = reason
            prop["rejection_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._write_all(proposals)

            self.audit_logger.log(
                event_type="PROPOSAL_REJECTED",
                description=f"Người quản trị [{user}] đã từ chối phương án [{prop['candidate_name']}]. Lý do: {reason}",
                user=user,
                candidate_id=candidate_id,
            )
            return prop

    def get_proposal(self, candidate_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._read_all().get(candidate_id)

    def list_proposals(
        self,
        state_filter: Optional[str] = None,
        intent_id: Optional[str] = None,
        latest_only: bool = False,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            all_p = list(self._read_all().values())
            all_p.sort(
                key=lambda x: (x.get("created_at", ""), float(x.get("ranking_score", 0.0))),
                reverse=True,
            )
            if state_filter:
                all_p = [p for p in all_p if p.get("state") == state_filter]
            if intent_id:
                all_p = [p for p in all_p if p.get("intent_id") == intent_id]
                all_p.sort(key=lambda x: float(x.get("ranking_score", 0.0)), reverse=True)
            elif latest_only and all_p:
                latest_iid = all_p[0].get("intent_id")
                if latest_iid:
                    all_p = [p for p in all_p if p.get("intent_id") == latest_iid]
                    all_p.sort(key=lambda x: float(x.get("ranking_score", 0.0)), reverse=True)
            return all_p

    def clear_proposals(self, include_non_executing: bool = True) -> int:
        """Dọn danh sách phương án trên giao diện, giữ nguyên phương án đang EXECUTING."""
        with self._lock:
            proposals = self._read_all()
            if include_non_executing:
                kept = {k: v for k, v in proposals.items() if v.get("state") == ProposalState.EXECUTING}
            else:
                kept = {
                    k: v
                    for k, v in proposals.items()
                    if v.get("state") in (ProposalState.EXECUTING, ProposalState.APPROVED, ProposalState.PENDING_APPROVAL)
                }
            removed = len(proposals) - len(kept)
            self._write_all(kept)
            if removed > 0:
                self.audit_logger.log(
                    event_type="PROPOSALS_CLEARED",
                    description=f"Đã dọn {removed} phương án khỏi danh sách hiển thị.",
                    user="admin",
                )
            return removed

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
