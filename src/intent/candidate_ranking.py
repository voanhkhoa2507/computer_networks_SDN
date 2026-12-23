"""
candidate_ranking.py
====================
Module 4: Bộ xếp hạng và giải thích phương án kỹ thuật (Candidate Ranking & Explainability).
Áp dụng thuật toán Weighted Multi-Criteria Decision Analysis (MCDA) kết hợp Hard Gating.

Nguyên tắc cốt lõi:
  1. Hard Gating: Ứng viên INVALID hoặc STALE bị loại ngay lập tức (Score = 0.0).
  2. Không để điểm số bù đắp cho vi phạm an ninh hoặc xung đột tài nguyên.
  3. Không mặc định phương án có mức cô lập cao nhất luôn là tốt nhất (tránh over-isolation).
  4. Mọi điểm số đều có căn cứ giải tích toán học rõ ràng từ Diff và Snapshot.
  5. Tự động sinh báo cáo giải thích phục vụ bảo vệ đồ án trước Hội đồng.
"""

from typing import List, Dict, Any, Optional

from .schemas import (
    StructuredIntent,
    CandidateProposal,
    CandidateProposalSet,
    ScoreBreakdown,
    ValidationStatus,
    RiskLevel
)


# Hệ thống trọng số mặc định (Tổng = 1.0)
DEFAULT_WEIGHTS = {
    "w_intent": 0.35,   # Trọng số độ thỏa mãn yêu cầu người dùng
    "w_sec": 0.25,      # Trọng số an toàn & độ chính xác phân đoạn
    "w_risk": 0.15,     # Trọng số giảm thiểu rủi ro vận hành
    "w_res": 0.15,      # Trọng số hiệu quả sử dụng tài nguyên
    "w_diff": 0.10      # Trọng số tối thiểu hóa thay đổi cấu hình
}


class CandidateRanking:
    """
    Bộ xếp hạng và sinh giải thích cho tập hợp các phương án kỹ thuật.
    """

    def __init__(self, weights: Optional[Dict[str, float]] = None):
        self.weights = weights or DEFAULT_WEIGHTS

    def rank_candidates(self, proposal_set: CandidateProposalSet, intent: StructuredIntent) -> CandidateProposalSet:
        """
        Tính điểm, xếp hạng và soạn thảo giải thích cho toàn bộ Candidate trong ProposalSet.
        """
        ranked_candidates = []

        for candidate in proposal_set.candidates:
            # 1. HARD GATING: Kiểm tra trạng thái Validation
            if candidate.validation_status != ValidationStatus.VALID:
                candidate.ranking_score = 0.0
                candidate.score_breakdown = ScoreBreakdown()
                err_str = "; ".join(candidate.validation_details.error_messages)
                candidate.recommendation_reason = f"BỊ LOẠI KHỎI DANH SÁCH: Không vượt qua kiểm định an toàn ({err_str})."
                ranked_candidates.append(candidate)
                continue

            # 2. TÍNH TOÁN CÁC ĐIỂM THÀNH PHẦN (0.0 - 100.0)
            score_intent = self._calculate_intent_score(candidate, intent)
            score_sec = self._calculate_security_score(candidate, intent)
            score_risk = self._calculate_risk_score(candidate)
            score_res = self._calculate_resource_score(candidate)
            score_diff = self._calculate_diff_score(candidate)

            candidate.score_breakdown = ScoreBreakdown(
                intent_score=round(score_intent, 2),
                security_score=round(score_sec, 2),
                risk_score=round(score_risk, 2),
                resource_score=round(score_res, 2),
                diff_score=round(score_diff, 2)
            )

            # 3. TÍNH ĐIỂM TỔNG CÓ TRỌNG SỐ
            w = self.weights
            total_score = (
                w["w_intent"] * score_intent +
                w["w_sec"] * score_sec +
                w["w_risk"] * score_risk +
                w["w_res"] * score_res +
                w["w_diff"] * score_diff
            )
            candidate.ranking_score = round(total_score, 2)
            ranked_candidates.append(candidate)

        # 4. SẮP XẾP THỨ HẠNG GIẢM DẦN THEO ĐIỂM SỐ
        ranked_candidates.sort(key=lambda c: c.ranking_score, reverse=True)

        # 5. SOẠN THẢO LỜI GIẢI THÍCH (EXPLAINABILITY RATIONALE)
        valid_candidates = [c for c in ranked_candidates if c.validation_status == ValidationStatus.VALID]
        proposal_set.valid_count = len(valid_candidates)
        top_cand = valid_candidates[0] if valid_candidates else None

        for rank_idx, cand in enumerate(valid_candidates, start=1):
            cand.recommendation_reason = self._generate_rationale(cand, rank_idx, len(valid_candidates), top_candidate=top_cand)

        proposal_set.candidates = ranked_candidates
        return proposal_set

    # ─────────────────────────────────────────────────────────
    # A. CÁC HÀM TÍNH ĐIỂM THÀNH PHẦN (EXPLAINABLE METRICS)
    # ─────────────────────────────────────────────────────────
    def _calculate_intent_score(self, candidate: CandidateProposal, intent: StructuredIntent) -> float:
        """Độ thỏa mãn Intent: 100.0 nếu đáp ứng toàn bộ các yêu cầu Explicit."""
        if candidate.validation_details.intent_satisfaction == "PASS":
            return 100.0
        return 50.0

    def _calculate_security_score(self, candidate: CandidateProposal, intent: StructuredIntent) -> float:
        """
        Chất lượng phân đoạn an ninh:
        - Điểm chuẩn: 100.0.
        - Trừ 15 điểm cho mỗi phòng ban bị cô lập vượt mức (Over-isolation) không theo yêu cầu,
          nhằm tránh gây cản trở nghiệp vụ nội bộ nếu không cần thiết.
        """
        score = 100.0
        isolate_from = intent.explicit_parameters.get("isolate_from", [])
        diff = candidate.configuration_diff

        if "security_policies" in diff:
            matrix_delta = diff["security_policies"].get("matrix_delta", [])
            # Đếm số lượng cặp deny
            denies = [r for r in matrix_delta if r.get("action") == "deny"]
            unique_targets = set(r.get("dst") for r in denies)

            # Nếu số lượng mục tiêu bị chặn lớn hơn số lượng người dùng yêu cầu -> Over-isolation
            if len(unique_targets) > len(isolate_from):
                over_count = len(unique_targets) - len(isolate_from)
                score -= over_count * 15.0

        return max(40.0, score)

    def _calculate_risk_score(self, candidate: CandidateProposal) -> float:
        """
        Mức độ an toàn vận hành:
        - LOW risk: 95.0.
        - MEDIUM risk: 80.0.
        - HIGH risk: 60.0.
        - Trừ thêm 5 điểm cho mỗi thiết bị bị ảnh hưởng vượt quá 3 thiết bị.
        """
        base = 95.0
        if candidate.risk_level == RiskLevel.MEDIUM:
            base = 80.0
        elif candidate.risk_level == RiskLevel.HIGH:
            base = 60.0

        extra_devices = max(0, len(candidate.affected_devices) - 3)
        base -= extra_devices * 5.0
        return max(30.0, base)

    def _calculate_resource_score(self, candidate: CandidateProposal) -> float:
        """
        Hiệu quả sử dụng tài nguyên:
        - Cân bằng giữa tính tối ưu tài nguyên, độ an toàn cô lập và vùng ảnh hưởng.
        """
        mapping = {
            "RESOURCE_OPTIMIZED": 95.0,
            "EXACT_ACL_POLICY": 95.0,
            "NEAR_SLA_SELECTIVE_STEERING": 95.0,
            "SLA_FIRST": 92.0,
            "PINNED_STEERING_STANDARD": 92.0,
            "LOW_PRIORITY_OFFLOAD_STEERING": 91.0,
            "DEDICATED_NEW": 90.0,
            "BALANCED_RESILIENCE": 90.0,
            "CONSERVATIVE_SHORT_PIN": 89.0,
            "FULL_TUNNEL_STEERING": 83.0,
            "ZERO_TRUST": 80.0,
            "HOLD_AND_MONITOR": 82.0,
        }
        return mapping.get(candidate.strategy_type, 85.0)

    def _calculate_diff_score(self, candidate: CandidateProposal) -> float:
        """
        Độ gọn gàng của Diff dựa trên số lượng mục cấu hình thay đổi thực tế.
        """
        diff = candidate.configuration_diff or {}
        total_items = 0
        v_cfg = diff.get("vlan_config", {})
        if isinstance(v_cfg, dict):
            total_items += (
                len(v_cfg.get("vlans_added", []))
                + len(v_cfg.get("vlans_modified", []))
                + len(v_cfg.get("access_ports_added", []))
                + len(v_cfg.get("trunk_vlans_updated", []))
            )
        if isinstance(diff.get("vlan_meta"), dict):
            total_items += len(diff["vlan_meta"])
        sec = diff.get("security_policies", {})
        if isinstance(sec, dict):
            total_items += len(sec.get("matrix_delta", []))
        sd = diff.get("sdwan_sites", {})
        if isinstance(sd, dict) and sd:
            extra_pfxs = max(0, len(sd.get("prefixes") or []) - 1)
            total_items += max(1, len(sd.get("sla_delta", {}))) + extra_pfxs
        if total_items == 0:
            total_items = sum(len(v) for v in diff.values() if isinstance(v, dict))

        penalty = total_items * 2.5
        return max(50.0, 100.0 - penalty)

    # ─────────────────────────────────────────────────────────
    # B. SOẠN THẢO LỜI GIẢI THÍCH (EXPLAINABILITY ENGINE)
    # ─────────────────────────────────────────────────────────
    def _generate_rationale(
        self,
        candidate: CandidateProposal,
        rank: int,
        total_valid: int,
        top_candidate: Optional[CandidateProposal] = None,
    ) -> str:
        """Soạn thảo lời giải thích kỹ thuật minh bạch và so sánh trực tiếp giữa các phương án."""
        score = candidate.ranking_score
        st = candidate.strategy_type
        sb = candidate.score_breakdown
        breakdown_str = (
            f"[Intent={sb.intent_score}, Security={sb.security_score}, Risk={sb.risk_score}, "
            f"Resource={sb.resource_score}, Diff={sb.diff_score}]"
        )

        if rank == 1:
            if st == "DEDICATED_NEW":
                return (
                    f"PHƯƠNG ÁN KHUYẾN NGHỊ CAO NHẤT (Hạng 1/{total_valid} — Điểm: {score}/100) {breakdown_str}: "
                    f"Cấp phát tài nguyên VLAN và Subnet độc lập, đáp ứng trọn vẹn yêu cầu cô lập an ninh, "
                    f"rủi ro ảnh hưởng chéo thấp nhất và chi phí thay đổi cấu hình tối ưu."
                )
            elif st == "SLA_FIRST":
                return (
                    f"PHƯƠNG ÁN KHUYẾN NGHỊ CAO NHẤT (Hạng 1/{total_valid} — Điểm: {score}/100) {breakdown_str}: "
                    f"Ưu tiên tuyệt đối chất lượng đường truyền và siết chặt ngưỡng SLA đúng yêu cầu người dùng."
                )
            else:
                return (
                    f"PHƯƠNG ÁN KHUYẾN NGHỊ CAO NHẤT (Hạng 1/{total_valid} — Điểm: {score}/100) {breakdown_str}: "
                    f"Đạt điểm tổng thể tối ưu giữa khả năng đáp ứng Intent, an toàn phân đoạn, hiệu quả tài nguyên và ít xáo trộn Diff nhất."
                )

        cmp_prefix = ""
        if top_candidate is not None and top_candidate.candidate_id != candidate.candidate_id:
            gap = round(top_candidate.ranking_score - score, 2)
            cmp_prefix = f"Kém Hạng 1 ({top_candidate.strategy_type}: {top_candidate.ranking_score}/100) {gap} điểm — "

        if st == "RESOURCE_OPTIMIZED":
            return (
                f"Phương án xếp Hạng {rank}/{total_valid} (Điểm: {score}/100) {breakdown_str}: {cmp_prefix}"
                f"Gom cụm tốt tài nguyên switch nhưng chia sẻ băng thông uplink hoặc giảm số đường Distribution dự phòng."
            )
        elif st == "DEDICATED_NEW":
            return (
                f"Phương án xếp Hạng {rank}/{total_valid} (Điểm: {score}/100) {breakdown_str}: {cmp_prefix}"
                f"Dự phòng Dual-Homing tốt hơn nhưng tác động nhiều cổng/Switch Distribution hơn làm tăng số lượng Diff."
            )
        elif st == "ZERO_TRUST":
            return (
                f"Phương án xếp Hạng {rank}/{total_valid} (Điểm: {score}/100) {breakdown_str}: {cmp_prefix}"
                f"Mức độ bảo mật cao nhưng bị trừ điểm Security do cô lập vượt mức (Over-isolation) ngoài phạm vi người dùng yêu cầu."
            )
        elif st == "BALANCED_RESILIENCE":
            return (
                f"Phương án xếp Hạng {rank}/{total_valid} (Điểm: {score}/100) {breakdown_str}: {cmp_prefix}"
                f"Chống Route Flapping tốt nhưng thời gian phản ứng với vi phạm SLA chậm hơn Hạng 1."
            )
        return f"Phương án xếp Hạng {rank}/{total_valid} (Điểm: {score}/100) {breakdown_str}: {cmp_prefix}Phương án dự phòng khả thi."
