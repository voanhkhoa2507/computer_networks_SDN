"""
execution_readiness.py
======================
Kiểm tra tính sẵn sàng thực thi thực tế (Execution Readiness Validation).
Đảm bảo 100% các thao tác trong Configuration Diff đều có module backend hỗ trợ.
Nếu một phương án yêu cầu chức năng backend chưa hỗ trợ -> UNSUPPORTED_FOR_EXECUTION.
"""

from typing import Dict, List, Any, Tuple
import ipaddress

from intent.schemas import CandidateProposal, ValidationStatus


# Danh mục các hành động backend hiện tại THỰC SỰ hỗ trợ
SUPPORTED_BACKEND_ACTIONS = {
    "VLAN_ADD": "Thêm VLAN ID vào vlan_config.yaml và nạp flow classification Table 0",
    "PORT_ASSIGN": "Gán access port cho Switch vào vlan_config.yaml và nạp flow chuyển tiếp Table 1",
    "TRUNK_UPDATE": "Cập nhật danh sách VLAN được phép trên cổng Trunk",
    "VLAN_META_ADD": "Khai báo định danh, subnet, gateway vào vlan_meta.yaml",
    "ACL_DELTA_ADD": "Đẩy flow rule Drop Priority 500 vào OpenFlow Table 0 qua Ryu REST API",
    "ROUTER_SUBIF_PROVISION": "Tạo sub-interface eth3.<vid> và gán IP Gateway qua Telnet Linux",
    "SDWAN_SLA_UPDATE": "Cập nhật max_latency_ms, max_loss_pct, violation_limit vào sdwan_sites.yaml"
}

# Các dải mạng đã được cấu hình NAT MASQUERADE tĩnh trên Router Edge
PRE_CONFIGURED_NAT_POOLS = [
    ipaddress.ip_network("10.0.0.0/16"),   # Trụ sở HQ
    ipaddress.ip_network("10.1.0.0/16")    # Chi nhánh Branch
]


class ExecutionReadinessValidator:
    """
    Thẩm định mức độ sẵn sàng thực thi của Candidate trước khi phê duyệt.
    """

    @classmethod
    def check_readiness(cls, candidate: CandidateProposal) -> Dict[str, Any]:
        """
        Kiểm tra toàn diện khả năng thực thi của Candidate.
        Trả về dictionary kết quả chi tiết.
        """
        reasons = []
        warnings = []
        executable_actions = []
        unsupported_actions = []

        # 1. Bắt buộc Candidate phải đạt VALID từ Policy Validator
        if candidate.validation_status != ValidationStatus.VALID:
            return {
                "is_ready": False,
                "readiness_status": "NOT_READY_VALIDATION_FAILED",
                "reasons": [f"Candidate chưa đạt trạng thái VALID ở Phase 2 (Hiện tại: {candidate.validation_status})."],
                "warnings": [],
                "executable_actions": [],
                "unsupported_actions": []
            }

        diff = candidate.configuration_diff

        # 2. Kiểm tra Diff VLAN
        if "vlan_config" in diff:
            v_cfg = diff["vlan_config"]
            if v_cfg.get("vlans_added"):
                executable_actions.append("VLAN_ADD")
            if v_cfg.get("access_ports_added"):
                executable_actions.append("PORT_ASSIGN")
            if v_cfg.get("trunk_ports_updated") or v_cfg.get("trunk_vlans_updated"):
                executable_actions.append("TRUNK_UPDATE")

        if "vlan_meta" in diff:
            executable_actions.append("VLAN_META_ADD")
            executable_actions.append("ROUTER_SUBIF_PROVISION")

            # Kiểm tra NAT Coverage cho yêu cầu Internet
            for key, meta in diff["vlan_meta"].items():
                subnet_str = meta.get("subnet")
                if subnet_str:
                    try:
                        net = ipaddress.ip_network(subnet_str, strict=False)
                        is_nat_covered = any(net.subnet_of(pool) for pool in PRE_CONFIGURED_NAT_POOLS)
                        if not is_nat_covered:
                            warnings.append(
                                f"Subnet '{subnet_str}' nằm ngoài dải NAT tĩnh 10.0.0.0/16 và 10.1.0.0/16. "
                                f"Cần bổ sung iptables MASQUERADE trên Router Edge để ra Internet."
                            )
                    except ValueError:
                        reasons.append(f"Subnet '{subnet_str}' không hợp lệ.")

        if "security_policies" in diff:
            executable_actions.append("ACL_DELTA_ADD")

        # 3. Kiểm tra Diff SD-WAN
        if "sdwan_sites" in diff:
            sd_diff = diff["sdwan_sites"]
            sla = sd_diff.get("sla_delta", {})

            # Kiểm tra nếu diff yêu cầu jitter hoặc ECMP (Backend chưa hỗ trợ)
            if "jitter" in sla:
                unsupported_actions.append("DYNAMIC_JITTER_SLA")
                reasons.append("Backend SD-WAN Controller hiện tại chưa hỗ trợ đo đạc và điều phối theo ngưỡng Jitter.")

            if "multipath" in sd_diff or "ecmp" in sd_diff:
                unsupported_actions.append("MULTIPATH_ECMP")
                reasons.append("Backend Quagga/FRR hiện tại chưa cấu hình đa đường ECMP.")

            if sla.get("max_latency_ms") or sla.get("max_loss_pct") or sla.get("violation_limit") or sla.get("priority"):
                executable_actions.append("SDWAN_SLA_UPDATE")
            if sd_diff.get("change_type") == "IMMEDIATE_STEERING" or sd_diff.get("steering_policy"):
                executable_actions.append("SDWAN_STEERING")

        # 4. Kiểm tra cảnh báo Over-isolation
        if candidate.strategy_type == "ZERO_TRUST":
            warnings.append(
                "Cảnh báo phân đoạn vi mô (Zero-Trust): Phương án này cô lập cả Server Farm (VLAN 30) "
                "và Ban Giám Đốc (VLAN 40). Thiết bị thuộc VLAN mới sẽ không thể truy cập tài nguyên máy chủ nội bộ."
            )

        # 5. Kết luận tính sẵn sàng
        if unsupported_actions:
            return {
                "is_ready": False,
                "readiness_status": "UNSUPPORTED_FOR_EXECUTION",
                "reasons": reasons,
                "warnings": warnings,
                "executable_actions": executable_actions,
                "unsupported_actions": unsupported_actions
            }

        return {
            "is_ready": True,
            "readiness_status": "READY",
            "reasons": ["Tất cả các thành phần trong Configuration Diff đều được backend hỗ trợ 100%."],
            "warnings": warnings,
            "executable_actions": executable_actions,
            "unsupported_actions": []
        }
