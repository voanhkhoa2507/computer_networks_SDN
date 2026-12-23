"""
policy_validator.py
===================
Module 3: Bộ kiểm định chính sách mạng đa tầng (5-Layer Policy Validator).
Thực hiện thẩm định toàn diện từng CandidateProposal trên snapshot cấu hình thực tế.

Năm tầng kiểm định (Hard Gating):
  1. Tầng 1: Schema Validity (Kiểu dữ liệu, cấu trúc diff cho VLAN, ACL, SD-WAN).
  2. Tầng 2: Resource Validity (VLAN ID trùng, ipaddress.overlaps, Gateway, Port xung đột).
  3. Tầng 3: Topology & Reachability (Switch DPID, Site, Edge Router, Tunnel UP khi Steering).
  4. Tầng 4: Security ACL & Isolation Integrity (Chặn 2 chiều khi cô lập, đúng chiều khi ACL 1 chiều).
  5. Tầng 5: Semantic Fidelity (Giữ nguyên 100% VLAN ID, Subnet, Gateway, Port, Threshold, Direction, Scope).
"""

import ipaddress
from typing import Dict, List, Any, Optional

from .schemas import (
    StructuredIntent,
    CandidateProposal,
    ValidationDetails,
    ValidationStatus,
)
from .context_collector import ContextCollector


class PolicyValidator:
    """Bộ kiểm định an toàn và chính sách 5 tầng cho các đề xuất cấu hình."""

    def __init__(self, collector: Optional[ContextCollector] = None):
        self.collector = collector or ContextCollector()

    def validate_candidate(self, candidate: CandidateProposal, intent: StructuredIntent) -> CandidateProposal:
        """
        Thẩm định một CandidateProposal qua đầy đủ 5 tầng kiểm tra.
        Cập nhật trực tiếp validation_status và validation_details vào candidate.
        """
        details = ValidationDetails()

        # BƯỚC 0: KIỂM TRA MÃ BĂM SNAPSHOT HASH (Chống Stale Candidate)
        current_hash = self.collector.compute_snapshot_hash()
        if candidate.base_config_hash != current_hash:
            details.error_messages.append(
                f"Candidate bị lỗi thời (STALE): Hash cấu hình gốc ({candidate.base_config_hash[:8]}...) "
                f"không khớp với trạng thái mạng hiện tại ({current_hash[:8]}...)."
            )
            candidate.validation_status = ValidationStatus.STALE
            candidate.validation_details = details
            return candidate

        snapshot = self.collector.load_full_snapshot()

        # TẦNG 1: SCHEMA VALIDITY
        self._validate_layer1_schema(candidate, details)

        # TẦNG 2: RESOURCE VALIDITY
        if details.schema_check == "PASS":
            self._validate_layer2_resources(candidate, intent, snapshot, details)
        else:
            details.resource_check = "SKIPPED"

        # TẦNG 3: TOPOLOGY & REACHABILITY
        if details.resource_check == "PASS":
            self._validate_layer3_topology(candidate, intent, snapshot, details)
        else:
            details.topology_check = "SKIPPED"

        # TẦNG 4: SECURITY & ACL INTEGRITY
        if details.topology_check == "PASS":
            self._validate_layer4_security(candidate, intent, details)
        else:
            details.security_check = "SKIPPED"

        # TẦNG 5: SEMANTIC FIDELITY & HARD GATING
        if details.security_check == "PASS":
            self._validate_layer5_intent(candidate, intent, details)
        else:
            details.intent_satisfaction = "SKIPPED"

        if details.is_passed():
            candidate.validation_status = ValidationStatus.VALID
        else:
            candidate.validation_status = ValidationStatus.INVALID

        candidate.validation_details = details
        return candidate

    # ─────────────────────────────────────────────────────────
    # 1. TẦNG 1: SCHEMA & DATA TYPES VALIDITY
    # ─────────────────────────────────────────────────────────
    def _validate_layer1_schema(self, candidate: CandidateProposal, details: ValidationDetails):
        diff = candidate.configuration_diff
        errors = []

        if not diff or not isinstance(diff, dict):
            errors.append("Configuration diff rỗng hoặc không đúng định dạng dictionary.")

        if "vlan_config" in diff:
            v_cfg = diff["vlan_config"]
            for vid in v_cfg.get("vlans_added", []):
                if not isinstance(vid, int) or not (1 <= vid <= 4094):
                    errors.append(f"VLAN ID {vid} không hợp lệ (phải là số nguyên từ 1 đến 4094).")

            for ap in v_cfg.get("access_ports_added", []):
                if not isinstance(ap.get("port"), int) or ap.get("port") < 1:
                    errors.append(f"Cổng switch port '{ap.get('port')}' không phải là số nguyên dương hợp lệ.")
                if not isinstance(ap.get("dpid"), int):
                    errors.append(f"Switch DPID '{ap.get('dpid')}' không hợp lệ.")

            for tv in v_cfg.get("trunk_vlans_updated", []):
                if not isinstance(tv.get("dpid"), int) or not isinstance(tv.get("vlan"), int):
                    errors.append(f"Cập nhật trunk không hợp lệ: {tv}.")

        if "security_policies" in diff:
            sec = diff["security_policies"]
            for r in sec.get("matrix_delta", []):
                if not isinstance(r.get("src"), int) or not isinstance(r.get("dst"), int):
                    errors.append(f"ACL rule thiếu src/dst VLAN ID nguyên: {r}.")
                if r.get("action") not in ("allow", "deny"):
                    errors.append(f"ACL action '{r.get('action')}' không hợp lệ (chỉ nhận allow/deny).")

        if "sdwan_sites" in diff:
            sd_cfg = diff["sdwan_sites"]
            sla = sd_cfg.get("sla_delta", {})
            if "jitter" in sla:
                errors.append("Thuộc tính 'jitter' trong SLA chưa được backend SD-WAN hỗ trợ.")
            if "max_latency_ms" in sla:
                lat = sla["max_latency_ms"]
                if not isinstance(lat, (int, float)) or lat <= 0:
                    errors.append(f"max_latency_ms '{lat}' phải là số dương.")
            if "max_loss_pct" in sla:
                loss = sla["max_loss_pct"]
                if not isinstance(loss, (int, float)) or not (0.0 <= loss <= 100.0):
                    errors.append(f"max_loss_pct '{loss}' phải nằm trong khoảng [0.0, 100.0].")
            if "violation_limit" in sla:
                viol = sla["violation_limit"]
                if not isinstance(viol, int) or viol < 1:
                    errors.append(f"violation_limit '{viol}' phải là số nguyên >= 1.")

        if errors:
            details.schema_check = "FAIL"
            details.error_messages.extend(errors)
        else:
            details.schema_check = "PASS"

    # ─────────────────────────────────────────────────────────
    # 2. TẦNG 2: RESOURCE VALIDITY & SUBNET OVERLAP
    # ─────────────────────────────────────────────────────────
    def _validate_layer2_resources(
        self,
        candidate: CandidateProposal,
        intent: StructuredIntent,
        snapshot: Dict[str, Any],
        details: ValidationDetails,
    ):
        diff = candidate.configuration_diff
        errors = []

        if "vlan_config" in diff:
            site = intent.target_site or "hq"
            existing_vids = self.collector.get_used_vlan_ids_for_site(site)
            for vid in diff["vlan_config"].get("vlans_added", []):
                if vid in existing_vids:
                    errors.append(f"Xung đột tài nguyên: VLAN ID {vid} đã tồn tại tại site '{site}'.")

            # Kiểm tra VLAN sửa đổi phải đang tồn tại
            for vid in diff["vlan_config"].get("vlans_modified", []):
                if vid not in self.collector.get_used_vlan_ids():
                    errors.append(f"VLAN {vid} được tham chiếu để sửa đổi chưa tồn tại trong hệ thống.")

            # Kiểm tra trùng/chồng lấn Subnet và Gateway hợp lệ
            v_meta = diff.get("vlan_meta", {})
            existing_subnets = self.collector.get_used_subnets()

            for _, meta_info in v_meta.items():
                subnet_str = meta_info.get("subnet")
                gw_str = meta_info.get("gateway")

                if subnet_str:
                    try:
                        new_net = ipaddress.ip_network(subnet_str, strict=False)
                        for ex_str, _, ex_vid in existing_subnets:
                            try:
                                ex_net = ipaddress.ip_network(ex_str, strict=False)
                                if new_net == ex_net:
                                    errors.append(
                                        f"Xung đột Subnet: Dải mạng '{subnet_str}' trùng hoàn toàn với Subnet đã có '{ex_str}' (VLAN {ex_vid})."
                                    )
                                elif new_net.overlaps(ex_net):
                                    if new_net.subnet_of(ex_net):
                                        errors.append(
                                            f"Xung đột Subnet: Dải mạng '{subnet_str}' là mạng con nằm trong Subnet '{ex_str}' (VLAN {ex_vid})."
                                        )
                                    elif ex_net.subnet_of(new_net):
                                        errors.append(
                                            f"Xung đột Subnet: Dải mạng '{subnet_str}' bao hàm Subnet đang tồn tại '{ex_str}' (VLAN {ex_vid})."
                                        )
                                    else:
                                        errors.append(
                                            f"Xung đột Subnet: Dải mạng '{subnet_str}' chồng lấn địa chỉ với '{ex_str}' (VLAN {ex_vid})."
                                        )
                            except ValueError:
                                pass
                    except ValueError as ve:
                        errors.append(f"Định dạng CIDR không hợp lệ cho Subnet '{subnet_str}': {ve}")

                if gw_str and subnet_str:
                    try:
                        gw_ip = ipaddress.ip_address(gw_str)
                        new_net = ipaddress.ip_network(subnet_str, strict=False)
                        if gw_ip not in new_net:
                            errors.append(f"Gateway IP '{gw_str}' không thuộc về Subnet '{subnet_str}'.")
                        if gw_ip == new_net.network_address:
                            errors.append(f"Gateway IP '{gw_str}' không hợp lệ (trùng với Network Address .0).")
                        if gw_ip == new_net.broadcast_address:
                            errors.append(f"Gateway IP '{gw_str}' không hợp lệ (trùng với Broadcast Address .255).")
                    except ValueError as ve:
                        errors.append(f"Định dạng IP không hợp lệ cho Gateway '{gw_str}': {ve}")

            # Kiểm tra xung đột Access Port
            all_switches = snapshot.get("vlan_config", {}).get("switches", [])
            for ap in diff["vlan_config"].get("access_ports_added", []):
                dpid = ap.get("dpid")
                port = ap.get("port")
                target_sw = next((sw for sw in all_switches if sw.get("dpid") == dpid), None)

                if target_sw:
                    if port in target_sw.get("trunk_ports", []):
                        errors.append(
                            f"Xung đột Cổng: Port {port} trên Switch {target_sw.get('name')} là Trunk Port, không thể gán Access Port."
                        )
                    if port in target_sw.get("skip_ports", []):
                        errors.append(
                            f"Cổng Port {port} trên Switch {target_sw.get('name')} nằm trong danh sách skip_ports."
                        )
                    for existing_ap in target_sw.get("access_ports", []):
                        if existing_ap.get("port") == port:
                            errors.append(
                                f"Xung đột Cổng: Port {port} trên Switch {target_sw.get('name')} đã bị chiếm dụng "
                                f"bởi thiết bị '{existing_ap.get('desc')}' (VLAN {existing_ap.get('vlan')})."
                            )

            # Kiểm tra Trunk Port tồn tại khi cập nhật trunk
            for tv in diff["vlan_config"].get("trunk_vlans_updated", []):
                dpid = tv.get("dpid")
                target_sw = next((sw for sw in all_switches if sw.get("dpid") == dpid), None)
                if target_sw:
                    valid_trunks = set(target_sw.get("trunk_ports", []))
                    for p in tv.get("ports", []):
                        if p not in valid_trunks:
                            errors.append(f"Port {p} trên Switch {target_sw.get('name')} không phải là Trunk Port hợp lệ.")

        if errors:
            details.resource_check = "FAIL"
            details.error_messages.extend(errors)
        else:
            details.resource_check = "PASS"

    # ─────────────────────────────────────────────────────────
    # 3. TẦNG 3: TOPOLOGY & REACHABILITY
    # ─────────────────────────────────────────────────────────
    def _validate_layer3_topology(
        self,
        candidate: CandidateProposal,
        intent: StructuredIntent,
        snapshot: Dict[str, Any],
        details: ValidationDetails,
    ):
        diff = candidate.configuration_diff
        errors = []
        all_switches = snapshot.get("vlan_config", {}).get("switches", [])
        existing_dpids = {sw.get("dpid") for sw in all_switches}
        site = intent.target_site or "hq"
        site_dpids = {sw.get("dpid") for sw in self.collector.get_switches_for_site(site)}

        if "vlan_config" in diff:
            for ap in diff["vlan_config"].get("access_ports_added", []):
                dpid = ap.get("dpid")
                if dpid not in existing_dpids:
                    errors.append(f"Lỗi Topology: Switch DPID {dpid} không tồn tại trong cấu hình mạng.")
                elif site_dpids and dpid not in site_dpids:
                    errors.append(f"Lỗi Topology: Switch DPID {dpid} không thuộc site '{site}'.")

            for tv in diff["vlan_config"].get("trunk_vlans_updated", []):
                dpid = tv.get("dpid")
                if dpid not in existing_dpids:
                    errors.append(f"Lỗi Topology: Switch Distribution DPID {dpid} không tồn tại.")

        if "sdwan_sites" in diff:
            sd_diff = diff["sdwan_sites"]
            target_site = sd_diff.get("site")
            existing_sites = snapshot.get("sdwan_sites", {}).get("sites", {})

            if target_site not in existing_sites:
                errors.append(f"Lỗi Topology: SD-WAN Site '{target_site}' không tồn tại trong Site Registry.")
            else:
                site_obj = existing_sites[target_site]
                site_subnets = site_obj.get("lan_subnets", [])
                prefixes_to_check = sd_diff.get("prefixes") or ([sd_diff.get("prefix")] if sd_diff.get("prefix") else [])
                for pfx in prefixes_to_check:
                    if pfx and not any(s.get("prefix") == pfx for s in site_subnets):
                        errors.append(f"Lỗi Topology: Subnet '{pfx}' không thuộc site '{target_site}' trong sdwan_sites.yaml.")

                # Kiểm tra WAN đích có tồn tại trong edges của site không
                steering = sd_diff.get("steering_policy", {})
                dest_wan = steering.get("failover_wan")
                target_tun = steering.get("target_tunnel")
                site_tunnels = []
                for e in site_obj.get("edges", []):
                    site_tunnels.extend(e.get("tunnels", []))
                if dest_wan and site_tunnels and not any(t.get("color") == dest_wan for t in site_tunnels):
                    errors.append(f"Lỗi Topology: Site '{target_site}' không có WAN tunnel màu '{dest_wan}'.")
                if target_tun and site_tunnels and not any(t.get("name") == target_tun for t in site_tunnels):
                    errors.append(f"Lỗi Topology: Đường hầm '{target_tun}' không tồn tại trên site '{target_site}'.")

                # Nếu là IMMEDIATE_STEERING đang sống, kiểm tra đường đích không bị DOWN trong runtime status
                if sd_diff.get("change_type") == "IMMEDIATE_STEERING" and target_tun:
                    rt_status = self.collector.get_runtime_sdwan_status()
                    t_state = rt_status.get("tunnels", {}).get(target_tun, {}).get("status")
                    if t_state == "DOWN":
                        errors.append(
                            f"Lỗi Khả Dụng: Đường hầm đích '{target_tun}' hiện đang DOWN trên mạng thực tế, không thể chuyển tuyến ngay."
                        )

        if errors:
            details.topology_check = "FAIL"
            details.error_messages.extend(errors)
        else:
            details.topology_check = "PASS"

    # ─────────────────────────────────────────────────────────
    # 4. TẦNG 4: SECURITY & ACL INTEGRITY
    # ─────────────────────────────────────────────────────────
    def _validate_layer4_security(self, candidate: CandidateProposal, intent: StructuredIntent, details: ValidationDetails):
        diff = candidate.configuration_diff
        errors = []

        if intent.domain == "ACL":
            matrix_delta = diff.get("security_policies", {}).get("matrix_delta", [])
            src_vid = intent.explicit_parameters.get("src_vlan")
            dst_vid = intent.explicit_parameters.get("dst_vlan")
            direction = intent.explicit_parameters.get("direction", "unidirectional")
            action = intent.explicit_parameters.get("acl_action", "deny")

            if not matrix_delta:
                errors.append("Lỗi An Ninh: Candidate ACL không có thay đổi matrix_delta nào.")
            else:
                has_fwd = any(r.get("src") == src_vid and r.get("dst") == dst_vid and r.get("action") == action for r in matrix_delta)
                has_rev = any(r.get("src") == dst_vid and r.get("dst") == src_vid and r.get("action") == action for r in matrix_delta)

                if not has_fwd:
                    errors.append(f"Lỗi An Ninh: Thiếu ACL {action.upper()} từ VLAN {src_vid} tới VLAN {dst_vid}.")
                if direction == "bidirectional" and not has_rev:
                    errors.append(f"Lỗi An Ninh (Security Leak): Yêu cầu cô lập hai chiều nhưng thiếu chiều về VLAN {dst_vid} -> VLAN {src_vid}.")
                if direction == "unidirectional" and has_rev:
                    errors.append(
                        f"Vi phạm phạm vi ACL: Yêu cầu chỉ thao tác một chiều nhưng Candidate tự ý thêm rule chiều ngược lại "
                        f"(VLAN {dst_vid} -> VLAN {src_vid})."
                    )

        else:
            isolate_targets = intent.explicit_parameters.get("isolate_from", [])
            if isolate_targets and "security_policies" in diff:
                matrix_delta = diff["security_policies"].get("matrix_delta", [])
                dept_vlan_map = self.collector.get_department_vlan_map(intent.target_site)
                new_vids = diff.get("vlan_config", {}).get("vlans_added", [])
                new_vid = new_vids[0] if new_vids else None

                if new_vid:
                    for tgt_name in isolate_targets:
                        tgt_vid = dept_vlan_map.get(tgt_name)
                        if tgt_vid:
                            forward_blocked = any(
                                r.get("src") == new_vid and r.get("dst") == tgt_vid and r.get("action") == "deny"
                                for r in matrix_delta
                            )
                            reverse_blocked = any(
                                r.get("src") == tgt_vid and r.get("dst") == new_vid and r.get("action") == "deny"
                                for r in matrix_delta
                            )
                            if not forward_blocked:
                                errors.append(f"Lỗi An Ninh: Thiếu chính sách chặn chiều đi từ VLAN mới ({new_vid}) sang {tgt_name} ({tgt_vid}).")
                            if not reverse_blocked:
                                errors.append(f"Lỗi An Ninh (Security Leak): Thiếu chính sách chặn chiều về từ {tgt_name} ({tgt_vid}) sang VLAN mới ({new_vid}).")

        if errors:
            details.security_check = "FAIL"
            details.error_messages.extend(errors)
        else:
            details.security_check = "PASS"

    # ─────────────────────────────────────────────────────────
    # 5. TẦNG 5: SEMANTIC FIDELITY & HARD GATING
    # ─────────────────────────────────────────────────────────
    def _validate_layer5_intent(self, candidate: CandidateProposal, intent: StructuredIntent, details: ValidationDetails):
        diff = candidate.configuration_diff
        exp = intent.explicit_parameters
        errors = []

        if intent.domain == "VLAN":
            sub_type = exp.get("sub_type", "CREATE_VLAN")
            v_cfg = diff.get("vlan_config", {})
            v_meta = diff.get("vlan_meta", {})

            # Hard Gating: VLAN ID tường minh không được tự ý thay đổi
            if "vlan_id" in exp:
                req_vid = int(exp["vlan_id"])
                cand_vids = v_cfg.get("vlans_added", []) + v_cfg.get("vlans_modified", [])
                if req_vid not in cand_vids:
                    errors.append(
                        f"Vi phạm Semantic Fidelity: Người dùng yêu cầu VLAN ID {req_vid} nhưng Candidate sử dụng {cand_vids}."
                    )

            # Hard Gating: Subnet tường minh
            if "subnet" in exp and v_meta:
                req_sub = exp["subnet"]
                if not any(m.get("subnet") == req_sub for m in v_meta.values()):
                    errors.append(f"Vi phạm Semantic Fidelity: Candidate không giữ đúng Subnet yêu cầu '{req_sub}'.")

            # Hard Gating: Gateway tường minh
            if "gateway" in exp and v_meta:
                req_gw = exp["gateway"]
                if not any(m.get("gateway") == req_gw for m in v_meta.values()):
                    errors.append(f"Vi phạm Semantic Fidelity: Candidate không giữ đúng Gateway yêu cầu '{req_gw}'.")

            # Hard Gating: Access Port / Switch tường minh
            if "access_port" in exp:
                req_p = int(exp["access_port"])
                if not any(int(ap.get("port", -1)) == req_p for ap in v_cfg.get("access_ports_added", [])):
                    errors.append(f"Vi phạm Semantic Fidelity: Candidate không sử dụng Access Port {req_p} đã yêu cầu.")
            if "switch_dpid" in exp and sub_type in ("CREATE_VLAN", "ASSIGN_ACCESS_PORT"):
                req_dpid = int(exp["switch_dpid"])
                if not any(int(ap.get("dpid", -1)) == req_dpid for ap in v_cfg.get("access_ports_added", [])):
                    errors.append(f"Vi phạm Semantic Fidelity: Candidate không triển khai trên Switch DPID {req_dpid} đã yêu cầu.")

            if sub_type == "CREATE_VLAN":
                expected_dept = exp.get("department", "")
                if expected_dept:
                    has_dept = any(expected_dept.lower() in str(m.get("name", "")).lower() for m in v_meta.values())
                    if not has_dept:
                        errors.append(f"Không thỏa mãn Intent: Tên phòng ban '{expected_dept}' không xuất hiện trong vlan_meta.")

                if exp.get("allow_internet", True):
                    if not any(m.get("gateway") for m in v_meta.values()):
                        errors.append("Không khả thi kết nối Internet: Thiếu cấu hình Default Gateway cho Subnet mới.")

                # Nếu user đặt phạm vi chặt ("chỉ chặn..."), không được chặn thêm VLAN ngoài yêu cầu
                if exp.get("strict_scope"):
                    iso_names = exp.get("isolate_from", [])
                    dept_map = self.collector.get_department_vlan_map(intent.target_site)
                    allowed_block_vids = {dept_map[n] for n in iso_names if n in dept_map}
                    new_vids = set(v_cfg.get("vlans_added", []))
                    for r in diff.get("security_policies", {}).get("matrix_delta", []):
                        other = r.get("dst") if r.get("src") in new_vids else r.get("src")
                        if r.get("action") == "deny" and other not in allowed_block_vids:
                            errors.append(
                                f"Vi phạm Semantic Fidelity: Candidate tự ý chặn thêm VLAN {other} ngoài phạm vi yêu cầu."
                            )

        elif intent.domain == "ACL":
            matrix_delta = diff.get("security_policies", {}).get("matrix_delta", [])
            src_vid = int(exp["src_vlan"])
            dst_vid = int(exp["dst_vlan"])
            expected_action = exp.get("acl_action", "deny")
            allowed_pairs = {(src_vid, dst_vid)}
            if exp.get("direction") == "bidirectional":
                allowed_pairs.add((dst_vid, src_vid))

            for r in matrix_delta:
                pair = (int(r.get("src", -1)), int(r.get("dst", -1)))
                if pair not in allowed_pairs:
                    errors.append(
                        f"Vi phạm Semantic Fidelity (Over-blocking): Candidate tự ý sửa ACL ngoài phạm vi ({pair[0]} -> {pair[1]})."
                    )
                elif r.get("action") != expected_action:
                    errors.append(
                        f"Vi phạm Semantic Fidelity: Hành động ACL ({r.get('action')}) trái với yêu cầu ({expected_action})."
                    )

        elif intent.domain == "SDWAN":
            sd_cfg = diff.get("sdwan_sites", {})
            sla = sd_cfg.get("sla_delta", {})
            steering = sd_cfg.get("steering_policy", {})

            expected_thresh = exp.get("threshold")
            metric = exp.get("metric", "latency")
            if expected_thresh is not None:
                if metric == "latency" and "max_latency_ms" in sla:
                    cand_thresh = float(sla["max_latency_ms"])
                    if abs(cand_thresh - float(expected_thresh)) > 0.001:
                        errors.append(
                            f"Vi phạm tính trung thực ngữ nghĩa (Semantic Fidelity): Ngưỡng trễ ({cand_thresh}ms) "
                            f"không khớp yêu cầu ban đầu ({expected_thresh}ms)."
                        )
                elif metric == "packet_loss" and "max_loss_pct" in sla:
                    cand_loss = float(sla["max_loss_pct"])
                    if abs(cand_loss - float(expected_thresh)) > 0.001:
                        errors.append(
                            f"Vi phạm Semantic Fidelity: Ngưỡng mất gói ({cand_loss}%) "
                            f"không khớp yêu cầu ban đầu ({expected_thresh}%)."
                        )

            exp_src = exp.get("source_wan")
            exp_dst = exp.get("destination_wan")
            if exp_src and steering.get("primary_wan") and steering.get("primary_wan") != exp_src:
                errors.append(f"Vi phạm ngữ nghĩa: Đường WAN nguồn ({steering.get('primary_wan')}) không khớp yêu cầu ({exp_src}).")
            if exp_dst and steering.get("failover_wan") and steering.get("failover_wan") != exp_dst:
                errors.append(f"Vi phạm ngữ nghĩa: Đường WAN đích ({steering.get('failover_wan')}) không khớp yêu cầu ({exp_dst}).")
            if steering.get("primary_wan") and steering.get("failover_wan") and steering.get("primary_wan") == steering.get("failover_wan"):
                errors.append("Lỗi Logic SD-WAN: Đường WAN nguồn và WAN đích trùng nhau.")

            exp_change_type = exp.get("change_type")
            if exp_change_type and sd_cfg.get("change_type") and sd_cfg.get("change_type") != exp_change_type:
                errors.append(
                    f"Vi phạm Semantic Fidelity: Loại thay đổi ({sd_cfg.get('change_type')}) khác bản chất yêu cầu ({exp_change_type})."
                )

            goals = exp.get("optimization_goals", [])
            if "LOW_LOSS" in goals and sla.get("max_loss_pct", 10.0) > 2.0:
                errors.append("Không thỏa mãn Intent: Yêu cầu tránh mất gói nhưng max_loss_pct > 2.0%.")

        if errors:
            details.intent_satisfaction = "FAIL"
            details.error_messages.extend(errors)
        else:
            details.intent_satisfaction = "PASS"
