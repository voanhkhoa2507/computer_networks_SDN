"""
candidate_generator.py
======================
Module 2: Bộ sinh đa phương án cấu hình kỹ thuật (Multi-Candidate Generator).
Tiếp nhận StructuredIntent và Network State Snapshot, sinh các phương án thực chất.

Nguyên tắc bắt buộc:
  1. Chỉ sử dụng tài nguyên thực tế được hệ thống hỗ trợ.
  2. Các phương án phải khác nhau thực chất về Configuration Diff / kiến trúc triển khai.
  3. Tuyệt đối không thay đổi tham số tường minh (VLAN ID, Subnet, Gateway, Port, Site...)
     chỉ để ép sinh thêm phương án.
  4. Nếu chỉ có 1 phương án hợp lệ, trả về 1 phương án; nếu thiếu tài nguyên, trả về 0 và giải thích.
  5. Mọi phương án đều mang mã băm base_config_hash để kiểm soát phiên bản.
"""

import ipaddress
import json
from typing import List, Dict, Any, Optional, Tuple

from .schemas import (
    StructuredIntent,
    CandidateProposal,
    CandidateProposalSet,
    IntentDomain,
    IntentStatus,
    RiskLevel,
)
from .context_collector import ContextCollector


class CandidateGenerator:
    """
    Bộ sinh đa phương án cấu hình cho VLAN, ACL và SD-WAN.
    """

    def __init__(self, collector: Optional[ContextCollector] = None):
        self.collector = collector or ContextCollector()

    def generate_candidates(self, intent: StructuredIntent) -> CandidateProposalSet:
        """Sinh tập hợp các phương án kỹ thuật từ StructuredIntent."""
        snapshot_hash = self.collector.compute_snapshot_hash()
        proposal_set = CandidateProposalSet(
            intent_id=intent.intent_id,
            original_request=intent.original_request,
            base_config_hash=snapshot_hash,
        )

        if intent.status != IntentStatus.VALID:
            reason = "; ".join(intent.missing_information or intent.unsupported_requirements)
            proposal_set.summary = (
                f"Không thể sinh phương án do Intent ở trạng thái '{intent.status}'"
                + (f": {reason}" if reason else ".")
            )
            return proposal_set

        if intent.domain == IntentDomain.VLAN:
            sub_type = intent.explicit_parameters.get("sub_type", "CREATE_VLAN")
            if sub_type == "CREATE_VLAN":
                candidates = self._generate_vlan_candidates(intent, snapshot_hash)
            else:
                candidates = self._generate_vlan_modify_candidates(intent, snapshot_hash, sub_type)
        elif intent.domain == IntentDomain.ACL:
            candidates = self._generate_acl_candidates(intent, snapshot_hash)
        elif intent.domain == IntentDomain.SDWAN:
            candidates = self._generate_sdwan_candidates(intent, snapshot_hash)
        else:
            candidates = []

        # Khử trùng lặp Configuration Diff nếu tham số ghim quá chặt tạo diff giống hệt nhau
        unique_candidates: List[CandidateProposal] = []
        seen_diffs = set()
        for c in candidates:
            canon = json.dumps(c.configuration_diff, sort_keys=True, default=str)
            if canon not in seen_diffs:
                seen_diffs.add(canon)
                unique_candidates.append(c)

        proposal_set.candidates = unique_candidates
        proposal_set.total_generated = len(unique_candidates)
        proposal_set.valid_count = 0
        if unique_candidates:
            proposal_set.summary = f"Đã sinh {len(unique_candidates)} phương án cấu hình kỹ thuật khác nhau thực chất."
        else:
            proposal_set.summary = (
                "Không tìm thấy tài nguyên mạng khả dụng phù hợp để sinh phương án hợp lệ "
                "(kiểm tra lại port trống, switch mục tiêu hoặc dải subnet trên site)."
            )

        return proposal_set

    # ─────────────────────────────────────────────────────────
    # PHỤ TRỢ TÀI NGUYÊN TOPOLOGY ĐỘNG
    # ─────────────────────────────────────────────────────────
    @staticmethod
    def _short_sw_label(sw: Dict[str, Any]) -> str:
        raw_name = str(sw.get("name") or f"Switch-{sw.get('dpid', '?')}")
        base = raw_name.split("(")[0].strip() or raw_name
        dpid = sw.get("dpid")
        return f"{base} (DPID {dpid})" if dpid is not None else base

    def _classify_site_switches(self, site: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
        """Trả về (access_switches, distribution_switches, site_edge_router_names)."""
        switches = self.collector.get_switches_for_site(site)
        dist_switches = []
        access_switches = []
        for sw in switches:
            is_dist = bool(sw.get("trunk_port_vlans")) or ("dist" in (sw.get("name") or "").lower() and not sw.get("access_ports"))
            if is_dist:
                dist_switches.append(sw)
            else:
                access_switches.append(sw)
        if not access_switches and switches:
            access_switches = list(switches)

        sites_cfg = self.collector.get_existing_sites()
        edge_names = [e.get("id") or e.get("name", "edge") for e in sites_cfg.get(site, {}).get("edges", [])]
        return access_switches, dist_switches, edge_names

    def _build_trunk_updates(self, dist_switches: List[Dict[str, Any]], vid: int, only_primary: bool = False) -> List[Dict[str, Any]]:
        """Tạo danh sách cập nhật trunk_port_vlans trên các Distribution Switch có khai báo trunk_port_vlans."""
        updates = []
        targets = dist_switches[:1] if only_primary else dist_switches
        for sw in targets:
            if sw.get("trunk_port_vlans"):
                ports = list(sw.get("trunk_ports", []))
                updates.append({"dpid": sw.get("dpid"), "name": sw.get("name"), "ports": ports, "vlan": vid})
        return updates

    def _resolve_port_for_switch(self, sw: Optional[Dict[str, Any]], explicit_port: Optional[int]) -> Optional[int]:
        if not sw:
            return None
        free_ports = self.collector.get_free_access_ports(sw.get("dpid"))
        if explicit_port is not None:
            return explicit_port if explicit_port in free_ports else None
        return free_ports[0] if free_ports else None

    def _pick_compact_subnet(self, base_cidr: str, site: str) -> Tuple[str, str]:
        """Tạo dải /25 tiết kiệm IPv4 từ cùng không gian mạng khả dụng khi người dùng không ghim subnet."""
        used = [ipaddress.ip_network(s, strict=False) for s, _, _ in self.collector.get_used_subnets()]
        try:
            net = ipaddress.ip_network(base_cidr, strict=False)
            if net.prefixlen <= 24:
                for sub in net.subnets(new_prefix=25):
                    if not any(sub.overlaps(ex) for ex in used):
                        hosts = list(sub.hosts())
                        return str(sub), str(hosts[-1])
        except Exception:
            pass
        return base_cidr, str(list(ipaddress.ip_network(base_cidr, strict=False).hosts())[-1])

    # ─────────────────────────────────────────────────────────
    # A. SINH PHƯƠNG ÁN DOMAIN VLAN (CREATE)
    # ─────────────────────────────────────────────────────────
    def _generate_vlan_candidates(self, intent: StructuredIntent, snapshot_hash: str) -> List[CandidateProposal]:
        candidates: List[CandidateProposal] = []
        exp = intent.explicit_parameters
        site = intent.target_site or "hq"
        dept_name = exp.get("department", "Phòng Ban Mới")
        isolate_targets = exp.get("isolate_from", [])
        allow_internet = exp.get("allow_internet", True)
        strict_scope = exp.get("strict_scope", False)

        explicit_vid = exp.get("vlan_id")
        explicit_subnet = exp.get("subnet")
        explicit_gw = exp.get("gateway")
        explicit_sw_dpid = exp.get("switch_dpid")
        explicit_port = exp.get("access_port")

        dept_vlan_map = self.collector.get_department_vlan_map(site)
        isolate_vids = [dept_vlan_map[tgt] for tgt in isolate_targets if tgt in dept_vlan_map]

        access_switches, dist_switches, edge_names = self._classify_site_switches(site)
        if explicit_sw_dpid is not None:
            access_switches = [sw for sw in access_switches if sw.get("dpid") == explicit_sw_dpid]

        # Chọn tập VLAN ID cho 3 phương án:
        # - Nếu user chỉ định VLAN ID (VD: 140) -> TẤT CẢ phương án PHẢI giữ nguyên VLAN ID đó!
        # - Nếu user không chỉ định -> cấp 3 VLAN ID khả dụng tuần tự (VD: 130, 140, 150).
        if explicit_vid is not None:
            vid_a = vid_b = vid_c = int(explicit_vid)
        else:
            used_all = self.collector.get_used_vlan_ids()
            vid_a = self.collector.get_next_available_vlan_id(start_vid=130)
            vid_b = vid_a + 10
            while vid_b in used_all or vid_b == vid_a:
                vid_b += 10
            vid_c = vid_b + 10
            while vid_c in used_all or vid_c in (vid_a, vid_b):
                vid_c += 10

        def _subnet_gw_for(vid: int, compact: bool = False) -> Tuple[str, str]:
            if explicit_subnet:
                sub = explicit_subnet
                if explicit_gw:
                    gw = explicit_gw
                else:
                    gw = str(list(ipaddress.ip_network(sub, strict=False).hosts())[-1])
                return sub, gw
            sub, gw = self.collector.get_next_available_subnet(site, start_vid=vid)
            if compact:
                return self._pick_compact_subnet(sub, site)
            return sub, gw

        # Sắp xếp danh sách access switch có cổng trống phù hợp
        usable_switches = [sw for sw in access_switches if self._resolve_port_for_switch(sw, explicit_port) is not None]
        if not usable_switches:
            return []

        primary_edge = edge_names[0] if edge_names else f"{site}-edge"
        dist_names_all = [d.get("name", f"Dist-{d.get('dpid')}") for d in dist_switches]
        dist_names_primary = dist_names_all[:1]

        # -------------------------------------------------------------
        # PHƯƠNG ÁN A: DEDICATED_NEW (Độc lập + Dự phòng Dual Distribution HA)
        # -------------------------------------------------------------
        sw_a = usable_switches[0]
        port_a = self._resolve_port_for_switch(sw_a, explicit_port)
        sub_a, gw_a = _subnet_gw_for(vid_a, compact=False)
        trunks_a = self._build_trunk_updates(dist_switches, vid_a, only_primary=False)
        prefix_len_a = ipaddress.ip_network(sub_a, strict=False).prefixlen

        cand_a = CandidateProposal(
            candidate_id=f"CAND-{intent.intent_id}-A",
            intent_id=intent.intent_id,
            candidate_name="Phương án A",
            strategy_type="DEDICATED_NEW",
            description=(
                f"Cấp phát VLAN ID {vid_a} với Subnet {sub_a} (Gateway {gw_a}). "
                f"Gán Access Port {port_a} trên {self._short_sw_label(sw_a)}, đồng thời mở VLAN {vid_a} trên toàn bộ cụm "
                f"Distribution Trunk ({', '.join(dist_names_all) if dist_names_all else 'Uplink'}) để đảm bảo dự phòng."
            ),
            base_config_hash=snapshot_hash,
            configuration_diff={
                "vlan_config": {
                    "vlans_added": [vid_a],
                    "access_ports_added": [{"dpid": sw_a.get("dpid"), "port": port_a, "vlan": vid_a, "desc": f"PC-{dept_name}"}],
                    "trunk_ports_updated": [],
                    "trunk_vlans_updated": trunks_a,
                },
                "vlan_meta": {
                    f"{site}_{vid_a}": {
                        "name": dept_name,
                        "subnet": sub_a,
                        "gateway": gw_a,
                        "site": site,
                        "priority": exp.get("priority", "normal"),
                    }
                },
                "security_policies": {
                    "matrix_delta": [
                        {"src": vid_a, "dst": tgt_vid, "action": "deny"} for tgt_vid in isolate_vids
                    ] + [
                        {"src": tgt_vid, "dst": vid_a, "action": "deny"} for tgt_vid in isolate_vids
                    ]
                },
            },
            resources_added=[f"VLAN {vid_a}", f"Subnet {sub_a}", f"Switch {sw_a.get('name')} Port {port_a}"],
            resources_modified=(["Ma trận phân đoạn an ninh ACL"] if isolate_vids else []) + ([f"Trunk {n}" for n in dist_names_all]),
            affected_devices=dist_names_all + [sw_a.get("name", "Switch-Access"), primary_edge],
            affected_sites=[site],
            preconditions_and_dependencies=[
                f"Router {primary_edge} tạo sub-interface eth3.{vid_a} ({gw_a}/{prefix_len_a}).",
                f"Router {primary_edge} cấu hình NAT MASQUERADE và đồng bộ SD-WAN cho dải {sub_a}."
            ] if allow_internet else [
                f"Router {primary_edge} tạo sub-interface nội bộ eth3.{vid_a} ({gw_a}/{prefix_len_a})."
            ],
            advantages=[
                "Phân vùng độc lập, giữ nguyên toàn bộ tham số người dùng yêu cầu và bảo đảm dự phòng Dual-Homing qua Distribution.",
                "Rủi ro gián đoạn VLAN hiện hữu bằng 0."
            ],
            disadvantages=[
                f"Sử dụng 1 cổng vật lý trên {sw_a.get('name')} và cài rule trên toàn bộ cụm Distribution."
            ],
            assumptions=[
                f"Cổng Port {port_a} trên {sw_a.get('name')} đang sẵn sàng cắm thiết bị đầu cuối."
            ],
            risk_level=RiskLevel.LOW,
        )
        candidates.append(cand_a)

        # -------------------------------------------------------------
        # PHƯƠNG ÁN B: RESOURCE_OPTIMIZED (Tối ưu Switch phụ / Uplink tối giản / Subnet gọn)
        # -------------------------------------------------------------
        sw_b = usable_switches[1] if len(usable_switches) > 1 else usable_switches[0]
        port_b = self._resolve_port_for_switch(sw_b, explicit_port)
        # Khi người dùng khóa VID (140) nhưng KHÔNG khóa subnet, dùng /25 tiết kiệm IP để tạo khác biệt thực chất ngay cả ở 1-switch site
        use_compact_b = (explicit_vid is not None and not explicit_subnet and len(usable_switches) == 1)
        sub_b, gw_b = _subnet_gw_for(vid_b, compact=use_compact_b)
        trunks_b = self._build_trunk_updates(dist_switches, vid_b, only_primary=True)
        prefix_len_b = ipaddress.ip_network(sub_b, strict=False).prefixlen

        if port_b is not None:
            cand_b = CandidateProposal(
                candidate_id=f"CAND-{intent.intent_id}-B",
                intent_id=intent.intent_id,
                candidate_name="Phương án B",
                strategy_type="RESOURCE_OPTIMIZED",
                description=(
                    f"Triển khai VLAN {vid_b} ({sub_b}, Gateway {gw_b}) trên Switch {self._short_sw_label(sw_b)} Port {port_b}. "
                    f"Chỉ mở Trunk trên Uplink chính ({', '.join(dist_names_primary) if dist_names_primary else 'Uplink chính'}) "
                    f"để giảm thiểu số lượng OpenFlow rule phát sinh."
                ),
                base_config_hash=snapshot_hash,
                configuration_diff={
                    "vlan_config": {
                        "vlans_added": [vid_b],
                        "access_ports_added": [{"dpid": sw_b.get("dpid"), "port": port_b, "vlan": vid_b, "desc": f"PC-{dept_name}"}],
                        "trunk_ports_updated": [],
                        "trunk_vlans_updated": trunks_b,
                    },
                    "vlan_meta": {
                        f"{site}_{vid_b}": {
                            "name": dept_name,
                            "subnet": sub_b,
                            "gateway": gw_b,
                            "site": site,
                            "priority": exp.get("priority", "normal"),
                        }
                    },
                    "security_policies": {
                        "matrix_delta": [
                            {"src": vid_b, "dst": tgt_vid, "action": "deny"} for tgt_vid in isolate_vids
                        ] + [
                            {"src": tgt_vid, "dst": vid_b, "action": "deny"} for tgt_vid in isolate_vids
                        ]
                    },
                },
                resources_added=[f"VLAN {vid_b}", f"Subnet {sub_b}", f"Switch {sw_b.get('name')} Port {port_b}"],
                resources_modified=(["Ma trận phân đoạn an ninh ACL"] if isolate_vids else []) + ([f"Trunk {n}" for n in dist_names_primary]),
                affected_devices=dist_names_primary + [sw_b.get("name", "Switch-Access"), primary_edge],
                affected_sites=[site],
                preconditions_and_dependencies=[
                    f"Router {primary_edge} tạo sub-interface eth3.{vid_b} ({gw_b}/{prefix_len_b}).",
                    f"Router {primary_edge} cấu hình NAT MASQUERADE cho dải {sub_b}."
                ] if allow_internet else [],
                advantages=[
                    "Giảm số lượng OpenFlow rule trên tầng Distribution và phân bổ đều tải sang switch khác.",
                    "Tiết kiệm tài nguyên địa chỉ/bảng luồng."
                ],
                disadvantages=[
                    "Không có đường dự phòng thứ cấp qua Switch Distribution dự phòng nếu Uplink chính gián đoạn."
                ],
                assumptions=[
                    f"Switch {sw_b.get('name')} còn đủ công suất xử lý lưu lượng mới."
                ],
                risk_level=RiskLevel.LOW,
            )
            candidates.append(cand_b)

        # -------------------------------------------------------------
        # PHƯƠNG ÁN C: ZERO_TRUST (Phân đoạn an ninh vi mô — chỉ sinh khi KHÔNG vi phạm strict_scope)
        # -------------------------------------------------------------
        if not strict_scope:
            sw_c = usable_switches[2] if len(usable_switches) > 2 else usable_switches[-1]
            port_c = self._resolve_port_for_switch(sw_c, explicit_port)
            sub_c, gw_c = _subnet_gw_for(vid_c, compact=False)
            trunks_c = self._build_trunk_updates(dist_switches, vid_c, only_primary=False)
            prefix_len_c = ipaddress.ip_network(sub_c, strict=False).prefixlen

            extra_isolated_vids = set(isolate_vids)
            if site == "hq":
                # Chỉ bổ sung bảo vệ các VLAN hạ tầng trọng yếu hiện có thực tế trên site
                existing_meta = self.collector.get_department_vlan_map(site)
                for sensitive_vid in (30, 40):
                    if sensitive_vid in existing_meta.values():
                        extra_isolated_vids.add(sensitive_vid)

            # Nếu người dùng đặt strict VID và không có thêm cô lập nào mới so với Phương án A -> không tạo bản sao
            if port_c is not None and (extra_isolated_vids != set(isolate_vids) or vid_c != vid_a or sw_c.get("dpid") != sw_a.get("dpid")):
                cand_c = CandidateProposal(
                    candidate_id=f"CAND-{intent.intent_id}-C",
                    intent_id=intent.intent_id,
                    candidate_name="Phương án C",
                    strategy_type="ZERO_TRUST",
                    description=(
                        f"Cấp phát VLAN {vid_c} ({sub_c}) trên {self._short_sw_label(sw_c)} Port {port_c}. "
                        f"Kích hoạt chính sách Zero-Trust cô lập phòng ban mới với các vùng dữ liệu nhạy cảm "
                        f"(Server Farm / Ban Giám Đốc) và các đích được yêu cầu."
                    ),
                    base_config_hash=snapshot_hash,
                    configuration_diff={
                        "vlan_config": {
                            "vlans_added": [vid_c],
                            "access_ports_added": [{"dpid": sw_c.get("dpid"), "port": port_c, "vlan": vid_c, "desc": f"PC-{dept_name}"}],
                            "trunk_ports_updated": [],
                            "trunk_vlans_updated": trunks_c,
                        },
                        "vlan_meta": {
                            f"{site}_{vid_c}": {
                                "name": dept_name,
                                "subnet": sub_c,
                                "gateway": gw_c,
                                "site": site,
                                "priority": "low",
                            }
                        },
                        "security_policies": {
                            "matrix_delta": [
                                {"src": vid_c, "dst": tgt_vid, "action": "deny"} for tgt_vid in sorted(extra_isolated_vids)
                            ] + [
                                {"src": tgt_vid, "dst": vid_c, "action": "deny"} for tgt_vid in sorted(extra_isolated_vids)
                            ]
                        },
                    },
                    resources_added=[f"VLAN {vid_c}", f"Subnet {sub_c}", f"Switch {sw_c.get('name')} Port {port_c}"],
                    resources_modified=["Ma trận phân đoạn an ninh vi mô Zero-Trust"],
                    affected_devices=dist_names_all + [sw_c.get("name", "Switch-Access"), primary_edge],
                    affected_sites=[site],
                    preconditions_and_dependencies=[
                        f"Router {primary_edge} tạo sub-interface eth3.{vid_c} ({gw_c}/{prefix_len_c}).",
                        f"Router {primary_edge} cấu hình NAT MASQUERADE cho dải {sub_c}."
                    ] if allow_internet else [],
                    advantages=[
                        "Mức độ phòng thủ chiều sâu cao, ngăn ngừa di chuyển ngang (Lateral Movement) vào vùng máy chủ nhạy cảm."
                    ],
                    disadvantages=[
                        "Cô lập diện rộng hơn yêu cầu tối thiểu (có thể chặn nhu cầu truy cập Server nội bộ nếu sau này phát sinh).",
                        "Tăng số lượng OpenFlow ACL rules trên tầng Switch."
                    ],
                    assumptions=[
                        f"Phòng {dept_name} không cần truy cập trực tiếp Server Farm và Ban Giám Đốc."
                    ],
                    risk_level=RiskLevel.MEDIUM,
                )
                candidates.append(cand_c)

        return candidates

    # ─────────────────────────────────────────────────────────
    # A2. SINH PHƯƠNG ÁN CẬP NHẬT VLAN / PORT / TRUNK
    # ─────────────────────────────────────────────────────────
    def _generate_vlan_modify_candidates(
        self, intent: StructuredIntent, snapshot_hash: str, sub_type: str
    ) -> List[CandidateProposal]:
        exp = intent.explicit_parameters
        site = intent.target_site or "hq"
        vid = int(exp["vlan_id"])
        dept_name = exp.get("department", f"VLAN {vid}")
        access_switches, dist_switches, _ = self._classify_site_switches(site)

        if sub_type == "ASSIGN_ACCESS_PORT":
            sw_dpid = exp.get("switch_dpid")
            port = exp.get("access_port")
            sw = next((s for s in access_switches if s.get("dpid") == sw_dpid), None)
            if not sw or port is None:
                return []
            trunks = self._build_trunk_updates(dist_switches, vid, only_primary=False)
            return [
                CandidateProposal(
                    candidate_id=f"CAND-{intent.intent_id}-A",
                    intent_id=intent.intent_id,
                    candidate_name="Phương án A",
                    strategy_type="DEDICATED_NEW",
                    description=f"Gán cổng {port} của {sw.get('name')} vào VLAN {vid} ({dept_name}) và đảm bảo thông trunk.",
                    base_config_hash=snapshot_hash,
                    configuration_diff={
                        "vlan_config": {
                            "vlans_added": [],
                            "vlans_modified": [vid],
                            "access_ports_added": [{"dpid": sw_dpid, "port": port, "vlan": vid, "desc": f"Port-{dept_name}"}],
                            "trunk_vlans_updated": trunks,
                        }
                    },
                    resources_added=[f"Switch {sw.get('name')} Port {port} -> VLAN {vid}"],
                    resources_modified=[f"Cổng Access {port} trên {sw.get('name')}"],
                    affected_devices=[d.get("name") for d in dist_switches] + [sw.get("name")],
                    affected_sites=[site],
                    risk_level=RiskLevel.LOW,
                )
            ]

        if sub_type == "CONFIGURE_TRUNK":
            sw_dpid = exp.get("switch_dpid")
            tport = exp.get("trunk_port")
            all_site_sw = dist_switches + access_switches
            target_sws = [s for s in all_site_sw if s.get("dpid") == sw_dpid] if sw_dpid else dist_switches
            if not target_sws:
                return []
            sw = target_sws[0]
            ports = [tport] if tport else list(sw.get("trunk_ports", []))
            return [
                CandidateProposal(
                    candidate_id=f"CAND-{intent.intent_id}-A",
                    intent_id=intent.intent_id,
                    candidate_name="Phương án A",
                    strategy_type="RESOURCE_OPTIMIZED",
                    description=f"Cập nhật danh sách VLAN cho phép của Trunk Port {ports} trên {sw.get('name')} bao gồm VLAN {vid}.",
                    base_config_hash=snapshot_hash,
                    configuration_diff={
                        "vlan_config": {
                            "vlans_added": [],
                            "vlans_modified": [vid],
                            "trunk_vlans_updated": [{"dpid": sw.get("dpid"), "name": sw.get("name"), "ports": ports, "vlan": vid}],
                        }
                    },
                    resources_modified=[f"Trunk {ports} trên {sw.get('name')} (+VLAN {vid})"],
                    affected_devices=[sw.get("name")],
                    affected_sites=[site],
                    risk_level=RiskLevel.LOW,
                )
            ]

        return []

    # ─────────────────────────────────────────────────────────
    # B. SINH PHƯƠNG ÁN DOMAIN ACL (ĐỘC LẬP, CHÍNH XÁC 1 CHIỀU / 2 CHIỀU)
    # ─────────────────────────────────────────────────────────
    def _generate_acl_candidates(self, intent: StructuredIntent, snapshot_hash: str) -> List[CandidateProposal]:
        exp = intent.explicit_parameters
        site = intent.target_site or "hq"
        src_vid = int(exp["src_vlan"])
        dst_vid = int(exp["dst_vlan"])
        src_name = exp.get("src_name", f"VLAN {src_vid}")
        dst_name = exp.get("dst_name", f"VLAN {dst_vid}")
        action = exp.get("acl_action", "deny")
        direction = exp.get("direction", "unidirectional")

        rules = [{"src": src_vid, "dst": dst_vid, "action": action, "site": site}]
        if direction == "bidirectional":
            rules.append({"src": dst_vid, "dst": src_vid, "action": action, "site": site})

        site_switches = self.collector.get_switches_for_site(site)
        access_sw_names = [sw.get("name") for sw in site_switches if not sw.get("trunk_port_vlans")]
        if not access_sw_names:
            access_sw_names = [sw.get("name") for sw in site_switches]

        dir_label = "hai chiều (Đối xứng)" if direction == "bidirectional" else "một chiều (Đúng phạm vi)"
        action_label = "CHẶN (DROP)" if action == "deny" else "CHO PHÉP (ALLOW)"

        cand = CandidateProposal(
            candidate_id=f"CAND-{intent.intent_id}-A",
            intent_id=intent.intent_id,
            candidate_name="Phương án A",
            strategy_type="EXACT_ACL_POLICY",
            description=(
                f"Cập nhật đúng {len(rules)} ô trong ma trận bảo mật tại site '{site}': "
                f"{action_label} từ VLAN {src_vid} ({src_name}) tới VLAN {dst_vid} ({dst_name}) ({dir_label}). "
                f"Bảo toàn 100% các chính sách bảo mật khác đang hoạt động."
            ),
            base_config_hash=snapshot_hash,
            configuration_diff={
                "security_policies": {
                    "site": site,
                    "sub_type": "UPDATE_ACL",
                    "direction": direction,
                    "acl_action": action,
                    "matrix_delta": rules,
                }
            },
            resources_added=[],
            resources_modified=[f"ACL Matrix ({site}): VLAN {src_vid} ↔ VLAN {dst_vid}" if direction == "bidirectional" else f"ACL Matrix ({site}): VLAN {src_vid} → VLAN {dst_vid}"],
            affected_devices=access_sw_names,
            affected_sites=[site],
            preconditions_and_dependencies=[
                "Ryu Controller đang kết nối tới các Access Switch để đẩy OpenFlow Table 0 Priority 500."
            ],
            advantages=[
                "Chỉ đẩy Delta ACL Rule đúng phạm vi yêu cầu, không khởi động lại L2 flow hay làm gián đoạn VLAN đang chạy.",
                "Dễ dàng Rollback nguyên vẹn đúng cặp rule vừa thay đổi."
            ],
            disadvantages=[],
            assumptions=[
                f"OpenFlow Table 0 Priority 500 trên Switch tại '{site}' thực thi lọc L3 IPv4 Subnet-to-Subnet."
            ],
            risk_level=RiskLevel.LOW,
        )
        return [cand]

    # ─────────────────────────────────────────────────────────
    # C. SINH PHƯƠNG ÁN DOMAIN SD-WAN (ĐỘNG MULTI-SITE, SLA VS IMMEDIATE)
    # ─────────────────────────────────────────────────────────
    def _generate_sdwan_candidates(self, intent: StructuredIntent, snapshot_hash: str) -> List[CandidateProposal]:
        candidates: List[CandidateProposal] = []
        exp = intent.explicit_parameters
        site = intent.target_site or "hq"
        target_app = exp.get("target_application") or exp.get("traffic_class", "Phòng IT")
        source_wan = exp.get("source_wan", "mpls")
        dest_wan = exp.get("destination_wan", "public-internet")
        metric = exp.get("metric", "latency")
        operator = exp.get("operator", ">")
        threshold = float(exp.get("threshold", 50.0))
        change_type = exp.get("change_type", "SLA_POLICY_RULE")
        explicit_vid = exp.get("vlan_id")

        sites_cfg = self.collector.get_existing_sites()
        site_data = sites_cfg.get(site, {})
        sdwan_subnets = site_data.get("lan_subnets", [])
        if not sdwan_subnets:
            return []

        # Tìm subnet khớp theo VLAN ID hoặc tên ứng dụng (không hardcode prefix/vlan!)
        matched_subnet = None
        if explicit_vid is not None:
            matched_subnet = next((s for s in sdwan_subnets if int(s.get("vlan", -1)) == int(explicit_vid)), None)
        if not matched_subnet:
            target_clean = target_app.lower().replace("phòng", "").replace("phong", "").strip()
            for s in sdwan_subnets:
                s_name = str(s.get("name", "")).lower()
                if target_clean and (target_clean in s_name or s_name in target_clean):
                    matched_subnet = s
                    break
        if not matched_subnet:
            matched_subnet = sdwan_subnets[0]

        prefix = matched_subnet.get("prefix")
        vlan_id = matched_subnet.get("vlan")
        actual_name = matched_subnet.get("name", target_app)

        # Lấy danh sách router và tunnel thực tế từ sdwan_sites.yaml
        affected_edges: List[str] = []
        src_tunnel_name = f"tun-{source_wan}"
        dst_tunnel_name = "tun-inet" if "internet" in dest_wan else f"tun-{dest_wan}"
        dst_nexthop = ""
        for s_id, s_info in sites_cfg.items():
            for edge in s_info.get("edges", []):
                eid = edge.get("id") or edge.get("name")
                if eid and eid not in affected_edges and (s_id == site or s_info.get("role") == "hub"):
                    affected_edges.append(eid)
                if s_id == site:
                    for tun in edge.get("tunnels", []):
                        if tun.get("color") == source_wan:
                            src_tunnel_name = tun.get("name", src_tunnel_name)
                        if tun.get("color") == dest_wan:
                            dst_tunnel_name = tun.get("name", dst_tunnel_name)
                elif s_info.get("role") == "hub" and not dst_nexthop:
                    for tun in edge.get("tunnels", []):
                        if tun.get("color") == dest_wan:
                            dst_nexthop = str(tun.get("overlay_ip", "")).split("/")[0]

        unit_disp = "%" if metric == "packet_loss" else "ms"
        sla_latency = threshold if metric == "latency" else float(matched_subnet.get("sla_policy", {}).get("max_latency_ms", 60.0))
        sla_loss = threshold if metric == "packet_loss" else 1.0

        if change_type == "IMMEDIATE_STEERING":
            # Phương án chuyển tuyến tức thời có kiểm soát (TTL + phối hợp SDWANController)
            for idx, (st_type, label, ttl_sec, cooldown_sec, suffix) in enumerate([
                ("PINNED_STEERING_STANDARD", "Chuyển tuyến tức thời có kiểm soát (TTL 5 phút)", 300, 30, "A"),
                ("CONSERVATIVE_SHORT_PIN", "Chuyển tuyến tạm thời ngắn hạn (TTL 2 phút)", 120, 45, "B"),
            ]):
                cand = CandidateProposal(
                    candidate_id=f"CAND-{intent.intent_id}-{suffix}",
                    intent_id=intent.intent_id,
                    candidate_name=f"Phương án {suffix}",
                    strategy_type=st_type,
                    description=(
                        f"Gửi yêu cầu điều phối tới SDWANController để ghim lưu lượng {actual_name} (Subnet {prefix}, site '{site}') "
                        f"sang đường hầm {dst_tunnel_name} ({dest_wan.upper()}) trong {ttl_sec} giây, cooldown {cooldown_sec} giây."
                    ),
                    base_config_hash=snapshot_hash,
                    configuration_diff={
                        "sdwan_sites": {
                            "change_type": "IMMEDIATE_STEERING",
                            "site": site,
                            "prefix": prefix,
                            "vlan": vlan_id,
                            "subnet_name": actual_name,
                            "steering_policy": {
                                "traffic_class": actual_name,
                                "primary_wan": source_wan,
                                "failover_wan": dest_wan,
                                "target_tunnel": dst_tunnel_name,
                                "ttl_seconds": ttl_sec,
                                "cooldown_seconds": cooldown_sec,
                            },
                            "sla_delta": {
                                "priority": matched_subnet.get("priority", "normal"),
                                "max_latency_ms": sla_latency,
                                "max_loss_pct": sla_loss,
                                "violation_limit": 2,
                            },
                        }
                    },
                    resources_modified=[f"Runtime Steering Override: {site} / {prefix} -> {dst_tunnel_name} ({ttl_sec}s)"],
                    affected_devices=affected_edges,
                    affected_sites=[site],
                    preconditions_and_dependencies=[
                        f"Đường hầm đích {dst_tunnel_name} ({dest_wan.upper()}) phải đang UP trên BFD.",
                        "SDWANController giữ cơ chế BFD Auto-Failover nếu đường đích gặp sự cố."
                    ],
                    advantages=[
                        f"Thực thi điều phối qua đầu mối duy nhất SDWANController, không bị vòng lặp SLA ghi đè ngược trong {ttl_sec}s.",
                        "Tự động hồi phục êm ái khi hết TTL hoặc ngay khi có sự cố đường đích."
                    ],
                    risk_level=RiskLevel.LOW if idx == 0 else RiskLevel.LOW,
                )
                candidates.append(cand)
            return candidates

        # Nhánh SLA_POLICY_RULE (Thay đổi chính sách SLA theo điều kiện)
        cand_a = CandidateProposal(
            candidate_id=f"CAND-{intent.intent_id}-A",
            intent_id=intent.intent_id,
            candidate_name="Phương án A",
            strategy_type="SLA_FIRST",
            description=(
                f"Cập nhật SLA Policy cho {actual_name} (Subnet {prefix}, site '{site}'): "
                f"Khi {source_wan.upper()} có {metric} {operator} {threshold}{unit_disp} trong 2 chu kỳ probe liên tiếp "
                f"(violation_limit = 2 ~ 6 giây), SDWANController chuyển lưu lượng sang {dst_tunnel_name} ({dest_wan.upper()}). "
                f"Lưu ý: Nếu {source_wan.upper()} hiện đang khỏe mạnh, tuyến hiện tại vẫn được giữ nguyên cho tới khi vi phạm ngưỡng."
            ),
            base_config_hash=snapshot_hash,
            configuration_diff={
                "sdwan_sites": {
                    "change_type": "SLA_POLICY_RULE",
                    "site": site,
                    "prefix": prefix,
                    "vlan": vlan_id,
                    "subnet_name": actual_name,
                    "steering_policy": {
                        "traffic_class": actual_name,
                        "primary_wan": source_wan,
                        "failover_wan": dest_wan,
                        "target_tunnel": dst_tunnel_name,
                        "metric": metric,
                        "operator": operator,
                        "threshold_ms": threshold if metric == "latency" else sla_latency,
                        "threshold": threshold,
                        "violation_limit": 2,
                        "failback_recovery_cycles": 2,
                    },
                    "sla_delta": {
                        "priority": "high",
                        "max_latency_ms": sla_latency,
                        "max_loss_pct": sla_loss,
                        "violation_limit": 2,
                    },
                }
            },
            resources_modified=[f"Chính sách chuyển tuyến SLA của Subnet {prefix} ({actual_name})"],
            affected_devices=affected_edges,
            affected_sites=[site],
            preconditions_and_dependencies=[
                f"Đường truyền WAN đích {dest_wan.upper()} ({dst_tunnel_name}) đang UP và thông tuyến overlay.",
                f"Đường truyền nguồn {source_wan.upper()} ({src_tunnel_name}) đang được giám sát bởi BFD Probe."
            ],
            advantages=[
                f"Phản ứng nhanh sau 2 chu kỳ (~6s) ngay khi {metric} {operator} {threshold}{unit_disp}.",
                "Không thay đổi routing table khi đường truyền chính vẫn đạt SLA."
            ],
            disadvantages=[
                "Độ nhạy cao hơn nếu mạng có dao động tức thời trong 2 chu kỳ ngắn."
            ],
            assumptions=[
                f"Giữ nguyên chính xác ngưỡng người dùng yêu cầu: {threshold}{unit_disp}.",
                "Áp dụng 2 chu kỳ vi phạm liên tiếp và 2 chu kỳ hồi phục."
            ],
            risk_level=RiskLevel.LOW,
        )
        candidates.append(cand_a)

        cand_b = CandidateProposal(
            candidate_id=f"CAND-{intent.intent_id}-B",
            intent_id=intent.intent_id,
            candidate_name="Phương án B",
            strategy_type="BALANCED_RESILIENCE",
            description=(
                f"Cập nhật SLA Policy có lọc dao động cho {actual_name} (Subnet {prefix}, site '{site}'): "
                f"Giữ nguyên ngưỡng {threshold}{unit_disp}, nhưng yêu cầu 3 chu kỳ vi phạm liên tiếp "
                f"(violation_limit = 3 ~ 9 giây) trước khi chuyển sang {dst_tunnel_name} và 3 chu kỳ ổn định trước khi failback."
            ),
            base_config_hash=snapshot_hash,
            configuration_diff={
                "sdwan_sites": {
                    "change_type": "SLA_POLICY_RULE",
                    "site": site,
                    "prefix": prefix,
                    "vlan": vlan_id,
                    "subnet_name": actual_name,
                    "steering_policy": {
                        "traffic_class": actual_name,
                        "primary_wan": source_wan,
                        "failover_wan": dest_wan,
                        "target_tunnel": dst_tunnel_name,
                        "metric": metric,
                        "operator": operator,
                        "threshold_ms": threshold if metric == "latency" else sla_latency,
                        "threshold": threshold,
                        "violation_limit": 3,
                        "failback_recovery_cycles": 3,
                    },
                    "sla_delta": {
                        "priority": "normal",
                        "max_latency_ms": sla_latency,
                        "max_loss_pct": threshold if metric == "packet_loss" else 1.5,
                        "violation_limit": 3,
                    },
                }
            },
            resources_modified=[f"Chính sách chuyển tuyến SLA của Subnet {prefix} ({actual_name})"],
            affected_devices=affected_edges,
            affected_sites=[site],
            preconditions_and_dependencies=[
                f"Hệ thống BFD Probe hoạt động ổn định trên cả {source_wan.upper()} và {dest_wan.upper()}."
            ],
            advantages=[
                f"Ngăn chặn Route Flapping khi chỉ số dao động quanh ngưỡng {threshold}{unit_disp}.",
                "Giảm số lần cập nhật FRR routing table không cần thiết."
            ],
            disadvantages=[
                "Thời gian phản ứng chậm hơn Phương án A khoảng 3 giây (9s vs 6s)."
            ],
            assumptions=[
                f"Giữ nguyên chính xác ngưỡng người dùng yêu cầu: {threshold}{unit_disp}.",
                "Áp dụng bộ lọc hysteresis 3 chu kỳ vi phạm và 3 chu kỳ ổn định."
            ],
            risk_level=RiskLevel.LOW,
        )
        candidates.append(cand_b)

        return candidates
