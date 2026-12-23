"""
execution_gateway.py
====================
Execution Gateway — Đầu mối thực thi và Rollback cấu hình mạng an toàn duy nhất.

Đảm bảo đầy đủ:
  1. Kiểm soát quyền & trạng thái (LIVE_EXECUTION bắt buộc APPROVED hoặc ủy quyền hợp lệ).
  2. Khóa đồng thời (Thread Mutex + CrossProcessExecutionLock) chống thực thi trùng.
  3. Triển khai thực tế qua shared automation_service (tái sử dụng auto_vlan, push_policy_delta,
     provision_single_vlan_on_router, SDWANController — tuyệt đối không tạo engine thứ 2).
  4. Tách biệt Domain (Domain Isolation) và loại bỏ 100% hardcode IP/Subnet/Site.
  5. Dynamic Scoped Snapshot & Rollback + Phát hiện xung đột thay đổi đồng thời + Hậu kiểm Rollback.
  6. Phân biệt trung thực SUCCEEDED, PARTIAL_FAILURE, FAILED, ROLLED_BACK, ROLLBACK_FAILED.
"""

import os
import copy
import yaml
import json
import uuid
import hashlib
import threading
import ipaddress
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime

from .schemas import (
    ProposalState,
    ExecutionMode,
    ExecutionStep,
    DryRunResult,
    ExecutionJob,
    VerificationResult,
)
from .verification_engine import VerificationEngine
from .audit_logger import AuditLogger
from intent.context_collector import ContextCollector
import automation_service as auto_svc

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIGS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "configs"))
DECISION_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "data", "decision"))
SNAPSHOTS_DIR = os.path.join(DECISION_DIR, "snapshots")
JOBS_FILE = os.path.join(DECISION_DIR, "jobs.json")


def _file_sha256(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class ExecutionGateway:
    """Cổng thực thi & hoàn tác cấu hình mạng có bảo vệ đa lớp."""

    def __init__(
        self,
        configs_dir: str = CONFIGS_DIR,
        collector: Optional[ContextCollector] = None,
        audit_logger: Optional[AuditLogger] = None,
        snapshots_dir: Optional[str] = None,
        jobs_file: Optional[str] = None,
        verification_engine: Optional[VerificationEngine] = None,
        lock_path: Optional[str] = None,
    ):
        self.configs_dir = configs_dir
        self.collector = collector or ContextCollector(configs_dir)
        self.verification_engine = verification_engine or VerificationEngine(configs_dir)
        self.audit_logger = audit_logger or AuditLogger()
        self.snapshots_dir = snapshots_dir or SNAPSHOTS_DIR
        self.jobs_file = jobs_file or JOBS_FILE
        self.cross_lock = auto_svc.CrossProcessExecutionLock(lock_path or auto_svc.LOCK_FILE_PATH)
        self._execution_lock = threading.Lock()
        self._active_job_id: Optional[str] = None
        os.makedirs(self.snapshots_dir, exist_ok=True)
        os.makedirs(os.path.dirname(self.jobs_file), exist_ok=True)

    # ─────────────────────────────────────────────────────────
    # PERSISTENCE CHO EXECUTION JOBS
    # ─────────────────────────────────────────────────────────
    def _save_job(self, job: ExecutionJob):
        try:
            jobs = self.list_jobs()
            jobs = [j for j in jobs if j.get("job_id") != job.job_id]
            jobs.insert(0, job.to_dict())
            jobs = jobs[:100]
            with open(self.jobs_file, "w", encoding="utf-8") as f:
                json.dump(jobs, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def list_jobs(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.jobs_file):
            return []
        try:
            with open(self.jobs_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except Exception:
            return []

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        return next((j for j in self.list_jobs() if j.get("job_id") == job_id), None)

    # ─────────────────────────────────────────────────────────
    # 1. DRY-RUN PREVIEW (KHÔNG THAY ĐỔI CẤU HÌNH)
    # ─────────────────────────────────────────────────────────
    def generate_dry_run(self, candidate_dict: Dict[str, Any]) -> DryRunResult:
        """
        Sinh bản xem trước (Dry-run) từ cấu hình thực tế trên đĩa (sdwan_sites.yaml, vlan_config.yaml...).
        Tách biệt hoàn toàn các luồng: VLAN, ACL, SD-WAN.
        """
        job_id = f"JOB-{uuid.uuid4().hex[:8].upper()}"
        cid = candidate_dict["candidate_id"]
        diff = candidate_dict.get("configuration_diff", {})

        affected_files: List[str] = []
        affected_devices = list(candidate_dict.get("affected_devices", []))
        steps: List[ExecutionStep] = []
        warnings: List[str] = []
        irreversible: List[str] = []
        step_counter = 1

        is_vlan_intent = ("vlan_config" in diff or "vlan_meta" in diff)
        is_acl_intent = ("security_policies" in diff)
        is_sdwan_intent = ("sdwan_sites" in diff)

        before_diff_lines: List[str] = []
        after_diff_lines: List[str] = []

        # -------------------------------------------------------------
        # TRƯỜNG HỢP 1: SD-WAN (SLA POLICY VS IMMEDIATE STEERING)
        # -------------------------------------------------------------
        if is_sdwan_intent and not is_vlan_intent and not is_acl_intent:
            affected_files.append("configs/sdwan_sites.yaml")
            sd_diff = diff["sdwan_sites"]
            change_type = sd_diff.get("change_type", "SLA_POLICY_RULE")
            sla_delta = sd_diff.get("sla_delta", {})
            steering = sd_diff.get("steering_policy", {})
            site = sd_diff.get("site", "hq")
            prefixes = sd_diff.get("prefixes") or ([sd_diff.get("prefix")] if sd_diff.get("prefix") else [])
            pfx = prefixes[0] if prefixes else ""
            pfx_label = ", ".join(prefixes) if len(prefixes) <= 3 else f"{len(prefixes)} subnets ({prefixes[0]}, ...)"
            sub_name = sd_diff.get("subnet_name", "")
            prim_wan = steering.get("primary_wan", "mpls")
            fail_wan = steering.get("failover_wan", "public-internet")
            lat_thresh = sla_delta.get("max_latency_ms")
            loss_thresh = sla_delta.get("max_loss_pct")
            viol_lim = sla_delta.get("violation_limit", 2)

            # Đọc động endpoints từ sdwan_sites.yaml cho toàn bộ dải mạng
            sd_cfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "sdwan_sites.yaml"))
            cur_sub = next(
                (s for s in sd_cfg.get("sites", {}).get(site, {}).get("lan_subnets", []) if s.get("prefix") == pfx),
                {},
            )
            ops_list = []
            tun_label = steering.get("target_tunnel") or fail_wan
            for p in (prefixes or [pfx]):
                try:
                    ep_preview = auto_svc.resolve_multisite_sdwan_endpoints(sd_cfg, site, p, fail_wan)
                    tun_label = ep_preview.get("target_tunnel") or tun_label
                    ops_list.extend(ep_preview.get("route_operations", []))
                except Exception:
                    pass

            nh_preview = ops_list[0].get("next_hop", "<dynamic-nexthop>") if ops_list else "<dynamic-nexthop>"
            seen_edges = []
            for o in ops_list:
                eid = o.get("edge_id")
                lbl = f"{eid} ({o.get('mgmt_ip')})"
                if eid and lbl not in seen_edges:
                    seen_edges.append(lbl)
                if eid and eid not in affected_devices:
                    affected_devices.append(eid)
            edge_labels = ", ".join(seen_edges) or f"Edge Router ({site})"

            steps.append(ExecutionStep(
                step_id=step_counter,
                target_component="SNAPSHOT_ENGINE",
                target_device="data/decision/snapshots/",
                action_type="CREATE_BEFORE_SNAPSHOT",
                description="Lưu scoped snapshot bảo toàn sdwan_sites.yaml và bảng định tuyến FRR hiện tại.",
                command_preview=f"capture_scoped_snapshot(domain='SDWAN', site='{site}', prefixes={len(prefixes)})",
                is_reversible=True,
                status="PENDING",
            ))
            step_counter += 1

            if change_type == "IMMEDIATE_STEERING":
                ttl_sec = steering.get("ttl_seconds", 300)
                steps.append(ExecutionStep(
                    step_id=step_counter,
                    target_component="SDWAN_CONTROLLER",
                    target_device="data/decision/sdwan_overrides.json",
                    action_type="SDWAN_OVERRIDE_REGISTER",
                    description=f"Đăng ký điều phối tạm thời (TTL={ttl_sec}s) cho {pfx_label} ({sub_name}) -> {tun_label}.",
                    command_preview=f"write_sdwan_override(site='{site}', prefixes={prefixes}, target='{tun_label}', ttl={ttl_sec})",
                    is_reversible=True,
                    status="PENDING",
                ))
                step_counter += 1
            else:
                steps.append(ExecutionStep(
                    step_id=step_counter,
                    target_component="SDWAN_CONTROLLER",
                    target_device="sdwan_sites.yaml",
                    action_type="SDWAN_SLA_UPDATE",
                    description=(
                        f"Cập nhật SLA Policy cho {pfx} ({sub_name}) tại site '{site}': "
                        f"max_latency_ms={lat_thresh}, max_loss_pct={loss_thresh}, violation_limit={viol_lim}."
                    ),
                    command_preview=f"update_sla(site='{site}', prefix='{pfx}', max_latency_ms={lat_thresh}, max_loss_pct={loss_thresh})",
                    is_reversible=True,
                    status="PENDING",
                ))
                step_counter += 1

            steps.append(ExecutionStep(
                step_id=step_counter,
                target_component="SDWAN_CONTROLLER",
                target_device="SDWANController Daemon",
                action_type="SDWAN_CONTROLLER_SYNC",
                description=f"Đồng bộ đầu mối duy nhất SDWANController ({prim_wan.upper()} / {fail_wan.upper()}).",
                command_preview="sdwan_controller.reload_from_disk()",
                is_reversible=True,
                status="PENDING",
            ))
            step_counter += 1

            steps.append(ExecutionStep(
                step_id=step_counter,
                target_component="ROUTER_STEERING_ENGINE",
                target_device=edge_labels,
                action_type="SDWAN_ROUTER_STEERING",
                description=(
                    f"Thực thi chuyển tuyến ngay {len(prefixes)} subnet qua {tun_label} ({nh_preview})."
                    if change_type == "IMMEDIATE_STEERING"
                    else f"SDWANController sẽ tự động chuyển tuyến {pfx} sang {tun_label} ({nh_preview}) KHI VÀ CHỈ KHI SLA vi phạm."
                ),
                command_preview=f"vtysh: ip route {pfx_label} -> {nh_preview} ({'IMMEDIATE' if change_type == 'IMMEDIATE_STEERING' else 'CONDITIONAL'})",
                is_reversible=True,
                status="PENDING",
            ))
            step_counter += 1

            steps.append(ExecutionStep(
                step_id=step_counter,
                target_component="VERIFICATION_ENGINE",
                target_device="Control & Data Plane",
                action_type="POST_DEPLOY_VERIFY",
                description="Kiểm chứng YAML, FRR route trên Router động và trạng thái đồng bộ SDWANController.",
                command_preview="verification_engine.verify_deployment(domain='SDWAN')",
                is_reversible=True,
                status="PENDING",
            ))

            if len(prefixes) > 1:
                before_diff_lines = [
                    "# File: configs/sdwan_sites.yaml (Hiện tại trên đĩa)",
                    "sites:",
                    f"  {site}:",
                    "    lan_subnets:",
                ] + [f"      - {p} (hiện chạy {prim_wan})" for p in prefixes]
                after_diff_lines = [
                    "# File: data/decision/sdwan_overrides.json + FRR Routing",
                    f"+ site: {site}",
                    f"+ target_tunnel: {tun_label} ({fail_wan.upper()})",
                    f"+ ttl_seconds: {steering.get('ttl_seconds', 300)}",
                    "  affected_prefixes:",
                ] + [f"+   - {p}" for p in prefixes]
            else:
                before_diff_lines = [
                    "# File: configs/sdwan_sites.yaml (Hiện tại trên đĩa)",
                    "sites:",
                    f"  {site}:",
                    "    lan_subnets:",
                    f"      - name: {cur_sub.get('name', sub_name)}",
                    f"        prefix: {pfx}",
                    f"        priority: {cur_sub.get('priority', 'normal')}",
                    f"        max_latency_ms: {cur_sub.get('max_latency_ms', 'default')}",
                    f"        max_loss_pct: {cur_sub.get('max_loss_pct', 'default')}",
                ]
                after_diff_lines = [
                    "# File: configs/sdwan_sites.yaml (Sau khi áp dụng)",
                    "sites:",
                    f"  {site}:",
                    "    lan_subnets:",
                    f"      - name: {sub_name}",
                    f"        prefix: {pfx}",
                    f"+       priority: {sla_delta.get('priority', cur_sub.get('priority', 'high'))}",
                    f"+       max_latency_ms: {lat_thresh}",
                    f"+       max_loss_pct: {loss_thresh}",
                    f"+       violation_limit: {viol_lim}",
                    f"+       # Steering Policy ({change_type}): {prim_wan.upper()} -> {fail_wan.upper()} ({tun_label})",
                ]

        # -------------------------------------------------------------
        # TRƯỜNG HỢP 2: VLAN CONFIGURATION (CREATE / MODIFY / PORT / TRUNK)
        # -------------------------------------------------------------
        elif is_vlan_intent:
            steps.append(ExecutionStep(
                step_id=step_counter,
                target_component="SNAPSHOT_ENGINE",
                target_device="data/decision/snapshots/",
                action_type="CREATE_BEFORE_SNAPSHOT",
                description="Lưu scoped snapshot cho vlan_config.yaml, vlan_meta.yaml, security_policies.yaml và sdwan_sites.yaml.",
                command_preview="capture_scoped_snapshot(domain='VLAN')",
                is_reversible=True,
                status="PENDING",
            ))
            step_counter += 1

            if "vlan_config" in diff:
                affected_files.append("configs/vlan_config.yaml")
                v_cfg = diff["vlan_config"]
                for vid in v_cfg.get("vlans_added", []):
                    steps.append(ExecutionStep(
                        step_id=step_counter,
                        target_component="YAML_CONFIG",
                        target_device="vlan_config.yaml",
                        action_type="VLAN_ADD",
                        description=f"Thêm VLAN ID {vid} vào danh sách vlans và trunk cho phép.",
                        command_preview=f"vlan_config['vlans'].append({vid})",
                        is_reversible=True,
                        status="PENDING",
                    ))
                    step_counter += 1

                for ap in v_cfg.get("access_ports_added", []):
                    steps.append(ExecutionStep(
                        step_id=step_counter,
                        target_component="SWITCH_PORT_CONFIG",
                        target_device=f"DPID {ap.get('dpid')}",
                        action_type="PORT_ASSIGN",
                        description=f"Gán Access Port {ap.get('port')} vào VLAN {ap.get('vlan')} ({ap.get('desc')}).",
                        command_preview=f"sw[dpid={ap.get('dpid')}].access_ports += {{port: {ap.get('port')}, vlan: {ap.get('vlan')}}}",
                        is_reversible=True,
                        status="PENDING",
                    ))
                    step_counter += 1

                for tv in v_cfg.get("trunk_vlans_updated", []):
                    steps.append(ExecutionStep(
                        step_id=step_counter,
                        target_component="SWITCH_TRUNK_CONFIG",
                        target_device=tv.get("name", f"DPID {tv.get('dpid')}"),
                        action_type="TRUNK_VLAN_ALLOW",
                        description=f"Cho phép VLAN {tv.get('vlan')} đi qua Trunk Ports {tv.get('ports')} trên {tv.get('name')}.",
                        command_preview=f"trunk_port_vlans[dpid={tv.get('dpid')}].add({tv.get('vlan')})",
                        is_reversible=True,
                        status="PENDING",
                    ))
                    step_counter += 1

            if "vlan_meta" in diff:
                affected_files.append("configs/vlan_meta.yaml")
                for k, meta in diff["vlan_meta"].items():
                    steps.append(ExecutionStep(
                        step_id=step_counter,
                        target_component="YAML_CONFIG",
                        target_device="vlan_meta.yaml",
                        action_type="VLAN_META_ADD",
                        description=f"Khai báo {meta.get('name')} (Subnet: {meta.get('subnet')}, GW: {meta.get('gateway')}).",
                        command_preview=f"vlan_meta['{k}'] = {json.dumps(meta, ensure_ascii=False)}",
                        is_reversible=True,
                        status="PENDING",
                    ))
                    step_counter += 1

            if is_acl_intent and diff.get("security_policies", {}).get("matrix_delta"):
                affected_files.append("configs/security_policies.yaml")

            steps.append(ExecutionStep(
                step_id=step_counter,
                target_component="RYU_AUTOMATION",
                target_device="Ryu Controller & OVS Switches",
                action_type="ORCHESTRATE_ALL",
                description="Gọi automation_service.push_full_vlan_and_acl_to_ryu() (tái sử dụng auto_vlan + ACL delta).",
                command_preview="auto_vlan.main() + push_acl_policy_for_site(..., force_full=True)",
                is_reversible=True,
                status="PENDING",
            ))
            step_counter += 1

            if "vlan_meta" in diff:
                affected_files.append("configs/sdwan_sites.yaml")
                steps.append(ExecutionStep(
                    step_id=step_counter,
                    target_component="ROUTER_AUTOMATION",
                    target_device="Edge Router & SDWANController",
                    action_type="ROUTER_SUBIF_PROVISION",
                    description="Gọi vlan_router_sync.provision_single_vlan_on_router() tạo sub-interface eth3.<vid>, OSPF/Route và đồng bộ Controller.",
                    command_preview="provision_single_vlan_on_router(vid, subnet, gateway, site)",
                    is_reversible=True,
                    status="PENDING",
                ))
                step_counter += 1

            steps.append(ExecutionStep(
                step_id=step_counter,
                target_component="VERIFICATION_ENGINE",
                target_device="Ryu + Edge Router",
                action_type="POST_DEPLOY_VERIFY",
                description="Kiểm chứng flow trên Ryu/OVS, sub-interface eth3.<vid> và routing table thực tế.",
                command_preview="verification_engine.verify_deployment(domain='VLAN')",
                is_reversible=True,
                status="PENDING",
            ))

            v_cfg_cur = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "vlan_config.yaml"))
            before_diff_lines = [
                "# File: configs/vlan_config.yaml (Hiện tại)",
                f"vlans: {v_cfg_cur.get('vlans', [])}",
            ]
            after_diff_lines = [
                "# File: configs/vlan_config.yaml (Đề xuất)",
                f"+ vlans_added: {diff.get('vlan_config', {}).get('vlans_added', [])}",
                f"+ access_ports_added: {diff.get('vlan_config', {}).get('access_ports_added', [])}",
                f"+ trunk_vlans_updated: {diff.get('vlan_config', {}).get('trunk_vlans_updated', [])}",
            ]

        # -------------------------------------------------------------
        # TRƯỜNG HỢP 3: ACL SECURITY POLICIES (DELTA ONLY, DOMAIN ISOLATED)
        # -------------------------------------------------------------
        elif is_acl_intent:
            affected_files.append("configs/security_policies.yaml")
            sec_diff = diff["security_policies"]
            site = sec_diff.get("site", "hq")
            m_delta = sec_diff.get("matrix_delta", [])
            for r in m_delta:
                act_txt = "CHẶN (DROP)" if r.get("action") == "deny" else "CHO PHÉP (ALLOW)"
                steps.append(ExecutionStep(
                    step_id=step_counter,
                    target_component="OPENFLOW_TABLE_0",
                    target_device=f"OVS Switches ({site.upper()}) via Ryu",
                    action_type="ACL_DELTA_ADD",
                    description=f"Đẩy Delta ACL {act_txt} từ VLAN {r.get('src')} tới VLAN {r.get('dst')} (Priority 500).",
                    command_preview=f"push_acl_policy_for_site('{site}'): ({r.get('src')} -> {r.get('dst')}) = {r.get('action')}",
                    is_reversible=True,
                    status="PENDING",
                ))
                step_counter += 1

            steps.append(ExecutionStep(
                step_id=step_counter,
                target_component="VERIFICATION_ENGINE",
                target_device="Ryu Controller",
                action_type="POST_DEPLOY_VERIFY",
                description="Kiểm chứng Flow Priority 500 trên Ryu Table 0 và kiểm thử kết nối trước/sau.",
                command_preview="verification_engine.verify_deployment(domain='ACL')",
                is_reversible=True,
                status="PENDING",
            ))

            before_diff_lines = [f"# File: configs/security_policies.yaml (Site: {site})"]
            after_diff_lines = [f"+ matrix_delta ({site}): {m_delta}"]

        if candidate_dict.get("strategy_type") == "ZERO_TRUST":
            warnings.append("Phương án phân đoạn Zero-Trust: Đã mở rộng cô lập tới vùng máy chủ/Ban Giám Đốc.")

        return DryRunResult(
            job_id=job_id,
            candidate_id=cid,
            base_config_hash=candidate_dict.get("base_config_hash", ""),
            affected_files=list(set(affected_files)),
            affected_devices=list(dict.fromkeys(affected_devices)),
            steps=steps,
            irreversible_actions=irreversible,
            warnings=warnings,
            ready_for_execution=True,
            before_diff="\n".join(before_diff_lines),
            after_diff="\n".join(after_diff_lines),
        )

    # ─────────────────────────────────────────────────────────
    # 2. EXECUTE CANDIDATE (APPROVAL GATE + LIVE EXECUTION + ROLLBACK)
    # ─────────────────────────────────────────────────────────
    def execute_candidate(
        self,
        candidate_dict: Dict[str, Any],
        mode: str = ExecutionMode.DRY_RUN,
        user: str = "admin",
        authorized_autonomous: bool = False,
    ) -> ExecutionJob:
        """
        Thực thi phương án có kiểm soát:
          - DRY_RUN: Xem trước không thay đổi gì.
          - MOCK_EXECUTION: Mô phỏng trọn vẹn không sửa file đĩa thật hay GNS3.
          - LIVE_EXECUTION: Bắt buộc state == APPROVED/EXECUTING (hoặc authorized_autonomous=True),
            triển khai xuống cấu hình YAML + Ryu/OVS + Edge Router/SDWANController,
            verify thực tế, và Rollback có kiểm soát nếu lỗi hoặc PARTIAL_FAILURE.
        """
        cid = candidate_dict["candidate_id"]
        prop_state = candidate_dict.get("state")

        # Chặn tuyệt đối trạng thái lỗi thời/từ chối/đã chạy ở cả MOCK & LIVE
        if prop_state in (ProposalState.REJECTED, ProposalState.STALE, ProposalState.EXPIRED) and mode != ExecutionMode.DRY_RUN:
            raise ValueError(f"Không thể thực thi phương án '{cid}' đang ở trạng thái '{prop_state}'.")

        # Kiểm tra quyền phê duyệt nghiêm ngặt cho LIVE_EXECUTION
        if mode == ExecutionMode.LIVE_EXECUTION and not authorized_autonomous:
            if prop_state not in (ProposalState.APPROVED, ProposalState.EXECUTING):
                raise PermissionError(
                    f"Từ chối LIVE_EXECUTION cho '{cid}': Bắt buộc phải được Admin phê duyệt (APPROVED) trước khi triển khai "
                    f"(trạng thái hiện tại: '{prop_state}')."
                )

        # Kiểm tra khóa tài nguyên trong process & cross-process
        if not self._execution_lock.acquire(blocking=False):
            raise RuntimeError(f"Hệ thống đang bận thực thi một tác vụ khác ({self._active_job_id}). Vui lòng đợi!")

        dry_run = self.generate_dry_run(candidate_dict)
        job_id = dry_run.job_id
        self._active_job_id = job_id

        job = ExecutionJob(
            job_id=job_id,
            candidate_id=cid,
            state=ProposalState.EXECUTING,
            mode=mode,
            requested_by=user,
            approved_by=candidate_dict.get("approved_by"),
            started_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            dry_run=dry_run,
        )

        try:
            self.audit_logger.log(
                event_type="EXECUTION_START",
                description=f"Bắt đầu thực thi phương án [{candidate_dict.get('candidate_name')}] ở chế độ [{mode}].",
                user=user,
                candidate_id=cid,
                job_id=job_id,
                details={"mode": mode, "authorized_autonomous": authorized_autonomous},
            )

            if mode == ExecutionMode.DRY_RUN:
                job.state = ProposalState.VALIDATED
                job.completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self._save_job(job)
                return job

            diff = candidate_dict.get("configuration_diff", {})

            # Tạo Scoped Snapshot trước khi chạm cấu hình
            snapshot_id = self._create_scoped_snapshot(job_id, cid, diff, capture_live_router=(mode == ExecutionMode.LIVE_EXECUTION))
            job.rollback_snapshot_id = snapshot_id

            if mode == ExecutionMode.MOCK_EXECUTION:
                for st in dry_run.steps:
                    st.status = "EXECUTED"
            elif mode == ExecutionMode.LIVE_EXECUTION:
                with self.cross_lock.acquire(blocking=True, timeout=20.0):
                    exec_summary = self._apply_live_changes(diff, snapshot_id, dry_run)
                    if exec_summary.get("partial_failure"):
                        job.state = ProposalState.PARTIAL_FAILURE
                        job.error_message = "; ".join(exec_summary["errors"])
                        self.audit_logger.log(
                            event_type="PARTIAL_FAILURE",
                            description=f"Triển khai dang dở ({job.error_message}). Tiến hành Rollback đúng phạm vi...",
                            user=user,
                            candidate_id=cid,
                            job_id=job_id,
                            status="FAILED",
                            details=exec_summary,
                        )
                        rb_ok, rb_msg = self._rollback_from_snapshot(snapshot_id, live_mode=True, user=user, job_id=job_id)
                        job.state = ProposalState.ROLLED_BACK if rb_ok else ProposalState.ROLLBACK_FAILED
                        if not rb_ok:
                            job.error_message += f" | ROLLBACK FAILED: {rb_msg}"
                        else:
                            job.error_message += f" | Đã Rollback an toàn: {rb_msg}"
                        job.completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        self._save_job(job)
                        return job

            # Verification Engine
            job.state = ProposalState.VERIFYING
            verification = self.verification_engine.verify_deployment(
                job_id=job_id,
                diff=diff,
                live_mode=(mode == ExecutionMode.LIVE_EXECUTION),
            )
            job.verification = verification

            if verification.all_passed:
                job.state = ProposalState.SUCCEEDED
                job.completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.audit_logger.log(
                    event_type="EXECUTION_SUCCESS",
                    description="Triển khai thành công và vượt qua toàn bộ các bước kiểm chứng Control/Data Plane.",
                    user=user,
                    candidate_id=cid,
                    job_id=job_id,
                    details={"checks": verification.checks},
                )
            else:
                job.state = ProposalState.ROLLING_BACK
                self.audit_logger.log(
                    event_type="EXECUTION_FAILED",
                    description=f"Kiểm chứng thất bại ({'; '.join(verification.errors)}). Đang tiến hành Rollback tự động...",
                    user=user,
                    candidate_id=cid,
                    job_id=job_id,
                    status="FAILED",
                )
                rb_ok, rb_msg = self._rollback_from_snapshot(
                    snapshot_id, live_mode=(mode == ExecutionMode.LIVE_EXECUTION), user=user, job_id=job_id
                )
                if rb_ok:
                    job.state = ProposalState.ROLLED_BACK
                    job.error_message = f"Kiểm chứng thất bại: {'; '.join(verification.errors)}. Đã khôi phục trạng thái cũ an toàn ({rb_msg})."
                else:
                    job.state = ProposalState.ROLLBACK_FAILED
                    job.error_message = f"Kiểm chứng thất bại: {'; '.join(verification.errors)}. ROLLBACK FAILED: {rb_msg}"
                job.completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            self._save_job(job)
            return job

        except Exception as e:
            job.state = ProposalState.FAILED
            job.error_message = f"Lỗi ngoại lệ trong quá trình thực thi: {e}"
            job.completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            if job.rollback_snapshot_id:
                try:
                    rb_ok, rb_msg = self._rollback_from_snapshot(
                        job.rollback_snapshot_id,
                        live_mode=(mode == ExecutionMode.LIVE_EXECUTION),
                        user=user,
                        job_id=job_id,
                    )
                    job.state = ProposalState.ROLLED_BACK if rb_ok else ProposalState.ROLLBACK_FAILED
                    if not rb_ok:
                        job.error_message += f" | ROLLBACK FAILED: {rb_msg}"
                except Exception as re_exc:
                    job.state = ProposalState.ROLLBACK_FAILED
                    job.error_message += f" | Lỗi Rollback: {re_exc}"

            self.audit_logger.log(
                event_type="EXECUTION_ERROR",
                description=f"Sự cố thực thi: {job.error_message}",
                user=user,
                candidate_id=cid,
                job_id=job_id,
                status="ERROR",
            )
            self._save_job(job)
            return job

        finally:
            self._active_job_id = None
            self._execution_lock.release()

    # ─────────────────────────────────────────────────────────
    # 3. ROLLBACK THEO YÊU CẦU TỪ JOB ĐÃ CHẠY
    # ─────────────────────────────────────────────────────────
    def rollback_job(self, job_id: str, user: str = "admin") -> Dict[str, Any]:
        """Thực hiện Rollback có kiểm soát cho một Job đã triển khai trước đó."""
        job_dict = self.get_job(job_id)
        if not job_dict:
            raise ValueError(f"Không tìm thấy Job '{job_id}' để rollback.")
        snap_file = job_dict.get("rollback_snapshot_id")
        if not snap_file or not os.path.exists(snap_file):
            raise FileNotFoundError(f"Không tìm thấy snapshot cho Job '{job_id}'.")

        live_mode = (job_dict.get("mode") == ExecutionMode.LIVE_EXECUTION)
        with self.cross_lock.acquire(blocking=True, timeout=20.0):
            rb_ok, rb_msg = self._rollback_from_snapshot(snap_file, live_mode=live_mode, user=user, job_id=job_id)

        new_state = ProposalState.ROLLED_BACK if rb_ok else ProposalState.ROLLBACK_FAILED
        jobs = self.list_jobs()
        for j in jobs:
            if j.get("job_id") == job_id:
                j["state"] = new_state
                j["rollback_message"] = rb_msg
                j["rolled_back_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(self.jobs_file, "w", encoding="utf-8") as f:
            json.dump(jobs, f, ensure_ascii=False, indent=2)

        return {"job_id": job_id, "state": new_state, "success": rb_ok, "message": rb_msg}

    # ─────────────────────────────────────────────────────────
    # 4. SCOPED SNAPSHOT & APPLY LIVE CHANGES
    # ─────────────────────────────────────────────────────────
    def _compute_config_hashes(self) -> Dict[str, str]:
        return {
            fname: _file_sha256(os.path.join(self.configs_dir, fname))
            for fname in ["vlan_config.yaml", "vlan_meta.yaml", "security_policies.yaml", "sdwan_sites.yaml"]
        }

    def _create_scoped_snapshot(
        self, job_id: str, candidate_id: str, diff: Dict[str, Any], capture_live_router: bool = False
    ) -> str:
        """Tạo Scoped Snapshot lưu đúng phạm vi đối tượng sẽ thay đổi + hash bảo vệ đồng thời."""
        vcfg = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "vlan_config.yaml"))
        vmeta = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "vlan_meta.yaml"))
        sec = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "security_policies.yaml"))
        sd = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "sdwan_sites.yaml"))

        domain = "SDWAN" if ("sdwan_sites" in diff and "vlan_config" not in diff and "security_policies" not in diff) else (
            "VLAN" if ("vlan_config" in diff or "vlan_meta" in diff) else "ACL"
        )

        before_records: Dict[str, Any] = {}
        if domain == "VLAN":
            vc_diff = diff.get("vlan_config", {})
            before_records["vlans_list"] = list(vcfg.get("vlans", []))
            before_records["vlans_added"] = list(vc_diff.get("vlans_added", []))
            before_records["meta_keys"] = {}
            for k in diff.get("vlan_meta", {}).keys():
                before_records["meta_keys"][k] = copy.deepcopy(vmeta.get(k))
                vid_tok = str(k).split("_")[-1]
                if vid_tok.isdigit():
                    before_records["meta_keys"][int(vid_tok)] = copy.deepcopy(vmeta.get(int(vid_tok)))

            # Lưu trạng thái cũ của riêng switch/port & trunk sẽ đụng vào
            touched_dpids = {ap.get("dpid") for ap in vc_diff.get("access_ports_added", [])} | {
                tv.get("dpid") for tv in vc_diff.get("trunk_vlans_updated", [])
            }
            before_records["switches_before"] = {
                sw.get("dpid"): {
                    "access_ports": copy.deepcopy(sw.get("access_ports", [])),
                    "trunk_port_vlans": copy.deepcopy(sw.get("trunk_port_vlans", {})),
                }
                for sw in vcfg.get("switches", [])
                if sw.get("dpid") in touched_dpids
            }
            # Lưu ACL ô cũ nếu VLAN mới tạo kèm isolate_from
            if "security_policies" in diff:
                site = (next(iter(diff.get("vlan_meta", {}).values()), {}) or {}).get("site", "hq")
                before_records["acl_cells"] = self._snapshot_acl_cells(sec, site, diff["security_policies"].get("matrix_delta", []))
                before_records["acl_site"] = site
            before_records["sdwan_site_subnets"] = copy.deepcopy(sd.get("sites", {}))

        elif domain == "ACL":
            sec_diff = diff.get("security_policies", {})
            site = sec_diff.get("site", "hq")
            before_records["acl_site"] = site
            before_records["acl_cells"] = self._snapshot_acl_cells(sec, site, sec_diff.get("matrix_delta", []))

        elif domain == "SDWAN":
            sd_diff = diff.get("sdwan_sites", {})
            site = sd_diff.get("site", "hq")
            prefixes = sd_diff.get("prefixes") or ([sd_diff.get("prefix")] if sd_diff.get("prefix") else [])
            pfx = prefixes[0] if prefixes else sd_diff.get("prefix")
            cur_sub = next((s for s in sd.get("sites", {}).get(site, {}).get("lan_subnets", []) if s.get("prefix") == pfx), None)
            all_overrides = auto_svc.read_sdwan_overrides()
            before_records["sdwan_site"] = site
            before_records["sdwan_prefix"] = pfx
            before_records["sdwan_prefixes"] = list(prefixes)
            before_records["sdwan_change_type"] = sd_diff.get("change_type", "SLA_POLICY_RULE")
            before_records["subnet_before"] = copy.deepcopy(cur_sub)
            before_records["override_before"] = copy.deepcopy(all_overrides.get(f"{site}::{pfx}"))
            before_records["overrides_before"] = {p: copy.deepcopy(all_overrides.get(f"{site}::{p}")) for p in prefixes}

            rt_status = self.collector.get_runtime_sdwan_status()
            site_tuns = [t for e in sd.get("sites", {}).get(site, {}).get("edges", []) for t in e.get("tunnels", [])]
            default_tun = site_tuns[0].get("name") if site_tuns else "tun-mpls"
            cand_colors = []
            for e in sd.get("sites", {}).get(site, {}).get("edges", []):
                for t in e.get("tunnels", []):
                    col = t.get("color")
                    if col and col not in cand_colors:
                        cand_colors.append(col)
            if not cand_colors:
                cand_colors = [
                    sd_diff.get("steering_policy", {}).get("primary_wan", "mpls"),
                    sd_diff.get("steering_policy", {}).get("failover_wan", "public-internet"),
                ]

            prev_tuns_map: Dict[str, str] = {}
            prev_cols_map: Dict[str, str] = {}
            for p in (prefixes or ([pfx] if pfx else [])):
                cur_rt_sub = next((s for s in rt_status.get("subnets", []) if s.get("site") == site and s.get("prefix") == p), {})
                ptun = cur_rt_sub.get("current_tunnel") or default_tun
                pcol = next(
                    (t.get("color") for e in sd.get("sites", {}).get(site, {}).get("edges", []) for t in e.get("tunnels", []) if t.get("name") == ptun),
                    sd_diff.get("steering_policy", {}).get("primary_wan", "mpls"),
                )
                if capture_live_router and p:
                    try:
                        for col in cand_colors:
                            probe_plan = auto_svc.resolve_multisite_sdwan_endpoints(sd, site, p, col)
                            ops = probe_plan.get("route_operations") or []
                            if ops and self.verification_engine.verify_router_route(ops[0]["mgmt_ip"], p, ops[0]["next_hop"]).get("status") == "PASS":
                                pcol = col
                                ptun = probe_plan.get("target_tunnel") or ops[0].get("tunnel_name") or ptun
                                if p == pfx:
                                    before_records["route_plan_before"] = probe_plan
                                break
                    except Exception:
                        if p == pfx:
                            before_records["route_plan_before"] = None
                prev_tuns_map[p] = ptun
                prev_cols_map[p] = pcol

            before_records["previous_tunnels"] = prev_tuns_map
            before_records["previous_colors"] = prev_cols_map
            before_records["previous_tunnel"] = prev_tuns_map.get(pfx, default_tun) if pfx else default_tun
            before_records["previous_wan_color"] = prev_cols_map.get(pfx, sd_diff.get("steering_policy", {}).get("primary_wan", "mpls")) if pfx else "mpls"

        snap_payload = {
            "snapshot_id": job_id,
            "job_id": job_id,
            "candidate_id": candidate_id,
            "domain": domain,
            "diff": diff,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "pre_file_hashes": self._compute_config_hashes(),
            "post_file_hashes": {},
            "before_records": before_records,
            "completed_targets": [],
            "raw_configs": {"vlan_config": vcfg, "vlan_meta": vmeta, "security_policies": sec, "sdwan_sites": sd},
        }
        snap_file = os.path.join(self.snapshots_dir, f"snapshot_{job_id}.json")
        with open(snap_file, "w", encoding="utf-8") as f:
            json.dump(snap_payload, f, ensure_ascii=False, indent=2)
        return snap_file

    def _snapshot_acl_cells(self, sec_cfg: Dict[str, Any], site: str, matrix_delta: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        sites_pol = sec_cfg.get("sites", {})
        mat = sites_pol.get(site, {}).get("matrix") if site in sites_pol else sec_cfg.get("matrix", {})
        mat = mat or {}
        cells = []
        for r in matrix_delta:
            s_key = r["src"]
            d_key = r["dst"]
            row = mat.get(s_key) or mat.get(str(s_key)) or {}
            if d_key in row:
                old_act = row[d_key]
            elif str(d_key) in row:
                old_act = row[str(d_key)]
            else:
                old_act = None
            cells.append({"src": s_key, "dst": d_key, "old_action": old_act})
        return cells

    def _update_snapshot_after_apply(self, snap_file: str, completed_targets: List[str]):
        with open(snap_file, "r", encoding="utf-8") as f:
            snap = json.load(f)
        snap["completed_targets"] = completed_targets
        snap["post_file_hashes"] = self._compute_config_hashes()
        with open(snap_file, "w", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=False, indent=2)

    def _apply_live_changes(self, diff: Dict[str, Any], snap_file: str, dry_run: DryRunResult) -> Dict[str, Any]:
        """
        Triển khai thực tế xuống YAML + Ryu/OVS + Edge Router/SDWANController.
        Theo dõi hoàn thành từng bước để phát hiện chính xác PARTIAL_FAILURE.
        """
        completed_targets: List[str] = []
        errors: List[str] = []

        def _mark_step(action_prefix: str, status: str, err: str = ""):
            for st in dry_run.steps:
                if action_prefix in st.action_type:
                    st.status = status
                    if err:
                        st.error = err

        is_vlan = ("vlan_config" in diff or "vlan_meta" in diff)
        is_acl_only = ("security_policies" in diff and not is_vlan)
        is_sdwan = ("sdwan_sites" in diff and not is_vlan and not is_acl_only)

        # ─────────────────────────────────────────────────────
        # 1. LIVE EXECUTION: DOMAIN VLAN
        # ─────────────────────────────────────────────────────
        if is_vlan:
            site = "hq"
            if "vlan_meta" in diff and diff["vlan_meta"]:
                first_meta = next(iter(diff["vlan_meta"].values()))
                site = first_meta.get("site", "hq")

            # Bước 1A: Cập nhật vlan_config.yaml, vlan_meta.yaml, security_policies.yaml
            if "vlan_config" in diff:
                v_path = os.path.join(self.configs_dir, "vlan_config.yaml")
                cfg = auto_svc.load_yaml_safe(v_path)
                vc_diff = diff["vlan_config"]
                for vid in vc_diff.get("vlans_added", []):
                    if vid not in cfg.setdefault("vlans", []):
                        cfg["vlans"].append(vid)
                cfg["vlans"] = sorted(set(cfg.get("vlans", [])))

                for ap in vc_diff.get("access_ports_added", []):
                    for sw in cfg.get("switches", []):
                        if sw.get("dpid") == ap.get("dpid"):
                            sw["access_ports"] = [p for p in sw.get("access_ports", []) if p.get("port") != ap.get("port")]
                            sw["access_ports"].append(ap)

                for tv in vc_diff.get("trunk_vlans_updated", []):
                    t_dpid = tv.get("dpid")
                    t_vid = int(tv.get("vlan"))
                    for sw in cfg.get("switches", []):
                        if sw.get("dpid") == t_dpid:
                            tpv = sw.setdefault("trunk_port_vlans", {})
                            for p in tv.get("ports", sw.get("trunk_ports", [])):
                                pkey = str(p) if str(p) in tpv else (p if p in tpv else str(p))
                                cur_list = list(tpv.get(pkey, []))
                                if t_vid not in cur_list:
                                    cur_list.append(t_vid)
                                tpv[pkey] = sorted(set(cur_list))

                auto_svc.save_yaml_safe(v_path, cfg)
                completed_targets.append("YAML_VLAN_CONFIG")
                _mark_step("VLAN_ADD", "EXECUTED")
                _mark_step("PORT_ASSIGN", "EXECUTED")
                _mark_step("TRUNK_VLAN_ALLOW", "EXECUTED")

            if "vlan_meta" in diff:
                m_path = os.path.join(self.configs_dir, "vlan_meta.yaml")
                meta = auto_svc.load_yaml_safe(m_path)
                for k, val in diff["vlan_meta"].items():
                    meta[k] = val
                    vid_tok = str(k).split("_")[-1]
                    if vid_tok.isdigit():
                        meta[int(vid_tok)] = val
                auto_svc.save_yaml_safe(m_path, meta)
                completed_targets.append("YAML_VLAN_META")
                _mark_step("VLAN_META_ADD", "EXECUTED")

            # Cập nhật security_policies.yaml cho VLAN mới (mặc định allow cùng VLAN, deny khác VLAN, cộng matrix_delta)
            if "vlan_config" in diff or "security_policies" in diff:
                self._sync_security_policies_for_vlan(site, diff)
                completed_targets.append("YAML_SECURITY_POLICY")

            # Lưu post-hash trước khi push thiết bị
            self._update_snapshot_after_apply(snap_file, completed_targets)

            # Bước 1B: Đẩy OpenFlow Table 0/1 + ACL xuống Ryu/OVS
            try:
                ryu_res = auto_svc.push_full_vlan_and_acl_to_ryu(self.configs_dir)
                if ryu_res.get("errors"):
                    errors.extend(ryu_res["errors"])
                    _mark_step("ORCHESTRATE_ALL", "FAILED", "; ".join(ryu_res["errors"]))
                else:
                    completed_targets.append("RYU_OPENFLOW_VLAN")
                    _mark_step("ORCHESTRATE_ALL", "EXECUTED")
            except Exception as exc:
                errors.append(f"Ryu/OVS deployment failed: {exc}")
                _mark_step("ORCHESTRATE_ALL", "FAILED", str(exc))

            # Bước 1C: Provision sub-interface eth3.<vid> + Route trên Edge Router (chỉ khi không lỗi Ryu)
            if "vlan_meta" in diff and not errors:
                for k, val in diff["vlan_meta"].items():
                    vid_tok = str(k).split("_")[-1]
                    if not vid_tok.isdigit():
                        continue
                    vid = int(vid_tok)
                    ok_rt, msg_rt = auto_svc.provision_vlan_router_and_sdwan(
                        vid=vid,
                        name=val.get("name", f"VLAN {vid}"),
                        subnet=val.get("subnet"),
                        gateway=val.get("gateway"),
                        site=val.get("site", site),
                        priority=val.get("priority", "normal"),
                        configs_dir=self.configs_dir,
                    )
                    if ok_rt:
                        completed_targets.append(f"ROUTER_SUBIF_{vid}")
                        _mark_step("ROUTER_SUBIF_PROVISION", "EXECUTED")
                    else:
                        errors.append(msg_rt)
                        _mark_step("ROUTER_SUBIF_PROVISION", "FAILED", msg_rt)

            self._update_snapshot_after_apply(snap_file, completed_targets)
            return {
                "completed_targets": completed_targets,
                "errors": errors,
                "partial_failure": bool(errors) and bool(completed_targets),
            }

        # ─────────────────────────────────────────────────────
        # 2. LIVE EXECUTION: DOMAIN ACL (DELTA ONLY)
        # ─────────────────────────────────────────────────────
        if is_acl_only:
            sec_diff = diff["security_policies"]
            site = sec_diff.get("site", "hq")
            p_path = os.path.join(self.configs_dir, "security_policies.yaml")
            pol = auto_svc.load_yaml_safe(p_path)
            sites_sec = pol.setdefault("sites", {})
            site_pol = sites_sec.setdefault(site, {"vlans": [], "matrix": {}, "deployed_matrix": {}})
            old_deployed = copy.deepcopy(site_pol.get("deployed_matrix") or site_pol.get("matrix") or {})
            mat = site_pol.setdefault("matrix", {})

            for r in sec_diff.get("matrix_delta", []):
                s_vid, d_vid, act = int(r["src"]), int(r["dst"]), r["action"]
                s_key = s_vid if s_vid in mat else (str(s_vid) if str(s_vid) in mat else s_vid)
                row = mat.setdefault(s_key, {})
                d_key = d_vid if d_vid in row else (str(d_vid) if str(d_vid) in row else d_vid)
                row[d_key] = act
                for lst_k in (s_vid, d_vid):
                    if lst_k not in site_pol.setdefault("vlans", []):
                        site_pol["vlans"].append(lst_k)

            if site == "hq":
                pol["matrix"] = copy.deepcopy(mat)
                pol["vlans"] = list(site_pol["vlans"])

            auto_svc.save_yaml_safe(p_path, pol)
            completed_targets.append("YAML_SECURITY_POLICY")
            self._update_snapshot_after_apply(snap_file, completed_targets)

            try:
                acl_res = auto_svc.push_acl_policy_for_site(
                    site=site,
                    current_matrix=mat,
                    deployed_matrix=old_deployed,
                    force_full=False,
                    configs_dir=self.configs_dir,
                )
                if acl_res.get("errors"):
                    errors.extend(acl_res["errors"])
                    _mark_step("ACL_DELTA_ADD", "FAILED", "; ".join(acl_res["errors"]))
                else:
                    site_pol["deployed_matrix"] = copy.deepcopy(mat)
                    if site == "hq":
                        pol["deployed_matrix"] = copy.deepcopy(mat)
                    auto_svc.save_yaml_safe(p_path, pol)
                    completed_targets.append("RYU_ACL_DELTA")
                    _mark_step("ACL_DELTA_ADD", "EXECUTED")
            except Exception as exc:
                errors.append(f"Ryu ACL delta push failed: {exc}")
                _mark_step("ACL_DELTA_ADD", "FAILED", str(exc))

            self._update_snapshot_after_apply(snap_file, completed_targets)
            return {
                "completed_targets": completed_targets,
                "errors": errors,
                "partial_failure": bool(errors) and bool(completed_targets),
            }

        # ─────────────────────────────────────────────────────
        # 3. LIVE EXECUTION: DOMAIN SD-WAN (ĐỘNG MULTI-SITE + OVERRIDE COORDINATION)
        # ─────────────────────────────────────────────────────
        if is_sdwan:
            sd_diff = diff["sdwan_sites"]
            change_type = sd_diff.get("change_type", "SLA_POLICY_RULE")
            target_site = sd_diff.get("site", "hq")
            pfx = sd_diff.get("prefix")
            sla = sd_diff.get("sla_delta", {})
            steering = sd_diff.get("steering_policy", {})
            fail_wan = steering.get("failover_wan", "public-internet")

            s_path = os.path.join(self.configs_dir, "sdwan_sites.yaml")
            sd_cfg = auto_svc.load_yaml_safe(s_path)

            if change_type == "SLA_POLICY_RULE":
                # Cập nhật SLA ngưỡng vào sdwan_sites.yaml & báo SDWANController nạp lại (CHƯA ép chuyển route nếu MPLS đang khỏe!)
                found_sub = False
                for sub in sd_cfg.get("sites", {}).get(target_site, {}).get("lan_subnets", []):
                    if sub.get("prefix") == pfx:
                        if "priority" in sla:
                            sub["priority"] = sla["priority"]
                        if "max_latency_ms" in sla:
                            sub["max_latency_ms"] = sla["max_latency_ms"]
                        if "max_loss_pct" in sla:
                            sub["max_loss_pct"] = sla["max_loss_pct"]
                        if "violation_limit" in sla:
                            sub["violation_limit"] = sla["violation_limit"]
                        found_sub = True
                        break
                if not found_sub:
                    errors.append(f"Không tìm thấy subnet '{pfx}' trong site '{target_site}' của sdwan_sites.yaml.")
                else:
                    auto_svc.save_yaml_safe(s_path, sd_cfg)
                    completed_targets.append("YAML_SDWAN_SLA")
                    _mark_step("SDWAN_SLA_UPDATE", "EXECUTED")
                    ctrl = auto_svc.get_registered_sdwan_controller()
                    if ctrl is not None:
                        try:
                            ctrl.reload_from_disk(redistribute=False)
                        except Exception as exc:
                            errors.append(f"SDWANController sync error: {exc}")
                    completed_targets.append("SDWAN_CONTROLLER_SYNC")
                    _mark_step("SDWAN_CONTROLLER_SYNC", "EXECUTED")
                    _mark_step("SDWAN_ROUTER_STEERING", "EXECUTED")

            else:
                # IMMEDIATE_STEERING: Giải phân giải động endpoints (1 hoặc nhiều prefix) + ghi override + đẩy tuyến hai chiều
                try:
                    rt_status = self.collector.get_runtime_sdwan_status()
                    prefixes_to_steer = sd_diff.get("prefixes") or ([pfx] if pfx else [])
                    sub_meta_map = {
                        s.get("prefix"): s for s in (sd_diff.get("subnets") or []) if isinstance(s, dict) and s.get("prefix")
                    }
                    with open(snap_file, "r", encoding="utf-8") as sf:
                        snap_json = json.load(sf)
                    prev_tuns_map = snap_json.get("before_records", {}).get("previous_tunnels", {})
                    prev_tun_default = snap_json.get("before_records", {}).get("previous_tunnel", "tun-mpls")

                    all_ops = []
                    for cur_pfx in prefixes_to_steer:
                        plan = auto_svc.resolve_multisite_sdwan_endpoints(sd_cfg, target_site, cur_pfx, fail_wan)
                        tgt_tun = plan.get("target_tunnel")
                        tun_state = rt_status.get("tunnels", {}).get(tgt_tun, {}).get("status")
                        if tun_state == "DOWN":
                            raise RuntimeError(f"Từ chối chuyển tuyến vì tunnel đích '{tgt_tun}' hiện đang DOWN.")
                        vid_item = (sub_meta_map.get(cur_pfx) or {}).get("vlan", sd_diff.get("vlan"))
                        auto_svc.write_sdwan_override(
                            site=target_site,
                            prefix=cur_pfx,
                            target_wan_color=fail_wan,
                            target_tunnel=tgt_tun,
                            owner="AI_DECISION_ENGINE",
                            reason=f"Controlled Steering {dry_run.candidate_id}",
                            ttl_seconds=int(steering.get("ttl_seconds", 300)),
                            cooldown_seconds=int(steering.get("cooldown_seconds", 30)),
                            vlan=vid_item,
                            previous_tunnel=prev_tuns_map.get(cur_pfx, prev_tun_default),
                        )
                        all_ops.extend(plan.get("route_operations", []))

                    completed_targets.append("SDWAN_OVERRIDE_WRITE")
                    _mark_step("SDWAN_OVERRIDE_REGISTER", "EXECUTED")

                    ok_rt, errs_rt = auto_svc.apply_dynamic_route_operations(all_ops)
                    if ok_rt:
                        completed_targets.append("SDWAN_DYNAMIC_ROUTES")
                        _mark_step("SDWAN_ROUTER_STEERING", "EXECUTED")
                        ctrl = auto_svc.get_registered_sdwan_controller()
                        if ctrl is not None:
                            ctrl.reload_from_disk(redistribute=False)
                        completed_targets.append("SDWAN_CONTROLLER_SYNC")
                        _mark_step("SDWAN_CONTROLLER_SYNC", "EXECUTED")
                    else:
                        errors.extend(errs_rt)
                        _mark_step("SDWAN_ROUTER_STEERING", "FAILED", "; ".join(errs_rt))
                except Exception as exc:
                    errors.append(str(exc))
                    _mark_step("SDWAN_ROUTER_STEERING", "FAILED", str(exc))

            self._update_snapshot_after_apply(snap_file, completed_targets)
            return {
                "completed_targets": completed_targets,
                "errors": errors,
                "partial_failure": bool(errors) and bool(completed_targets),
            }

        return {"completed_targets": completed_targets, "errors": errors, "partial_failure": False}

    def _sync_security_policies_for_vlan(self, site: str, diff: Dict[str, Any]):
        p_path = os.path.join(self.configs_dir, "security_policies.yaml")
        pol = auto_svc.load_yaml_safe(p_path)
        sites_sec = pol.setdefault("sites", {})
        site_pol = sites_sec.setdefault(site, {"vlans": [], "matrix": {}, "deployed_matrix": {}})
        vlans = site_pol.setdefault("vlans", [])
        mat = site_pol.setdefault("matrix", {})

        for vid in diff.get("vlan_config", {}).get("vlans_added", []):
            if vid not in vlans:
                vlans.append(vid)
        vlans = sorted(set(vlans))
        site_pol["vlans"] = vlans

        for s in vlans:
            s_key = s if s in mat else (str(s) if str(s) in mat else s)
            row = mat.setdefault(s_key, {})
            for d in vlans:
                d_key = d if d in row else (str(d) if str(d) in row else d)
                if d_key not in row:
                    row[d_key] = "allow" if s == d else "deny"

        for r in diff.get("security_policies", {}).get("matrix_delta", []):
            s_vid, d_vid, act = int(r["src"]), int(r["dst"]), r["action"]
            s_key = s_vid if s_vid in mat else (str(s_vid) if str(s_vid) in mat else s_vid)
            row = mat.setdefault(s_key, {})
            d_key = d_vid if d_vid in row else (str(d_vid) if str(d_vid) in row else d_vid)
            row[d_key] = act

        if site == "hq":
            pol["vlans"] = list(vlans)
            pol["matrix"] = copy.deepcopy(mat)
        auto_svc.save_yaml_safe(p_path, pol)

    # ─────────────────────────────────────────────────────────
    # 5. DYNAMIC SCOPED ROLLBACK + CONCURRENT CONFLICT DETECTION + VERIFICATION
    # ─────────────────────────────────────────────────────────
    def _rollback_from_snapshot(
        self, snapshot_file: str, live_mode: bool = False, user: str = "admin", job_id: str = ""
    ) -> Tuple[bool, str]:
        if not os.path.exists(snapshot_file):
            raise FileNotFoundError(f"Không tìm thấy file snapshot để rollback: {snapshot_file}")

        with open(snapshot_file, "r", encoding="utf-8") as f:
            snap = json.load(f)

        if not live_mode:
            self.audit_logger.log(
                event_type="ROLLBACK",
                description=f"Rollback mô phỏng hoàn tất từ [{os.path.basename(snapshot_file)}].",
                user=user,
                candidate_id=snap.get("candidate_id"),
                job_id=job_id,
                details={"snapshot": snapshot_file, "mode": "MOCK"},
            )
            return True, "Rollback mô phỏng thành công"

        domain = snap.get("domain")
        diff = snap.get("diff", {})
        before = snap.get("before_records", {})
        completed_targets = set(snap.get("completed_targets", []))
        post_hashes = snap.get("post_file_hashes", {})
        cur_hashes = self._compute_config_hashes()

        # Kiểm tra sửa đổi đồng thời (Concurrent modification check - Section H5)
        conflicts = self._detect_concurrent_conflicts(domain, diff, before, post_hashes, cur_hashes)
        if conflicts:
            msg = f"CONCURRENT_MODIFICATION_CONFLICT: Không thể rollback an toàn vì các đối tượng sau đã bị thay đổi bởi tác vụ khác: {'; '.join(conflicts)}"
            self.audit_logger.log(
                event_type="ROLLBACK_FAILED",
                description=msg,
                user=user,
                candidate_id=snap.get("candidate_id"),
                job_id=job_id,
                status="FAILED",
                details={"conflicts": conflicts},
            )
            return False, msg

        notes: List[str] = []

        # --- ROLLBACK VLAN (SCOPED DELTA ONLY) ---
        if domain == "VLAN":
            v_path = os.path.join(self.configs_dir, "vlan_config.yaml")
            cfg = auto_svc.load_yaml_safe(v_path)
            vc_diff = diff.get("vlan_config", {})
            added_vids = set(vc_diff.get("vlans_added", []))

            if added_vids:
                cfg["vlans"] = [v for v in cfg.get("vlans", []) if v not in added_vids]

            switches_before = before.get("switches_before", {})
            for sw in cfg.get("switches", []):
                dpid_str = str(sw.get("dpid"))
                sw_snap = switches_before.get(dpid_str) or switches_before.get(sw.get("dpid"))
                # Chỉ gỡ đúng access ports & trunk VLAN mà job này đã thêm, giữ nguyên thay đổi khác!
                for ap in vc_diff.get("access_ports_added", []):
                    if ap.get("dpid") == sw.get("dpid"):
                        sw["access_ports"] = [
                            p for p in sw.get("access_ports", [])
                            if not (p.get("port") == ap.get("port") and p.get("vlan") == ap.get("vlan"))
                        ]
                for tv in vc_diff.get("trunk_vlans_updated", []):
                    if tv.get("dpid") == sw.get("dpid"):
                        t_vid = int(tv.get("vlan"))
                        had_before = {}
                        if sw_snap:
                            had_before = sw_snap.get("trunk_port_vlans", {})
                        tpv = sw.get("trunk_port_vlans", {})
                        for p in tv.get("ports", []):
                            pkey = str(p) if str(p) in tpv else p
                            if pkey in tpv:
                                orig_p = had_before.get(str(p), had_before.get(p, []))
                                if t_vid not in orig_p:
                                    tpv[pkey] = [v for v in tpv[pkey] if v != t_vid]
            auto_svc.save_yaml_safe(v_path, cfg)

            # Khôi phục vlan_meta.yaml theo từng key của job
            m_path = os.path.join(self.configs_dir, "vlan_meta.yaml")
            meta = auto_svc.load_yaml_safe(m_path)
            for k, old_v in before.get("meta_keys", {}).items():
                target_k = int(k) if str(k).isdigit() else k
                if old_v is None:
                    meta.pop(target_k, None)
                    meta.pop(str(k), None)
                else:
                    meta[target_k] = old_v
            auto_svc.save_yaml_safe(m_path, meta)

            # Khôi phục security_policies.yaml (xóa VLAN vừa thêm & khôi phục ACL cũ)
            if "YAML_SECURITY_POLICY" in completed_targets or added_vids:
                p_path = os.path.join(self.configs_dir, "security_policies.yaml")
                pol = auto_svc.load_yaml_safe(p_path)
                site = before.get("acl_site", "hq")
                sp = pol.get("sites", {}).get(site)
                if sp is not None:
                    sp["vlans"] = [v for v in sp.get("vlans", []) if v not in added_vids]
                    mat = sp.get("matrix", {})
                    for vid in added_vids:
                        mat.pop(vid, None)
                        mat.pop(str(vid), None)
                        for row in mat.values():
                            if isinstance(row, dict):
                                row.pop(vid, None)
                                row.pop(str(vid), None)
                    if site == "hq":
                        pol["vlans"] = list(sp["vlans"])
                        pol["matrix"] = copy.deepcopy(mat)
                auto_svc.save_yaml_safe(p_path, pol)

            # Gỡ OpenFlow nếu bước Ryu đã chạm tới switch
            if "RYU_OPENFLOW_VLAN" in completed_targets:
                try:
                    rb_ryu = auto_svc.push_full_vlan_and_acl_to_ryu(self.configs_dir)
                    if rb_ryu.get("errors"):
                        return False, f"Lỗi đẩy ACL Ryu khi Rollback VLAN: {'; '.join(rb_ryu['errors'])}"
                except Exception as exc:
                    return False, f"Lỗi nạp lại Ryu khi Rollback VLAN: {exc}"

            # Gỡ Router sub-interface & route nếu bước Router đã chạy
            for k, val in diff.get("vlan_meta", {}).items():
                vid_tok = str(k).split("_")[-1]
                if vid_tok.isdigit() and f"ROUTER_SUBIF_{vid_tok}" in completed_targets:
                    ok_de, msg_de = auto_svc.deprovision_vlan_router_and_sdwan(
                        int(vid_tok), val.get("subnet"), val.get("site", "hq"), configs_dir=self.configs_dir
                    )
                    notes.append(msg_de)

        # --- ROLLBACK ACL (CHỈ KHÔI PHỤC CÁC Ô ĐÃ SỬA) ---
        elif domain == "ACL":
            p_path = os.path.join(self.configs_dir, "security_policies.yaml")
            pol = auto_svc.load_yaml_safe(p_path)
            site = before.get("acl_site", "hq")
            sp = pol.setdefault("sites", {}).setdefault(site, {"vlans": [], "matrix": {}, "deployed_matrix": {}})
            old_deployed = copy.deepcopy(sp.get("deployed_matrix") or sp.get("matrix") or {})
            mat = sp.setdefault("matrix", {})

            for cell in before.get("acl_cells", []):
                s_vid, d_vid, old_act = cell["src"], cell["dst"], cell["old_action"]
                s_key = s_vid if s_vid in mat else (str(s_vid) if str(s_vid) in mat else s_vid)
                row = mat.setdefault(s_key, {})
                d_key = d_vid if d_vid in row else (str(d_vid) if str(d_vid) in row else d_vid)
                if old_act is None:
                    row.pop(d_key, None)
                else:
                    row[d_key] = old_act
            if site == "hq":
                pol["matrix"] = copy.deepcopy(mat)
            auto_svc.save_yaml_safe(p_path, pol)

            if "RYU_ACL_DELTA" in completed_targets:
                res = auto_svc.push_acl_policy_for_site(
                    site=site, current_matrix=mat, deployed_matrix=old_deployed, force_full=False, configs_dir=self.configs_dir
                )
                if res.get("errors"):
                    return False, f"Lỗi đẩy OpenFlow ACL khi rollback: {'; '.join(res['errors'])}"
                sp["deployed_matrix"] = copy.deepcopy(mat)
                if site == "hq":
                    pol["deployed_matrix"] = copy.deepcopy(mat)
                auto_svc.save_yaml_safe(p_path, pol)

        # --- ROLLBACK SD-WAN (KHÔNG HARDCODE, TÔN TRỌNG ĐƯỜNG DOWN) ---
        elif domain == "SDWAN":
            site = before.get("sdwan_site", "hq")
            pfx = before.get("sdwan_prefix")
            change_type = before.get("sdwan_change_type", "SLA_POLICY_RULE")
            s_path = os.path.join(self.configs_dir, "sdwan_sites.yaml")
            sd_cfg = auto_svc.load_yaml_safe(s_path)

            if change_type == "SLA_POLICY_RULE":
                sub_before = before.get("subnet_before")
                if sub_before is not None:
                    subs = sd_cfg.get("sites", {}).get(site, {}).get("lan_subnets", [])
                    for idx, s in enumerate(subs):
                        if s.get("prefix") == pfx:
                            subs[idx] = copy.deepcopy(sub_before)
                            break
                    auto_svc.save_yaml_safe(s_path, sd_cfg)
                ctrl = auto_svc.get_registered_sdwan_controller()
                if ctrl is not None:
                    ctrl.reload_from_disk(redistribute=False)
                notes.append(f"Đã khôi phục SLA policy của {pfx} tại {site}")

            else:
                # IMMEDIATE_STEERING rollback (1 hoặc nhiều prefix)
                prefixes_rb = before.get("sdwan_prefixes") or ([pfx] if pfx else [])
                prev_tuns_map = before.get("previous_tunnels", {})
                prev_cols_map = before.get("previous_colors", {})
                prev_tun_default = before.get("previous_tunnel", "tun-mpls")
                prev_col_default = before.get("previous_wan_color", "mpls")
                rt_status = self.collector.get_runtime_sdwan_status()

                for cur_pfx in prefixes_rb:
                    auto_svc.remove_sdwan_override(site, cur_pfx)

                all_back_ops = []
                for cur_pfx in prefixes_rb:
                    prev_tun = prev_tuns_map.get(cur_pfx, prev_tun_default)
                    prev_color = prev_cols_map.get(cur_pfx, prev_col_default)
                    prev_tun_state = rt_status.get("tunnels", {}).get(prev_tun, {}).get("status")
                    if prev_tun_state == "DOWN":
                        ctrl = auto_svc.get_registered_sdwan_controller()
                        if ctrl is not None:
                            ctrl.reload_from_disk(redistribute=False)
                        msg_down = (
                            f"Đường hầm trước đó '{prev_tun}' hiện đang DOWN -> Không ép route về đường lỗi; "
                            f"đã gỡ override để cơ chế BFD Auto-Failover giữ lưu lượng an toàn."
                        )
                        self.audit_logger.log(
                            event_type="ROLLBACK_PARTIAL_SAFETY",
                            description=msg_down,
                            user=user,
                            candidate_id=snap.get("candidate_id"),
                            job_id=job_id,
                        )
                        return False, msg_down
                    plan_back = auto_svc.resolve_multisite_sdwan_endpoints(sd_cfg, site, cur_pfx, prev_color)
                    all_back_ops.extend(plan_back.get("route_operations", []))

                ok_rt, errs_rt = auto_svc.apply_dynamic_route_operations(all_back_ops)
                if not ok_rt:
                    return False, f"Lỗi khôi phục route động trên Edge Router: {'; '.join(errs_rt)}"
                ctrl = auto_svc.get_registered_sdwan_controller()
                if ctrl is not None:
                    ctrl.reload_from_disk(redistribute=False)
                notes.append(f"Đã khôi phục route {len(prefixes_rb)} subnet về đường truyền trước đó")

        # Hậu kiểm sau Rollback trên thiết bị thật (Section H6)
        rb_ver = self.verification_engine.verify_rollback(job_id=job_id, snapshot=snap)
        if not rb_ver.all_passed:
            err_str = "; ".join(rb_ver.errors)
            self.audit_logger.log(
                event_type="ROLLBACK_FAILED",
                description=f"Kiểm chứng sau Rollback thất bại: {err_str}",
                user=user,
                candidate_id=snap.get("candidate_id"),
                job_id=job_id,
                status="FAILED",
            )
            return False, f"Hậu kiểm Rollback thất bại: {err_str}"

        summary_msg = "; ".join(notes) if notes else f"Khôi phục phạm vi {domain} thành công và đã verify thiết bị."
        self.audit_logger.log(
            event_type="ROLLBACK",
            description=summary_msg,
            user=user,
            candidate_id=snap.get("candidate_id"),
            job_id=job_id,
            details={"snapshot": snapshot_file, "checks": rb_ver.checks},
        )
        return True, summary_msg

    def _detect_concurrent_conflicts(
        self,
        domain: str,
        diff: Dict[str, Any],
        before: Dict[str, Any],
        post_hashes: Dict[str, str],
        cur_hashes: Dict[str, str],
    ) -> List[str]:
        """Kiểm tra file thay đổi sau execution xem có chạm vào đúng đối tượng của Job này không."""
        conflicts: List[str] = []
        if not post_hashes:
            return conflicts

        if domain == "SDWAN":
            if cur_hashes.get("sdwan_sites.yaml") and post_hashes.get("sdwan_sites.yaml") and cur_hashes["sdwan_sites.yaml"] != post_hashes["sdwan_sites.yaml"]:
                site = before.get("sdwan_site", "hq")
                pfx = before.get("sdwan_prefix")
                sd_now = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "sdwan_sites.yaml"))
                cur_sub = next((s for s in sd_now.get("sites", {}).get(site, {}).get("lan_subnets", []) if s.get("prefix") == pfx), None)
                sla = diff.get("sdwan_sites", {}).get("sla_delta", {})
                # Nếu chính subnet này đã bị admin khác đổi giá trị khác với giá trị job vừa ghi -> xung đột trực tiếp!
                if cur_sub and "max_latency_ms" in sla and cur_sub.get("max_latency_ms") != sla.get("max_latency_ms"):
                    conflicts.append(f"SD-WAN Subnet {pfx} tại {site} đã bị chỉnh sửa bởi tác vụ khác.")

        elif domain == "ACL":
            if cur_hashes.get("security_policies.yaml") and post_hashes.get("security_policies.yaml") and cur_hashes["security_policies.yaml"] != post_hashes["security_policies.yaml"]:
                site = before.get("acl_site", "hq")
                sec_now = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "security_policies.yaml"))
                mat = sec_now.get("sites", {}).get(site, {}).get("matrix", {})
                for r in diff.get("security_policies", {}).get("matrix_delta", []):
                    row = mat.get(r["src"]) or mat.get(str(r["src"])) or {}
                    cur_act = row.get(r["dst"], row.get(str(r["dst"])))
                    if cur_act != r["action"]:
                        conflicts.append(f"ACL ({r['src']} -> {r['dst']}) tại {site} đã bị thay đổi thành '{cur_act}' bởi tác vụ khác.")

        elif domain == "VLAN":
            if cur_hashes.get("vlan_meta.yaml") and post_hashes.get("vlan_meta.yaml") and cur_hashes["vlan_meta.yaml"] != post_hashes["vlan_meta.yaml"]:
                meta_now = auto_svc.load_yaml_safe(os.path.join(self.configs_dir, "vlan_meta.yaml"))
                for k, expected in diff.get("vlan_meta", {}).items():
                    if k not in meta_now or meta_now[k] != expected:
                        conflicts.append(f"VLAN metadata '{k}' đã bị sửa/xóa bởi tác vụ khác.")

        return conflicts
