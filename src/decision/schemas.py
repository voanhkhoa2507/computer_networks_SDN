"""
schemas.py
==========
Cấu trúc dữ liệu và máy trạng thái (State Machine) cho Decision Engine:
AI Decision Engine, Approval Workflow & Controlled Network Automation.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional
import json
from datetime import datetime


# ─────────────────────────────────────────────────────────────
# 1. ENUMS & CONSTANTS
# ─────────────────────────────────────────────────────────────
class ProposalState:
    CREATED = "CREATED"
    VALIDATED = "VALIDATED"
    VALIDATING = "VALIDATING"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    STALE = "STALE"
    EXPIRED = "EXPIRED"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    PARTIAL_FAILURE = "PARTIAL_FAILURE"
    ROLLING_BACK = "ROLLING_BACK"
    ROLLED_BACK = "ROLLED_BACK"
    ROLLBACK_FAILED = "ROLLBACK_FAILED"


class ExecutionMode:
    DRY_RUN = "DRY_RUN"                      # Chỉ sinh kế hoạch mô phỏng, không ghi file/thiết bị
    MOCK_EXECUTION = "MOCK_EXECUTION"        # Mô phỏng đầy đủ luồng thực thi và rollback an toàn trong Lab
    LIVE_EXECUTION = "LIVE_EXECUTION"        # Triển khai thực tế xuống GNS3 khi có lệnh cho phép


class DecisionMode:
    ADVISORY = "ADVISORY"                                 # AI chỉ đề xuất, không có timeout tự động
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"               # Bắt buộc người quản trị click Approve
    CONDITIONAL_AUTONOMOUS = "CONDITIONAL_AUTONOMOUS"     # Tự động chọn phương án Top 1 khi hết hạn timeout (nếu được ủy quyền)


class IncidentSeverity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class IncidentStatus:
    DETECTED = "DETECTED"
    ANALYZING = "ANALYZING"
    PENDING_DECISION = "PENDING_DECISION"
    APPROVED = "APPROVED"
    AUTO_EXECUTING = "AUTO_EXECUTING"
    MITIGATED = "MITIGATED"
    RESOLVED = "RESOLVED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"
    BLOCKED = "BLOCKED"
    STALE = "STALE"


# ─────────────────────────────────────────────────────────────
# 2. EXECUTION & DRY-RUN SCHEMAS
# ─────────────────────────────────────────────────────────────
@dataclass
class ExecutionStep:
    step_id: int
    target_component: str        # e.g., "YAML_CONFIG", "RYU_FLOW_TABLE", "ROUTER_TELNET", "CONTROLLER_SLA"
    target_device: str           # e.g., "vlan_config.yaml", "OVS-Dist-1", "HQ-Edge-1", "SDWANController"
    action_type: str             # e.g., "VLAN_ADD", "PORT_ASSIGN", "FLOW_ADD", "SUBIF_CREATE", "SLA_UPDATE"
    description: str
    command_preview: str
    is_reversible: bool = True
    status: str = "PENDING"      # PENDING, EXECUTED, FAILED, ROLLED_BACK
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DryRunResult:
    job_id: str
    candidate_id: str
    base_config_hash: str
    affected_files: List[str] = field(default_factory=list)
    affected_devices: List[str] = field(default_factory=list)
    steps: List[ExecutionStep] = field(default_factory=list)
    irreversible_actions: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    ready_for_execution: bool = False
    before_diff: str = ""
    after_diff: str = ""
    generated_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationCheck:
    name: str
    status: str = "PASS"         # PASS / FAIL / UNVERIFIED / WARN
    passed: bool = True
    device_id: str = ""
    evidence: str = ""
    detail: Any = None
    timestamp: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationResult:
    job_id: str
    control_plane_ok: bool = False
    data_plane_ok: bool = False
    checks: List[Dict[str, Any]] = field(default_factory=list)
    all_passed: bool = False
    unverified_count: int = 0
    errors: List[str] = field(default_factory=list)
    verified_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutionJob:
    job_id: str
    candidate_id: str
    state: str = ProposalState.CREATED
    mode: str = ExecutionMode.DRY_RUN
    requested_by: str = "admin"
    approved_by: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    dry_run: Optional[DryRunResult] = None
    verification: Optional[VerificationResult] = None
    rollback_snapshot_id: Optional[str] = None
    rollback_available: bool = True
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ─────────────────────────────────────────────────────────────
# 3. INCIDENT SCHEMAS
# ─────────────────────────────────────────────────────────────
@dataclass
class Incident:
    incident_id: str
    source: str                  # "CONGESTION_PREDICTION", "SLA_VIOLATION", "CONFIG_DRIFT", "ADMIN_REQUEST"
    title: str
    description: str
    severity: str = IncidentSeverity.MEDIUM
    status: str = IncidentStatus.DETECTED
    evidence: Dict[str, Any] = field(default_factory=dict)
    detected_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    deadline_at: Optional[str] = None
    deadline_seconds_remaining: Optional[float] = None
    decision_mode: str = DecisionMode.APPROVAL_REQUIRED
    recommended_candidate_id: Optional[str] = None
    applied_job_id: Optional[str] = None
    resolution_notes: str = ""
    last_telemetry_timestamp: Optional[str] = None
    is_stale: bool = False
    prediction_timestamp: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ─────────────────────────────────────────────────────────────
# 4. AUDIT LOG SCHEMA
# ─────────────────────────────────────────────────────────────
@dataclass
class AuditLogEntry:
    log_id: str
    timestamp: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    event_type: str = "INFO"     # "PROPOSAL_CREATED", "PROPOSAL_APPROVED", "PROPOSAL_REJECTED", "DRY_RUN", "EXECUTION_START", "EXECUTION_SUCCESS", "EXECUTION_FAILED", "ROLLBACK", "INCIDENT_TRIGGER"
    user: str = "admin"
    candidate_id: Optional[str] = None
    job_id: Optional[str] = None
    incident_id: Optional[str] = None
    description: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    status: str = "SUCCESS"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
