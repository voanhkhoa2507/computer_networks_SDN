"""
schemas.py
==========
Định nghĩa cấu trúc dữ liệu chuẩn (Data Schemas) cho Intent Pipeline:
Intent Parsing, Candidate Generation, Policy Validation và Candidate Ranking.

Sử dụng dataclasses chuẩn của Python để đảm bảo tính gọn nhẹ,
không phụ thuộc thư viện ngoài, hỗ trợ serialize JSON chuẩn xác 100%.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional
import json
from datetime import datetime


# ─────────────────────────────────────────────────────────────
# 1. ENUMS & CONSTANTS
# ─────────────────────────────────────────────────────────────
class IntentDomain:
    VLAN = "VLAN"
    ACL = "ACL"
    SDWAN = "SDWAN"
    UNKNOWN = "UNKNOWN"


class IntentOperation:
    CREATE = "CREATE"
    MODIFY = "MODIFY"
    DELETE = "DELETE"
    ISOLATE = "ISOLATE"
    OPTIMIZE = "OPTIMIZE"
    QUERY = "QUERY"
    UNKNOWN = "UNKNOWN"


class IntentStatus:
    VALID = "VALID"
    NEEDS_INFORMATION = "NEEDS_INFORMATION"
    UNSUPPORTED = "UNSUPPORTED"
    CONFLICT = "CONFLICT"
    INVALID = "INVALID"


class ValidationStatus:
    VALID = "VALID"
    INVALID = "INVALID"
    NEEDS_INFORMATION = "NEEDS_INFORMATION"
    STALE = "STALE"
    PENDING = "PENDING"


class RiskLevel:
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


# ─────────────────────────────────────────────────────────────
# 2. INTENT SCHEMAS
# ─────────────────────────────────────────────────────────────
@dataclass
class StructuredIntent:
    intent_id: str
    original_request: str
    domain: str = IntentDomain.UNKNOWN
    operation: str = IntentOperation.UNKNOWN
    target_site: str = "hq"
    status: str = IntentStatus.VALID
    explicit_parameters: Dict[str, Any] = field(default_factory=dict)
    system_derived_parameters: Dict[str, Any] = field(default_factory=dict)
    assumptions: List[str] = field(default_factory=list)
    hard_constraints: List[str] = field(default_factory=list)
    soft_preferences: List[str] = field(default_factory=list)
    missing_information: List[str] = field(default_factory=list)
    unsupported_requirements: List[str] = field(default_factory=list)
    confidence_score: float = 1.0
    created_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "StructuredIntent":
        return cls(**data)


# ─────────────────────────────────────────────────────────────
# 3. VALIDATION & SCORING SCHEMAS
# ─────────────────────────────────────────────────────────────
@dataclass
class ValidationDetails:
    schema_check: str = "PENDING"          # PASS / FAIL
    resource_check: str = "PENDING"        # PASS / FAIL
    topology_check: str = "PENDING"        # PASS / FAIL
    security_check: str = "PENDING"        # PASS / FAIL
    intent_satisfaction: str = "PENDING"   # PASS / FAIL
    error_messages: List[str] = field(default_factory=list)
    warning_messages: List[str] = field(default_factory=list)

    def is_passed(self) -> bool:
        return (
            self.schema_check == "PASS" and
            self.resource_check == "PASS" and
            self.topology_check == "PASS" and
            self.security_check == "PASS" and
            self.intent_satisfaction == "PASS" and
            len(self.error_messages) == 0
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScoreBreakdown:
    intent_score: float = 0.0     # 0 - 100
    security_score: float = 0.0   # 0 - 100
    risk_score: float = 0.0       # 0 - 100
    resource_score: float = 0.0   # 0 - 100
    diff_score: float = 0.0       # 0 - 100

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ─────────────────────────────────────────────────────────────
# 4. CANDIDATE SCHEMAS
# ─────────────────────────────────────────────────────────────
@dataclass
class CandidateProposal:
    candidate_id: str
    intent_id: str
    candidate_name: str
    strategy_type: str            # DEDICATED_NEW / RESOURCE_OPTIMIZED / ZERO_TRUST / SLA_FIRST / BALANCED
    description: str
    base_config_hash: str
    configuration_diff: Dict[str, Any] = field(default_factory=dict)
    resources_added: List[str] = field(default_factory=list)
    resources_modified: List[str] = field(default_factory=list)
    resources_removed: List[str] = field(default_factory=list)
    affected_devices: List[str] = field(default_factory=list)
    affected_sites: List[str] = field(default_factory=list)
    preconditions_and_dependencies: List[str] = field(default_factory=list)
    advantages: List[str] = field(default_factory=list)
    disadvantages: List[str] = field(default_factory=list)
    assumptions: List[str] = field(default_factory=list)
    risk_level: str = RiskLevel.LOW
    validation_status: str = ValidationStatus.PENDING
    validation_details: ValidationDetails = field(default_factory=ValidationDetails)
    ranking_score: float = 0.0
    score_breakdown: ScoreBreakdown = field(default_factory=ScoreBreakdown)
    recommendation_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


@dataclass
class CandidateProposalSet:
    intent_id: str
    original_request: str
    base_config_hash: str
    candidates: List[CandidateProposal] = field(default_factory=list)
    total_generated: int = 0
    valid_count: int = 0
    generation_timestamp: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)
