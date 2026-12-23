"""
Package intent
==============
Intent-Based Networking Engine for VLAN and SD-WAN
"""

from .schemas import (
    StructuredIntent,
    CandidateProposal,
    CandidateProposalSet,
    ValidationDetails,
    ScoreBreakdown,
    IntentDomain,
    IntentOperation,
    IntentStatus,
    ValidationStatus,
    RiskLevel
)

__all__ = [
    "StructuredIntent",
    "CandidateProposal",
    "CandidateProposalSet",
    "ValidationDetails",
    "ScoreBreakdown",
    "IntentDomain",
    "IntentOperation",
    "IntentStatus",
    "ValidationStatus",
    "RiskLevel"
]
