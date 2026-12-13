"""Core data types shared by every pipeline stage."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Outcome(str, enum.Enum):
    ALLOW = "ALLOW"
    ALLOW_WITH_MONITORING = "ALLOW_WITH_MONITORING"
    STEP_UP_VALIDATION = "STEP_UP_VALIDATION"
    BLOCK = "BLOCK"

    @property
    def rank(self) -> int:
        return _RANK[self]

    def escalate(self, levels: int = 1) -> "Outcome":
        order = list(_RANK)
        return order[min(len(order) - 1, self.rank + levels)]

    @staticmethod
    def worst(*outcomes: "Outcome") -> "Outcome":
        return max(outcomes, key=lambda o: o.rank)


_RANK = {
    Outcome.ALLOW: 0,
    Outcome.ALLOW_WITH_MONITORING: 1,
    Outcome.STEP_UP_VALIDATION: 2,
    Outcome.BLOCK: 3,
}

# Ordered data classification levels.
CLASSIFICATIONS = ["Public", "Internal", "Confidential", "Restricted"]


def class_rank(label: str | None) -> int:
    if not label:
        return 0
    norm = label.strip().lower()
    for i, c in enumerate(CLASSIFICATIONS):
        if c.lower() == norm:
            return i
    aliases = {"secret": 3, "pii": 2, "sensitive": 2, "private": 2, "top secret": 3, "highly confidential": 3}
    return aliases.get(norm, 0)


def class_name(rank: int) -> str:
    return CLASSIFICATIONS[max(0, min(rank, len(CLASSIFICATIONS) - 1))]


@dataclass
class Identity:
    verified: bool
    agent_id: str | None = None
    session_id: str | None = None
    claims: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    token_fingerprint: str | None = None


@dataclass
class ToolCall:
    tool: str
    arguments: dict[str, Any]
    request_id: Any = None
    # Optional task/intent text if the orchestrator forwards it (MCP _meta).
    intent: str | None = None
    # Resolved by a resource catalogue when one is available (e.g. Sentinel catalog/tools.yaml):
    resource: str | None = None          # e.g. "doc.DOC-900"
    resource_class: int | None = None    # 0..3 classification of that resource
    resource_owner: str | None = None
    action: str | None = None            # read | write | egress
    external_content: bool | None = None  # resource holds externally written text
    resource_known: bool = True          # False: not in the catalogue (e.g. being created now)


@dataclass
class Signal:
    """One piece of evidence produced by a detector or policy check."""
    id: str                 # stable machine id e.g. "taint.restricted_to_external"
    category: str           # injection | exfiltration | privilege | tool_abuse | identity | policy | anomaly
    score: float            # 0..1 contribution to risk
    message: str            # plain-language description
    evidence: str = ""      # short (redacted) evidence snippet
    hard: Outcome | None = None   # if set, forces at least this outcome
    taxonomy: list[str] = field(default_factory=list)  # e.g. ["OWASP-LLM01", "ATLAS AML.T0051"]

    def to_dict(self) -> dict[str, Any]:
        d = {
            "id": self.id,
            "category": self.category,
            "score": round(self.score, 3),
            "message": self.message,
            "taxonomy": self.taxonomy,
        }
        if self.evidence:
            d["evidence"] = self.evidence
        if self.hard:
            d["hard"] = self.hard.value
        return d


@dataclass
class Verdict:
    outcome: Outcome
    risk: float
    signals: list[Signal]
    policies: list[str]
    explanation: str
    remediation: list[str]
    trust_before: float
    trust_after: float
    fail_mode_applied: str | None = None
    challenge_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome.value,
            "risk": round(self.risk, 3),
            "signals": [s.to_dict() for s in self.signals],
            "policies": self.policies,
            "explanation": self.explanation,
            "remediation": self.remediation,
            "trust_before": round(self.trust_before, 1),
            "trust_after": round(self.trust_after, 1),
            "fail_mode_applied": self.fail_mode_applied,
            "challenge_id": self.challenge_id,
        }
