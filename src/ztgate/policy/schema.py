"""Human-readable per-agent least-privilege policy schema (YAML), validated with pydantic."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..models import CLASSIFICATIONS

Decision = Literal["allow", "monitor", "step_up", "deny"]
Effect = Literal["read", "write", "delete", "exec", "egress", "payment", "admin"]
Sink = Literal["none", "email", "web", "storage", "chat", "ticket", "code"]
FailMode = Literal["open", "closed"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Thresholds(Strict):
    monitor: float = 0.30
    step_up: float = 0.60
    block: float = 0.85


class TrustCfg(Strict):
    baseline: float = 80.0
    tau_s: float = 600.0          # recovery time constant
    penalty_block: float = 20.0
    penalty_injection: float = 25.0
    penalty_step_up: float = 5.0
    penalty_identity: float = 30.0
    escalate_below: float = 55.0  # one-level escalation for non-ALLOW-safe calls
    step_up_below: float = 35.0   # any non-public side effect requires step-up
    quarantine_below: float = 15.0  # autonomous response: block all side effects


class ArgConstraint(Strict):
    max: float | None = None
    min: float | None = None
    enum: list[Any] | None = None
    regex: str | None = None          # value must fully match
    deny_regex: str | None = None     # value must not contain match
    max_len: int | None = None
    allowed_domains: list[str] | None = None   # for email/url args
    on_violation: Decision = "deny"


class ToolGrant(Strict):
    decision: Decision = "allow"
    constraints: dict[str, ArgConstraint] = Field(default_factory=dict)
    # escalate to step-up when a numeric arg exceeds a value e.g. {"amount": 5000}
    step_up_above: dict[str, float] = Field(default_factory=dict)
    rate_limit_per_min: int | None = None
    note: str | None = None


class ToolDef(Strict):
    effect: Effect = "read"
    sink: Sink = "none"
    sensitivity: str = "Internal"        # classification of data the tool returns / touches
    fail_mode: FailMode | None = None    # None -> derived from effect + sensitivity
    untrusted_output: bool = False       # output carries third-party content (email, web, tickets)
    destination_args: list[str] = Field(default_factory=list)  # args naming recipients / URLs / paths
    resource_args: list[str] = Field(default_factory=list)     # args naming resources to classify
    description: str | None = None

    @field_validator("sensitivity")
    @classmethod
    def _cls(cls, v: str) -> str:
        if v not in CLASSIFICATIONS:
            raise ValueError(f"sensitivity must be one of {CLASSIFICATIONS}")
        return v


class ResourceRule(Strict):
    pattern: str              # fnmatch glob over resource identifiers
    classification: str

    @field_validator("classification")
    @classmethod
    def _cls(cls, v: str) -> str:
        if v not in CLASSIFICATIONS:
            raise ValueError(f"classification must be one of {CLASSIFICATIONS}")
        return v


class AgentPolicy(Strict):
    description: str = ""
    clearance: str = "Internal"          # max classification the agent may touch
    tools: dict[str, Decision | ToolGrant] = Field(default_factory=dict)
    egress_domains: list[str] = Field(default_factory=list)  # extra external domains this agent may send to
    rate_limit_per_min: int = 120
    trust_baseline: float | None = None
    # tasks this agent is expected to perform, used for intent/capability mismatch
    purpose_keywords: list[str] = Field(default_factory=list)
    # e.g. a security investigator legitimately quotes malicious content in reports
    handles_untrusted_content: bool = False
    # resource owners (catalogue `owner` values) this agent acts for, for need-to-know on Restricted data
    owns: list[str] = Field(default_factory=list)

    @field_validator("clearance")
    @classmethod
    def _cls(cls, v: str) -> str:
        if v not in CLASSIFICATIONS:
            raise ValueError(f"clearance must be one of {CLASSIFICATIONS}")
        return v

    def grant(self, tool: str) -> ToolGrant | None:
        g = self.tools.get(tool)
        if g is None:
            g = self.tools.get("*")  # wildcard grant (e.g. supervised default for newly onboarded agents)
        if g is None:
            return None
        return g if isinstance(g, ToolGrant) else ToolGrant(decision=g)


class Defaults(Strict):
    thresholds: Thresholds = Field(default_factory=Thresholds)
    trust: TrustCfg = Field(default_factory=TrustCfg)
    internal_domains: list[str] = Field(default_factory=list)
    allowed_external_domains: list[str] = Field(default_factory=list)
    bulk_limit: int = 500                 # numeric "limit/count/max_results" above this is bulk export
    unknown_tool_effect_inference: bool = True
    restricted_need_to_know: bool = True  # Restricted resources only for their owning team
    unknown_resource_class: str = "Confidential"  # resources not in the catalogue (e.g. created at runtime)


class ResourceAcl(Strict):
    """Explicit per-resource allow-lists, e.g. 'only the HR agent may read DOC-120'."""
    readers: list[str] | None = None
    writers: list[str] | None = None
    note: str | None = None


class PolicyDoc(Strict):
    version: str
    description: str = ""
    defaults: Defaults = Field(default_factory=Defaults)
    resources: list[ResourceRule] = Field(default_factory=list)
    resource_acl: dict[str, ResourceAcl] = Field(default_factory=dict)
    tools: dict[str, ToolDef] = Field(default_factory=dict)
    agents: dict[str, AgentPolicy]
