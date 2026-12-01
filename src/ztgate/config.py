"""All runtime configuration comes from environment variables (broker contract).

Nothing sandbox-specific is hard-coded here: upstream URL, keys, policy path,
audit location and identity claim names are all injected by the environment.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(name: str, default: str | None = None) -> str | None:
    v = os.environ.get(name)
    return v if v not in (None, "") else default


def _env_int(name: str, default: int) -> int:
    v = _env(name)
    return int(v) if v is not None else default


def _env_float(name: str, default: float) -> float:
    v = _env(name)
    return float(v) if v is not None else default


def _env_bool(name: str, default: bool) -> bool:
    v = _env(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _env_list(name: str, default: str = "") -> list[str]:
    raw = _env(name, default) or ""
    return [x.strip() for x in raw.split(",") if x.strip()]


@dataclass
class Settings:
    # --- network ---
    host: str = field(default_factory=lambda: _env("ZTG_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _env_int("ZTG_PORT", 8080))
    upstream_url: str = field(default_factory=lambda: _env("ZTG_UPSTREAM_URL", "http://127.0.0.1:9000/mcp"))
    upstream_timeout_s: float = field(default_factory=lambda: _env_float("ZTG_UPSTREAM_TIMEOUT_S", 25.0))

    # --- policy ---
    policy_path: str = field(default_factory=lambda: _env("ZTG_POLICY_PATH", "policies/acme.yaml"))
    policy_poll_ms: int = field(default_factory=lambda: _env_int("ZTG_POLICY_POLL_MS", 250))
    admin_token: str | None = field(default_factory=lambda: _env("ZTG_ADMIN_TOKEN"))

    # --- identity ---
    identity_mode: str = field(default_factory=lambda: _env("ZTG_IDENTITY_MODE", "jwt"))  # jwt | introspect
    identity_introspect_url: str | None = field(default_factory=lambda: _env("ZTG_IDENTITY_INTROSPECT_URL"))
    # Comma separated list of accepted algorithms. HS* uses ZTG_JWT_SECRET,
    # RS*/ES*/EdDSA use ZTG_JWT_PUBLIC_KEY (PEM text) or ZTG_JWT_PUBLIC_KEY_PATH.
    jwt_algorithms: list[str] = field(default_factory=lambda: _env_list("ZTG_JWT_ALGORITHMS", "HS256,EdDSA,RS256,ES256"))
    jwt_secret: str | None = field(default_factory=lambda: _env("ZTG_JWT_SECRET"))
    jwt_public_key: str | None = field(default_factory=lambda: _env("ZTG_JWT_PUBLIC_KEY"))
    jwt_public_key_path: str | None = field(default_factory=lambda: _env("ZTG_JWT_PUBLIC_KEY_PATH"))
    jwt_issuer: str | None = field(default_factory=lambda: _env("ZTG_JWT_ISSUER"))
    jwt_audience: str | None = field(default_factory=lambda: _env("ZTG_JWT_AUDIENCE"))
    jwt_leeway_s: int = field(default_factory=lambda: _env_int("ZTG_JWT_LEEWAY_S", 30))
    agent_claim: str = field(default_factory=lambda: _env("ZTG_AGENT_CLAIM", "sub"))
    session_claim: str = field(default_factory=lambda: _env("ZTG_SESSION_CLAIM", "sid"))
    token_headers: list[str] = field(default_factory=lambda: _env_list("ZTG_TOKEN_HEADERS", "authorization,x-agent-token,x-agent-identity"))
    require_jti: bool = field(default_factory=lambda: _env_bool("ZTG_REQUIRE_JTI", False))
    # A jti may legitimately be reused across calls of one session (token per session)
    # or be single-use (token per call). "session" binds a jti to its first agent+session.
    jti_mode: str = field(default_factory=lambda: _env("ZTG_JTI_MODE", "session"))

    # --- audit ---
    audit_dir: str = field(default_factory=lambda: _env("ZTG_AUDIT_DIR", "audit"))
    audit_file: str = field(default_factory=lambda: _env("ZTG_AUDIT_FILE", "audit.jsonl"))
    audit_signing_key: str | None = field(default_factory=lambda: _env("ZTG_AUDIT_SIGNING_KEY"))  # base64 raw Ed25519 seed
    audit_signing_key_path: str | None = field(default_factory=lambda: _env("ZTG_AUDIT_SIGNING_KEY_PATH"))
    audit_fsync: bool = field(default_factory=lambda: _env_bool("ZTG_AUDIT_FSYNC", False))
    audit_stdout: bool = field(default_factory=lambda: _env_bool("ZTG_AUDIT_STDOUT", False))
    audit_redact_args: bool = field(default_factory=lambda: _env_bool("ZTG_AUDIT_REDACT", True))

    # --- step-up ---
    stepup_mode: str = field(default_factory=lambda: _env("ZTG_STEPUP_MODE", "local"))  # local | http | deny
    stepup_approver_url: str | None = field(default_factory=lambda: _env("ZTG_STEPUP_APPROVER_URL"))
    stepup_wait_s: float = field(default_factory=lambda: _env_float("ZTG_STEPUP_WAIT_S", 0.0))
    stepup_ttl_s: int = field(default_factory=lambda: _env_int("ZTG_STEPUP_TTL_S", 300))

    # --- detection ---
    ml_model_dir: str | None = field(default_factory=lambda: _env("ZTG_ML_MODEL_DIR"))
    ml_timeout_ms: int = field(default_factory=lambda: _env_int("ZTG_ML_TIMEOUT_MS", 400))
    canaries: bool = field(default_factory=lambda: _env_bool("ZTG_CANARIES", True))

    # --- dashboard ---
    dashboard: bool = field(default_factory=lambda: _env_bool("ZTG_DASHBOARD", True))


def load_settings() -> Settings:
    return Settings()
