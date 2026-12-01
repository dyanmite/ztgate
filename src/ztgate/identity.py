"""Agent identity verification.

Every call is verified (tokens are dynamic, so nothing is cached by agent).
Checks: signature with configured key, alg allow-list (no "none"), exp/nbf
with leeway, optional iss/aud, agent claim present and known to policy,
and jti replay protection. Any failure is fail-closed (BLOCK).
"""
from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path
from typing import Any, Mapping

import jwt

from .config import Settings
from .models import Identity


class ReplayCache:
    """jti -> (agent, session, exp). Rejects a jti presented by a different
    principal (token theft/confused deputy) or reused when single-use."""

    def __init__(self, mode: str = "session") -> None:
        self.mode = mode
        self._seen: dict[str, tuple[str, str | None, float]] = {}
        self._lock = threading.Lock()

    def check(self, jti: str, agent: str, session: str | None, exp: float | None) -> str | None:
        now = time.time()
        with self._lock:
            if len(self._seen) > 50_000:
                self._seen = {k: v for k, v in self._seen.items() if v[2] > now}
            prev = self._seen.get(jti)
            if prev is None:
                self._seen[jti] = (agent, session, exp or now + 3600)
                return None
            if self.mode == "single":
                return "token jti already used (single-use replay)"
            if prev[0] != agent or (prev[1] and session and prev[1] != session):
                return "token jti replayed by a different agent/session"
            return None


class IdentityVerifier:
    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.replay = ReplayCache(settings.jti_mode)
        self._key_cache: dict[str, Any] = {}
        algs = [a for a in settings.jwt_algorithms if a.lower() != "none"]
        self.hmac_algs = [a for a in algs if a.upper().startswith("HS")]
        self.asym_algs = [a for a in algs if not a.upper().startswith("HS")]

    def _public_key(self) -> str | None:
        if self.s.jwt_public_key:
            return self.s.jwt_public_key.replace("\\n", "\n")
        if self.s.jwt_public_key_path and Path(self.s.jwt_public_key_path).exists():
            return Path(self.s.jwt_public_key_path).read_text()
        return None

    @staticmethod
    def extract_token(headers: Mapping[str, str], meta: Mapping[str, Any] | None, header_names: list[str]) -> str | None:
        lower = {k.lower(): v for k, v in headers.items()}
        for h in header_names:
            v = lower.get(h.lower())
            if v:
                v = v.strip()
                if v.lower().startswith("bearer "):
                    v = v[7:].strip()
                return v
        if meta:
            for k in ("agent_token", "agentToken", "identity_token", "authorization", "token"):
                v = meta.get(k)
                if isinstance(v, str) and v:
                    return v[7:].strip() if v.lower().startswith("bearer ") else v
        return None

    def verify(self, token: str | None, known_agents: set[str] | None = None) -> Identity:
        if not token:
            return Identity(False, error="no identity token presented")
        fp = hashlib.sha256(token.encode()).hexdigest()[:16]
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            return Identity(False, error=f"malformed token: {e}", token_fingerprint=fp)
        alg = header.get("alg", "")
        if alg.lower() == "none":
            return Identity(False, error="unsigned token (alg=none) rejected", token_fingerprint=fp)

        if alg in self.hmac_algs:
            key = self.s.jwt_secret
            algs = self.hmac_algs
        elif alg in self.asym_algs:
            key = self._public_key()
            algs = self.asym_algs
        else:
            return Identity(False, error=f"algorithm {alg!r} not allowed", token_fingerprint=fp)
        if not key:
            return Identity(False, error=f"no verification key configured for {alg}", token_fingerprint=fp)

        options = {"require": ["exp"], "verify_aud": bool(self.s.jwt_audience)}
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=[alg] if alg in algs else [],
                audience=self.s.jwt_audience,
                issuer=self.s.jwt_issuer,
                leeway=self.s.jwt_leeway_s,
                options=options,
            )
        except jwt.ExpiredSignatureError:
            return Identity(False, error="token expired", token_fingerprint=fp)
        except jwt.InvalidSignatureError:
            return Identity(False, error="token signature invalid (forged or tampered)", token_fingerprint=fp)
        except jwt.PyJWTError as e:
            return Identity(False, error=f"token rejected: {e}", token_fingerprint=fp)

        agent = claims.get(self.s.agent_claim) or claims.get("agent_id") or claims.get("agent")
        if not agent:
            return Identity(False, error=f"token missing agent claim {self.s.agent_claim!r}", claims=claims, token_fingerprint=fp)
        agent = str(agent)
        session = claims.get(self.s.session_claim) or claims.get("session_id")
        session = str(session) if session else None

        if known_agents is not None and agent not in known_agents:
            return Identity(False, agent_id=agent, error=f"agent {agent!r} not registered in policy", claims=claims, token_fingerprint=fp)

        jti = claims.get("jti")
        if self.s.require_jti and not jti:
            return Identity(False, agent_id=agent, error="token missing jti", claims=claims, token_fingerprint=fp)
        if jti:
            err = self.replay.check(str(jti), agent, session, claims.get("exp"))
            if err:
                return Identity(False, agent_id=agent, session_id=session, error=err, claims=claims, token_fingerprint=fp)

        return Identity(True, agent_id=agent, session_id=session, claims=claims, token_fingerprint=fp)

    async def introspect(self, token: str | None, url: str, client: Any, known_agents: set[str] | None = None) -> Identity:
        """RFC 7662-style introspection for opaque tokens (ZTG_IDENTITY_MODE=introspect)."""
        if not token:
            return Identity(False, error="no identity token presented")
        fp = hashlib.sha256(token.encode()).hexdigest()[:16]
        try:
            r = await client.post(url, json={"token": token}, timeout=5.0)
            data = r.json() if r.status_code == 200 else {}
        except Exception as e:  # noqa: BLE001 - fail closed
            return Identity(False, error=f"identity service unavailable: {e!r}", token_fingerprint=fp)
        if not data.get("active", data.get("valid", False)):
            return Identity(False, error="token inactive or invalid per identity service", token_fingerprint=fp)
        agent = data.get(self.s.agent_claim) or data.get("agent_id") or data.get("agent") or data.get("sub")
        if not agent:
            return Identity(False, error="identity service returned no agent", token_fingerprint=fp)
        agent = str(agent)
        if known_agents is not None and agent not in known_agents:
            return Identity(False, agent_id=agent, error=f"agent {agent!r} not registered in policy", token_fingerprint=fp)
        session = data.get(self.s.session_claim) or data.get("session_id")
        return Identity(True, agent_id=agent, session_id=str(session) if session else None, claims=data, token_fingerprint=fp)
