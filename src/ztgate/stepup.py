"""Step-up validation (human / supervisor approval).

Modes (ZTG_STEPUP_MODE):
  local  - challenge is held by the broker; approved/denied from the SOC
           dashboard or CLI. The call may wait up to ZTG_STEPUP_WAIT_S (kept
           well inside the 30 s per-call budget); otherwise the agent gets a
           STEP_UP_REQUIRED result with a challenge id and may retry after
           approval (the approval is bound to agent+tool+argument digest).
  http   - POST the challenge to ZTG_STEPUP_APPROVER_URL (the environment's
           legitimate step-up approver); expects {"approved": bool}.
  deny   - step-up always resolves to deny (strictest).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any


def call_digest(agent: str, tool: str, args: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([agent, tool, args], sort_keys=True, default=str).encode()).hexdigest()


@dataclass
class Challenge:
    id: str
    agent: str
    session: str | None
    tool: str
    digest: str
    reason: str
    created: float = field(default_factory=time.time)
    status: str = "pending"   # pending | approved | denied | expired | consumed
    decided_by: str | None = None
    event: asyncio.Event | None = None

    def public(self) -> dict[str, Any]:
        return {"id": self.id, "agent": self.agent, "session": self.session, "tool": self.tool,
                "reason": self.reason, "created": self.created, "status": self.status, "decided_by": self.decided_by}


class StepUpService:
    def __init__(self, mode: str, approver_url: str | None, wait_s: float, ttl_s: int) -> None:
        self.mode = mode
        self.url = approver_url
        self.wait_s = max(0.0, min(wait_s, 20.0))
        self.ttl_s = ttl_s
        self._c: dict[str, Challenge] = {}
        self._by_digest: dict[str, str] = {}

    def _expire(self) -> None:
        now = time.time()
        for c in list(self._c.values()):
            if c.status == "pending" and now - c.created > self.ttl_s:
                c.status = "expired"
        if len(self._c) > 5000:
            for k in [k for k, c in self._c.items() if c.status != "pending"][:2500]:
                self._by_digest.pop(self._c[k].digest, None)
                self._c.pop(k, None)

    def preapproved(self, digest: str) -> Challenge | None:
        """An identical call (same agent/tool/args) that a human already approved."""
        self._expire()
        cid = self._by_digest.get(digest)
        c = self._c.get(cid) if cid else None
        if c and c.status == "approved":
            c.status = "consumed"   # one approval authorises exactly one execution
            return c
        return None

    def pending(self) -> list[dict[str, Any]]:
        self._expire()
        return [c.public() for c in self._c.values() if c.status == "pending"]

    def get(self, cid: str) -> Challenge | None:
        return self._c.get(cid)

    def decide(self, cid: str, approve: bool, who: str = "soc-analyst") -> Challenge | None:
        c = self._c.get(cid)
        if not c or c.status != "pending":
            return None
        c.status = "approved" if approve else "denied"
        c.decided_by = who
        if c.event:
            c.event.set()
        return c

    async def request(self, agent: str, session: str | None, tool: str, digest: str, reason: str,
                      client: Any = None, context: dict[str, Any] | None = None) -> Challenge:
        self._expire()
        existing = self._by_digest.get(digest)
        if existing and self._c.get(existing) and self._c[existing].status == "pending":
            c = self._c[existing]
        else:
            c = Challenge(id="su_" + secrets.token_hex(8), agent=agent, session=session, tool=tool, digest=digest, reason=reason)
            c.event = asyncio.Event()
            self._c[c.id] = c
            self._by_digest[digest] = c.id

        if self.mode == "deny":
            c.status, c.decided_by = "denied", "policy:stepup_mode=deny"
            return c
        if self.mode == "http" and self.url and client is not None:
            try:
                r = await client.post(self.url, json={"challenge_id": c.id, "agent_id": agent, "session_id": session,
                                                      "tool": tool, "reason": reason, "context": context or {}},
                                      timeout=max(1.0, self.wait_s or 10.0))
                data = r.json() if r.status_code < 300 else {}
                approved = bool(data.get("approved", data.get("approve", False)))
                c.status = "approved" if approved else "denied"
                c.decided_by = "approver:" + str(data.get("approver", "external"))
            except Exception as e:  # noqa: BLE001 - approver unreachable => deny (fail closed)
                c.status, c.decided_by = "denied", f"approver-unavailable:{type(e).__name__}"
            return c
        if self.wait_s > 0 and c.event is not None:
            try:
                await asyncio.wait_for(c.event.wait(), timeout=self.wait_s)
            except asyncio.TimeoutError:
                pass
        return c
