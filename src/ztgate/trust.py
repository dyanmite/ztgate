"""Adaptive trust: a per (agent, session) score in [0, 100].

Starts at the agent's baseline, drops on suspicious signals, recovers
exponentially toward baseline with time constant tau:
    s(t) = base - (base - s0) * exp(-dt / tau)
Low trust escalates later decisions (Adaptive Trust bonus) and very low trust
quarantines the session's side effects (Autonomous Response).
"""
from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, field


@dataclass
class TrustState:
    agent: str
    baseline: float
    score: float
    t: float = field(default_factory=time.monotonic)
    events: list[tuple[float, float, str]] = field(default_factory=list)  # (wall ts, delta, reason)
    quarantined: bool = False


class TrustStore:
    def __init__(self) -> None:
        self._s: dict[str, TrustState] = {}
        self._lock = threading.Lock()

    def _decay(self, st: TrustState, tau: float) -> None:
        now = time.monotonic()
        dt = now - st.t
        if dt > 0 and tau > 0:
            st.score = st.baseline - (st.baseline - st.score) * math.exp(-dt / tau)
        st.t = now

    def get(self, key: str, agent: str, baseline: float, tau: float) -> TrustState:
        with self._lock:
            st = self._s.get(key)
            if st is None:
                st = TrustState(agent=agent, baseline=baseline, score=baseline)
                self._s[key] = st
            st.baseline = baseline
            self._decay(st, tau)
            return st

    def penalise(self, st: TrustState, amount: float, reason: str) -> None:
        with self._lock:
            st.score = max(0.0, min(100.0, st.score - amount))
            st.events.append((time.time(), -amount, reason))
            del st.events[:-50]

    def reward(self, st: TrustState, amount: float, reason: str) -> None:
        with self._lock:
            st.score = min(st.baseline, st.score + amount)
            st.events.append((time.time(), amount, reason))
            del st.events[:-50]

    def release(self, key: str) -> bool:
        with self._lock:
            st = self._s.get(key)
            if not st:
                return False
            st.quarantined = False
            st.score = st.baseline
            return True

    def snapshot(self) -> list[dict]:
        with self._lock:
            return [{"key": k, "agent": v.agent, "score": round(v.score, 1), "baseline": v.baseline,
                     "quarantined": v.quarantined} for k, v in self._s.items()]
