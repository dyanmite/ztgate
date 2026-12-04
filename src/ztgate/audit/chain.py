"""Append-only, hash-chained, Ed25519-signed JSON Lines audit log.

Every record carries:
  seq        monotonically increasing integer starting at 0
  ts         RFC3339 UTC timestamp
  prev_hash  hash of the previous record ("0"*64 for genesis)
  hash       sha256 over the canonical JSON of the record without hash/sig
  sig        Ed25519 signature over the hash (base64)

Tail truncation (deleting the last N lines) is the attack plain hash chains
miss, so a signed *head* file (seq + hash of the newest record) is rewritten
atomically after every append. The verifier requires the last line to match
the signed head. The head hash is also emitted with every record on the
SIEM stream, so an external collector holds an independent anchor.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64
HEAD_SUFFIX = ".head.json"
PUBKEY_SUFFIX = ".pub"


def canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def record_hash(rec: dict[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
    return hashlib.sha256(canonical(body)).hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def load_or_create_key(seed_b64: str | None, key_path: str | None, audit_dir: Path) -> Ed25519PrivateKey:
    if seed_b64:
        return Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64))
    # Never keep the private key next to the log it protects: whoever collects the
    # audit directory must not be able to re-sign forged records.
    path = Path(key_path) if key_path else Path(os.environ.get("ZTG_KEY_DIR", Path.home() / ".ztgate")) / "audit_signing.key"
    if path.exists():
        return Ed25519PrivateKey.from_private_bytes(base64.b64decode(path.read_text().strip()))
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(base64.b64encode(raw).decode())
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def load_public_key(b64: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(b64.strip()))


def key_id(pubkey_b64: str) -> str:
    """Short, stable identifier of a public key (first 16 hex chars of its SHA-256)."""
    return hashlib.sha256(base64.b64decode(pubkey_b64.strip())).hexdigest()[:16]


def read_pubkeys(text: str) -> dict[str, str]:
    """Parse a .pub sidecar: one key per line, '<kid> <base64>' or just '<base64>' (legacy)."""
    keys: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        b64 = parts[-1]
        try:
            load_public_key(b64)
        except Exception:  # noqa: BLE001 - ignore junk lines
            continue
        keys[key_id(b64)] = b64
    return keys


def _atomic_write(path: Path, data: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class AuditLog:
    def __init__(
        self,
        path: str | Path,
        signing_key: Ed25519PrivateKey,
        fsync: bool = False,
        mirror: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.head_path = Path(str(self.path) + HEAD_SUFFIX)
        self.pub_path = Path(str(self.path) + PUBKEY_SUFFIX)
        self._key = signing_key
        self._fsync = fsync
        self._mirror = mirror
        self._lock = threading.Lock()
        self.pubkey_b64 = public_key_b64(signing_key)
        self.kid = key_id(self.pubkey_b64)
        # Key history: a restarted broker may sign with a new key; earlier records stay
        # verifiable because every record names its key (`kid`) and the sidecar keeps all keys.
        known = read_pubkeys(self.pub_path.read_text()) if self.pub_path.exists() else {}
        self.rotated_from = sorted(k for k in known if k != self.kid) if self.kid not in known and known else []
        if self.kid not in known:
            with open(self.pub_path, "a", encoding="utf-8") as f:
                f.write(f"{self.kid} {self.pubkey_b64}\n")
        self._seq, self._last_hash = self._recover_tail()
        self._listeners: list[Callable[[dict[str, Any]], None]] = []

    # -- recovery ----------------------------------------------------------
    def _recover_tail(self) -> tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return -1, GENESIS
        last = None
        with open(self.path, "rb") as f:
            # read the final non-empty line efficiently
            f.seek(0, os.SEEK_END)
            size = f.tell()
            block = min(size, 1 << 16)
            while True:
                f.seek(size - block)
                chunk = f.read(block)
                lines = [l for l in chunk.splitlines() if l.strip()]
                if len(lines) >= 2 or block == size:
                    last = lines[-1] if lines else None
                    break
                block = min(size, block * 2)
        if last is None:
            return -1, GENESIS
        rec = json.loads(last)
        return int(rec["seq"]), rec["hash"]

    # -- API ---------------------------------------------------------------
    def subscribe(self, fn: Callable[[dict[str, Any]], None]) -> None:
        self._listeners.append(fn)

    @property
    def head(self) -> dict[str, Any]:
        return {"seq": self._seq, "hash": self._last_hash}

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            rec: dict[str, Any] = {
                "seq": self._seq + 1,
                "ts": now_iso(),
                "event_type": event_type,
                **payload,
                "prev_hash": self._last_hash,
                "kid": self.kid,
            }
            h = record_hash(rec)
            rec["hash"] = h
            rec["sig"] = base64.b64encode(self._key.sign(bytes.fromhex(h))).decode()
            line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                if self._fsync:
                    os.fsync(f.fileno())
            self._seq = rec["seq"]
            self._last_hash = h
            head = {"seq": self._seq, "hash": h, "ts": rec["ts"], "pubkey": self.pubkey_b64, "kid": self.kid}
            head["sig"] = base64.b64encode(self._key.sign(canonical({"seq": self._seq, "hash": h}))).decode()
            _atomic_write(self.head_path, json.dumps(head))
        if self._mirror:
            try:
                self._mirror(rec)
            except Exception:
                pass
        for fn in list(self._listeners):
            try:
                fn(rec)
            except Exception:
                pass
        return rec
