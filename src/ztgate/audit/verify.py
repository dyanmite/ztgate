"""Audit log verifier: detects modification, insertion, deletion, reordering
and tail truncation, and reports the exact line where integrity breaks."""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from .chain import GENESIS, HEAD_SUFFIX, PUBKEY_SUFFIX, canonical, load_public_key, read_pubkeys, record_hash


@dataclass
class Finding:
    line: int
    kind: str      # MODIFIED | INSERTED | DELETED | REORDERED | TRUNCATED | BAD_SIGNATURE | MALFORMED | HEAD
    detail: str


@dataclass
class VerifyResult:
    ok: bool
    records: int
    findings: list[Finding] = field(default_factory=list)
    head_checked: bool = False

    def summary(self) -> str:
        if self.ok:
            hc = "signed head matched" if self.head_checked else "no head file (truncation not checked)"
            return f"AUDIT OK: {self.records} records, hash chain intact, all signatures valid, {hc}."
        lines = [f"AUDIT FAILED: {len(self.findings)} integrity violation(s) in {self.records} records"]
        for f in self.findings[:50]:
            lines.append(f"  line {f.line}: {f.kind} - {f.detail}")
        return "\n".join(lines)


def verify_log(path: str | Path, pubkey_b64: str | None = None, require_head: bool = True) -> VerifyResult:
    path = Path(path)
    findings: list[Finding] = []
    if not path.exists():
        return VerifyResult(False, 0, [Finding(0, "MALFORMED", f"{path} not found")])

    # Keys: pinned by the caller (one or more base64 keys, whitespace/newline separated),
    # else the key history in the LOG.pub sidecar. Records name their key with `kid`.
    if pubkey_b64 is None:
        pp = Path(str(path) + PUBKEY_SUFFIX)
        keytext = pp.read_text() if pp.exists() else ""
    else:
        keytext = pubkey_b64
    keys = {kid: load_public_key(b64) for kid, b64 in read_pubkeys(keytext.replace(",", "\n")).items()}
    if not keys:
        findings.append(Finding(0, "BAD_SIGNATURE", "no public key supplied; signatures not verifiable"))

    def key_for(kid: str | None):
        if kid is not None:
            return keys.get(kid)
        return next(iter(keys.values())) if len(keys) == 1 else None  # legacy records without kid

    expected_seq = 0
    prev_hash = GENESIS
    seen_hashes: dict[str, int] = {}
    count = 0
    last_rec = None
    seen_seqs: set[int] = set()
    gaps: list[tuple[Finding, set[int]]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            if not raw.strip():
                continue
            count += 1
            try:
                rec = json.loads(raw)
                seq = int(rec["seq"])
                stored = rec["hash"]
            except Exception as e:  # noqa: BLE001
                findings.append(Finding(lineno, "MALFORMED", f"unparseable record: {e}"))
                continue

            recomputed = record_hash(rec)
            if recomputed != stored:
                findings.append(Finding(lineno, "MODIFIED", f"seq {seq}: content hash mismatch (record was edited)"))
            if keys:
                pub = key_for(rec.get("kid"))
                if pub is None:
                    findings.append(Finding(lineno, "BAD_SIGNATURE", f"seq {seq}: signed with unknown key {rec.get('kid')!r}"))
                else:
                    try:
                        pub.verify(base64.b64decode(rec.get("sig", "")), bytes.fromhex(stored))
                    except (InvalidSignature, ValueError):
                        findings.append(Finding(lineno, "BAD_SIGNATURE", f"seq {seq}: signature invalid (forged or re-hashed record)"))

            if stored in seen_hashes:
                findings.append(Finding(lineno, "INSERTED", f"seq {seq}: duplicate of line {seen_hashes[stored]} (replayed record)"))
            seen_hashes[stored] = lineno

            seen_seqs.add(seq)
            if seq != expected_seq:
                if seq > expected_seq:
                    f = Finding(lineno, "DELETED", f"expected seq {expected_seq}, found {seq}: {seq - expected_seq} record(s) missing")
                    gaps.append((f, set(range(expected_seq, seq))))
                    findings.append(f)
                else:
                    findings.append(Finding(lineno, "REORDERED" if rec.get("prev_hash") != prev_hash else "INSERTED",
                                            f"seq {seq} appears after seq {expected_seq - 1} (out of order or injected)"))
            elif rec.get("prev_hash") != prev_hash:
                findings.append(Finding(lineno, "INSERTED", f"seq {seq}: prev_hash does not link to previous record (chain broken)"))

            expected_seq = max(expected_seq, seq) + 1 if seq >= expected_seq else expected_seq
            prev_hash = stored
            last_rec = rec

    # A "gap" whose missing seqs show up later in the file is a reordering, not a deletion.
    for f, missing in gaps:
        if missing <= seen_seqs:
            f.kind = "REORDERED"
            f.detail = f.detail.replace("record(s) missing", "record(s) moved (appear later in file)")

    head_checked = False
    head_path = Path(str(path) + HEAD_SUFFIX)
    if head_path.exists():
        head_checked = True
        try:
            head = json.loads(head_path.read_text())
            if keys:
                hpub = key_for(head.get("kid"))
                if hpub is None:
                    raise ValueError(f"head signed with unknown key {head.get('kid')!r}")
                hpub.verify(base64.b64decode(head["sig"]), canonical({"seq": head["seq"], "hash": head["hash"]}))
            last_seq = int(last_rec["seq"]) if last_rec else -1
            if int(head["seq"]) > last_seq:
                findings.append(Finding(count, "TRUNCATED",
                                        f"signed head says last record is seq {head['seq']}, log ends at seq {last_seq}"))
            elif int(head["seq"]) < last_seq:
                findings.append(Finding(count, "INSERTED",
                                        f"log extends past signed head (seq {head['seq']}) to seq {last_seq}: unsigned records appended"))
            elif head["hash"] != last_rec["hash"]:
                findings.append(Finding(count, "MODIFIED",
                                        "last record hash differs from signed head: chain was rewritten"))
        except (InvalidSignature, KeyError, ValueError, json.JSONDecodeError) as e:
            findings.append(Finding(0, "HEAD", f"head file invalid or forged: {e!r}"))
    elif require_head and count:
        findings.append(Finding(0, "HEAD", "signed head file missing (possible truncation cover-up)"))

    return VerifyResult(not findings, count, findings, head_checked)
