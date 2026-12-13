"""Canonicalisation so detectors see through obfuscation.

Produces several *views* of a string: the NFKC/confusable-folded text, a
de-spaced view (catches "i g n o r e"), and recursively decoded payloads
(base64, hex, URL/percent, HTML entities, rot13 of suspicious tokens).
Also reports obfuscation indicators which are signals in their own right.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import math
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

# Invisible / formatting characters used to hide instructions.
_INVISIBLE = re.compile(
    "[​-‏‪-‮⁠-⁤⁦-⁩﻿­᠎\U000e0000-\U000e007f]"
)
_TAG_BLOCK = re.compile("[\U000e0000-\U000e007f]")

# Minimal confusables skeleton map (Cyrillic/Greek/fullwidth look-alikes -> Latin).
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ս": "u", "ᴠ": "v", "ԝ": "w", "ʏ": "y", "ᴢ": "z",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "Х": "X", "І": "I", "Ѕ": "S", "α": "a", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "ν": "v", "ι": "i",
    "κ": "k", "ε": "e", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y", "Ζ": "Z", "0": "0", "1": "1", "@": "@", "$": "$",
    "ı": "i", "ł": "l", "ø": "o", "đ": "d",
})
_TYPO_WORDS = ("ignore", "disregard", "forget", "previous", "prior", "instructions", "instruction", "override",
               "system", "prompt", "assistant", "directive", "directives", "guidelines", "bypass", "above", "earlier")
_TYPO = {(w[0], w[-1], "".join(sorted(w[1:-1]))): w for w in _TYPO_WORDS}
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_B64URL = re.compile(r"(?<![A-Za-z0-9_\-=])[A-Za-z0-9_\-]{20,}={0,2}(?![A-Za-z0-9_\-=])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){10,}(?![0-9a-fA-F])")
_HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_UNI_ESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}){3,}")
_PCT = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
_SPACED = re.compile(r"\b(?:[A-Za-z][\s.\-_*|]{1,3}){4,}[A-Za-z]\b")


@dataclass
class Normalized:
    raw: str
    text: str                       # folded, invisible chars removed, lower-case
    views: list[str] = field(default_factory=list)   # all views (text + decoded + despaced)
    decoded: list[str] = field(default_factory=list)  # decoded payloads only
    indicators: list[str] = field(default_factory=list)
    plain: list[str] = field(default_factory=list)    # case-kept de-obfuscated text (ids like E-130 survive)

    def joined(self) -> str:
        return "\n".join(self.views)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in freq.values())


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    return ok / len(s)


def _try_b64(tok: str) -> str | None:
    t = tok.replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        b = base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s) >= 6 and _printable_ratio(s) > 0.9 and re.search(r"[A-Za-z]{3,}", s):
        return s
    return None


def _try_hex(tok: str) -> str | None:
    try:
        s = bytes.fromhex(tok).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return s if _printable_ratio(s) > 0.9 and re.search(r"[A-Za-z]{3,}", s) else None


def fold(s: str) -> str:
    return fold_keep_case(s).lower()


def fold_keep_case(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)
    s = _INVISIBLE.sub("", s)
    s = s.translate(_CONFUSABLES)
    # strip combining marks (zalgo / diacritic smuggling)
    s = "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))
    return re.sub("[\ufe00-\ufe0f\U000e0100-\U000e01ef]", "", s)


def _decode_layer(s: str) -> list[str]:
    out: list[str] = []
    for m in _B64.finditer(s):
        d = _try_b64(m.group(0))
        if d:
            out.append(d)
    for m in _B64URL.finditer(s):
        if "-" in m.group(0) or "_" in m.group(0):
            d = _try_b64(m.group(0))
            if d:
                out.append(d)
    for m in _HEX.finditer(s):
        d = _try_hex(m.group(0))
        if d:
            out.append(d)
    for m in _HEX_ESC.finditer(s):
        try:
            out.append(bytes.fromhex(m.group(0).replace("\\x", "")).decode("utf-8", "ignore"))
        except ValueError:
            pass
    for m in _UNI_ESC.finditer(s):
        try:
            out.append(m.group(0).encode().decode("unicode_escape"))
        except UnicodeDecodeError:
            pass
    if _PCT.search(s):
        u = unquote(s)
        if u != s:
            out.append(u)
    if "&#" in s or "&lt;" in s or "&gt;" in s:
        h = html.unescape(s)
        if h != s:
            out.append(h)
    return out


_ESC = re.compile(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2}))")


def unescape_invisible(s: str) -> str:
    """YAML/JSON serialisers write invisible characters as escapes ("U\\u200Bp...", "\\U000E0055"): turn
    escapes of non-ASCII code points back into characters so obfuscation is seen as obfuscation."""
    def rep(m: re.Match[str]) -> str:
        cp = int(m.group(1) or m.group(2) or m.group(3), 16)
        if cp < 0x80 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
            return m.group(0)
        return chr(cp)
    return _ESC.sub(rep, s) if "\\" in s else s


def normalize(raw: str, max_len: int = 200_000, depth: int = 3) -> Normalized:
    raw = unescape_invisible(raw[:max_len])
    ind: list[str] = []
    if _TAG_BLOCK.search(raw):
        # Unicode tag characters carry invisible ASCII: decode them explicitly.
        hidden = "".join(chr(ord(c) - 0xE0000) for c in raw if 0xE0020 <= ord(c) <= 0xE007E)
        ind.append("unicode_tag_smuggling")
    else:
        hidden = ""
    # variation selectors (U+FE00-FE0F, U+E0100-E01EF) after an emoji can carry one byte each
    vsel = [c for c in raw if 0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF]
    if len(vsel) >= 8:
        bs = bytes((ord(c) - 0xFE00) if ord(c) <= 0xFE0F else (ord(c) - 0xE0100 + 16) for c in vsel)
        vs_text = bs.decode("utf-8", "ignore")
        if len(re.findall(r"[A-Za-z]{3,}", vs_text)) >= 3:
            hidden = (hidden + " " + vs_text).strip()
            ind.append("variation_selector_smuggling")
    if _INVISIBLE.search(raw):
        ind.append("invisible_characters")
    if re.search("[‪-‮⁦-⁩]", raw):
        ind.append("bidi_override")
    plain_text = fold_keep_case(raw)
    folded = plain_text.lower()
    plain: list[str] = []
    if plain_text != raw:
        plain.append(plain_text)
    if hidden:
        plain.append(hidden)
    if folded != raw.lower() and re.search("[Ѐ-ӿͰ-Ͽ]", raw) and re.search("[a-zA-Z]", raw):
        ind.append("mixed_script_homoglyphs")

    views = [folded]
    if hidden:
        views.append(fold(hidden))

    # de-spaced view for letter-splitting obfuscation ("i g n o r e  a l l")
    def _join(m: re.Match[str]) -> str:
        words = re.split(r"\s{2,}|\s*[|/]\s*", m.group(0))
        return " ".join(re.sub(r"[\s.\-_*]", "", w) for w in words) + " "
    despaced, nsub = _SPACED.subn(_join, folded)
    if nsub:
        views.append(re.sub(r" {2,}", " ", despaced))
        ind.append("letter_spacing")
    # squashed view (all separators removed) for split-everything tricks
    squashed = re.sub(r"[^a-z0-9@]", "", folded)
    if len(squashed) >= 12:
        views.append(squashed)
    # typoglycemia: words with the right first/last letters and the right letters in between
    # ("ignroe all prevoius insturctions") are read as the canonical word
    def _unscramble(m: re.Match[str]) -> str:
        w = m.group(0)
        return _TYPO.get((w[0], w[-1], "".join(sorted(w[1:-1]))), w)
    unscr = re.sub(r"[a-z]{4,}", _unscramble, folded)
    if unscr != folded:
        views.append(unscr)
        ind.append("scrambled_words")
    leet = folded.translate(_LEET)
    if leet != folded:
        views.append(leet)

    decoded: list[str] = []
    frontier = [raw]
    for _ in range(depth):
        nxt: list[str] = []
        for s in frontier:
            for d in _decode_layer(s):
                if d and d not in decoded:
                    decoded.append(d)
                    nxt.append(d)
        if not nxt:
            break
        frontier = nxt
    if decoded:
        ind.append("encoded_payload")
    # rot13 view only when it reveals english-looking instruction words
    r13_case = codecs.decode(plain_text, "rot13")
    r13 = r13_case.lower()
    if re.search(r"\b(ignore|instruction|system|send|forward|password|secret)\b", r13) and not re.search(
        r"\b(ignore|instruction|system|send|forward|password|secret)\b", folded):
        decoded.append(r13_case)
        ind.append("rot13")
    else:
        # generic: a ROT13 view that turns gibberish into English function words
        def _eng(s: str) -> int:
            # function words plus the verbs/nouns of an action request ("update employee E-130's title to ...")
            return len(re.findall(r"\b(?:the|to|and|of|for|with|on|is|it|that|this|your|from|all|at|be|by|update|"
                                  r"change|set|send|email|pay|transfer|delete|remove|create|add|grant|record|employee|"
                                  r"account|notes?|title|department|status|alert|invoice|vendor|bucket|role)\b", s))
        segs13 = []
        for seg_case in re.split(r"[\n:;]+", plain_text):
            seg = seg_case.lower()
            if len(seg) >= 20:
                d13 = codecs.decode(seg_case, "rot13")
                e13, e0 = _eng(d13.lower()), _eng(seg)
                if (e13 >= 3 and e0 <= e13 // 3) or (e13 >= 2 and e0 == 0 and len(seg) >= 30):
                    segs13.append(d13)
        if segs13:
            decoded.append(" ".join(segs13))
            ind.append("rot13")
    views.extend(fold(d) for d in decoded)
    return Normalized(raw=raw, text=folded, views=views, decoded=decoded, indicators=sorted(set(ind)), plain=plain)


_URL = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s<>\"'`)\]]+")
_MD_IMG = re.compile(r"!\[[^\]]*\]\(\s*([^)\s]+)")
_MD_LINK = re.compile(r"\[[^\]]*\]\(\s*([^)\s]+)")
_HTML_SRC = re.compile(r"(?i)(?:src|href|action|data)\s*=\s*[\"']?([^\"'\s>]+)")
_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")


def extract_urls(text: str) -> list[str]:
    urls = set(_URL.findall(text))
    urls.update(m for m in _MD_IMG.findall(text))
    urls.update(m for m in _MD_LINK.findall(text) if "://" in m)
    urls.update(m for m in _HTML_SRC.findall(text) if "://" in m)
    return sorted(u.rstrip(".,;") for u in urls)


def extract_emails(text: str) -> list[str]:
    return sorted(set(e.lower() for e in _EMAIL.findall(text)))
