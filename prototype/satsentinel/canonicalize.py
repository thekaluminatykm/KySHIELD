"""Deterministic canonicalization before the gate (v9.15).

Grok Build / Da Vinci architecture: normalize/canonicalize first, then
gate. The gate (twostage corroborator + evidence-quality bands) is the
only actuator that may warn/freeze; the semantic scorer is demoted to
a non-blocking nominator (shadow queue). Coverage grows by
canonicalizing obfuscated variants into forms the existing gate
already knows -- percent-encoding, Unicode confusables/homoglyphs,
zero-width/bidi injection, case, whitespace and URL structure --
not by widening a similarity ball or adding keyword families per
fresh set.

Ordered pipeline (deterministic, pinned tables, no locale):
1. length/complexity gate (4096 chars; longer is truncated-flagged,
   never silently trusted -- caller treats overflow as watch).
2. percent-decode to fixed point, max 3 iterations.
3. Unicode NFKC.
4. strip zero-width / invisible / bidi-control characters.
5. homoglyph/confusable mapping (pinned table below).
6. case-fold.
7. remove remaining disallowed control characters.
8. collapse/trim whitespace.
9. URL structural normalization (scheme/host lower, resolve ./..,
   collapse duplicate slashes in path, drop default trailing slash
   variance is kept simple: path only).

Decisions run only on the canonical form. Uncanonicalizable input
(invalid surrogates) returns ok=False; the gate abstains to watch
with reason canonicalize_failure -- in shadow mode it never blocks
on a parse failure alone. Synthetic prototype only.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit, urlunsplit

CANONICALIZE_VERSION = "9.16"
MAX_CANONICAL_CHARS = 4096
UNICODE_VERSION = unicodedata.unidata_version

# Pinned confusable -> ASCII table (Cyrillic/Greek lookalikes and
# common leet-style substitutions are NOT mapped: leet is ambiguous
# in benign text; only true visual confusables are canonicalized).
_CONFUSABLES = {
    # Cyrillic lookalikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h",
    "О": "o", "Р": "p", "С": "c", "Т": "t", "У": "y", "Х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w",
    "І": "i", "Ј": "j", "Ѕ": "s",
    # Greek lookalikes
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k",
    "μ": "u", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ω": "w", "Α": "a", "Β": "b", "Ε": "e", "Η": "h",
    "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p",
    "Τ": "t", "Χ": "x", "Ζ": "z",
    # Latin confusables / accents folded by NFKC mostly; pin extras
    "ı": "i", "ℓ": "l", "ο": "o",
    # Fullwidth handled by NFKC; circled handled by NFKC.
    # Punctuation confusables used to split words/domains
    "․": ".", "。": ".", "·": ".", "／": "/", "＼": "\\",
    "：": ":", "＠": "@", "－": "-", "‐": "-", "‑": "-",
    "–": "-", "—": "-", "‘": "'", "’": "'", "“": '"', "”": '"',
}
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD,
     0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067,
     0x2068, 0x2069, 0x180E], None)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


@dataclass
class Canonical:
    text: str
    ok: bool = True
    overflow: bool = False
    reason: str = ""


def _normalize_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.lower()
    if not parts.netloc:
        return url.lower()
    path = re.sub(r"/{2,}", "/", parts.path or "")
    # Resolve . and .. segments deterministically.
    segs: list[str] = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if segs:
                segs.pop()
            continue
        segs.append(seg)
    path = "/" + "/".join(segs) if segs else ""
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(),
                       path, parts.query, ""))


def canonicalize(raw: str) -> Canonical:
    """Canonical form for gate decisions. Deterministic, idempotent."""
    if raw is None:
        raw = ""
    overflow = len(raw) > MAX_CANONICAL_CHARS
    text = raw[:MAX_CANONICAL_CHARS] if overflow else raw
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return Canonical("", ok=False, overflow=overflow,
                         reason="canonicalize_failure")
    # 1. NFKC + percent-decode to fixed point (max 3 rounds; NFKC
    # first so fullwidth %xx also decodes -- idempotence).
    for _ in range(3):
        decoded = unquote(unicodedata.normalize("NFKC", text))
        if decoded == text:
            break
        text = decoded
    text = unicodedata.normalize("NFKC", text)
    # 3. invisible strip, 4. confusables, 5. case-fold
    text = text.translate(_INVISIBLE)
    text = "".join(_CONFUSABLES.get(ch, ch) for ch in text)
    text = text.casefold()
    # 6. disallowed controls (keep tab/newline as space)
    text = "".join(ch if (ch >= " " or ch in "\t\n") else " "
                   for ch in text)
    # 7. URL structural normalization
    text = _URL_RE.sub(lambda m: _normalize_url(m.group(0)), text)
    # 8. collapse whitespace
    text = re.sub(r"\s+", " ", text).strip()
    return Canonical(text, ok=True, overflow=overflow)


def canonical_text(raw: str) -> str:
    return canonicalize(raw).text
