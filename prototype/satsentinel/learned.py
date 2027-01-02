"""Learned scorer (v9.19, two-band v9.20, risk-tier calibration
v9.21-v9.23): Bernoulli naive Bayes over word + word-pair presence,
sender-display words, and structural flags. v9.23 model trained
on burned synthetic sets b-t + cross-style dev (720, x5 weight),
13,200/class, alpha 0.3, .example only. See evaluation.py
FROZEN_CONFIG v921 entries for diagnosis/LOSO/band policy.

Why: hand-written keyword/invariant rules kept missing fresh wording
(v9.18 fresh set o: 492/600 caught, 38/600 false, gate failed both).
A scorer that learns phrasing patterns from burned cases generalized
better in sequential burned-set validation (train on earlier sets,
test the next: gate >=564 caught / <=24 false cleared on 10 of 11
sets e-o at threshold 3.0; only earliest set e missed catch).

Honest limits: same synthetic generator family, so it may partly
learn that family's phrasing; cross-style and real-traffic proof do
not exist. Shadow/supervised only. The learned score can lift a case
to WARN (owner decides) and can demote a rule-only warn to watch;
it can never freeze, sign, move money, or hold keys. Hard-rule
freeze (>=70, e.g. seed-phrase asks) is never demoted by it.

Features deliberately exclude requested_action and destination
domain (generator metadata / memorization bait): channel + subject
+ body canonical text, URLs/emails/numbers collapsed to tokens,
sender-display words (spoofable, so warn-only), structural flags
(destination/money/ask/protective/family/formal), and a
has-destination flag. Leave-one-cross-style-set-out validation
(q/r/dev/p held in turn) chose alpha 0.3 + sender/structural
features over alpha 0.1 text-only on false alarms at similar catch.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

from .canonicalize import canonical_text

LEARNED_THRESHOLD = 2.0
# v9.20 two-band global calibration (Antigravity/Grok/Da Vinci-Claude
# matched structure): high band lifts to warn; overlap band needs
# secondary corroboration to warn, else watch; low band demotes a
# rule-only warn to watch. Freeze requires high confidence: a
# rule freeze below LEARNED_FREEZE_MIN without a hard-danger family
# (seed/secret/code/...) caps to warn (owner decides). One global
# band set (no per-style calibrator: unseen style has none).
# v9.21 bands recalibrated for alpha 0.3 + sender/structural
# features on leave-one-cross-style-set-out burned validation,
# frozen before fresh holdout s. High band still needs secondary
# evidence to warn (risk tiers); overlap needs corroboration;
# a capped rule freeze floors at warn and is never demoted again.
LEARNED_LOW = 2.0
LEARNED_HIGH = 9.0
LEARNED_FREEZE_MIN = 7.0
LEARNED_ALPHA = 0.3
LEARNED_TRAIN_SETS = "burned b-t + dev-abcd x5 (synthetic)"
_MODEL_PATH = Path(__file__).with_name("learned_model.json.gz")


_STRUCT = (
    ("dest", r"https?://"),
    ("money", r"\$|usd|btc|crypto|wallet"),
    ("ask", r"\b(send|pay|enter|connect|sign|claim|scan|join|deposit|"
            r"transfer|verify|confirm|copy|use)\b"),
    ("protect", r"\b(never|do not|warning|reported|official app|"
                r"known number)\b"),
    ("family", r"\b(mum|mom|dad|grandma|aunt|uncle|family)\b"),
    ("formal", r"\b(please be advised|for your records|reference|"
               r"notice|required)\b"),
)


def learned_features(channel: str, subject: str, body: str,
                     destination: str = "",
                     sender: str = "") -> set[str]:
    text = canonical_text(f"{channel} {subject} {body}")
    raw = text
    text = re.sub(r"https?://\S+", " urltoken ", text)
    text = re.sub(r"\S+@\S+", " emailtoken ", text)
    text = re.sub(r"\d+", " numtoken ", text)
    words = re.findall(r"[a-z][a-z'-]*", text)
    feats = set(words)
    feats.update(f"{a} {b}" for a, b in zip(words, words[1:]))
    if destination:
        feats.add("hasdestination")
    for w in re.findall(r"[a-z]+", canonical_text(sender)):
        feats.add(f"sender:{w}")
    for name, pat in _STRUCT:
        if re.search(pat, raw):
            feats.add(f"struct:{name}")
    return feats


@lru_cache(maxsize=1)
def _weights() -> dict[str, float]:
    with gzip.open(_MODEL_PATH, "rt", encoding="utf-8") as fh:
        return json.load(fh)["weights"]


def model_checksum() -> str:
    return hashlib.sha256(_MODEL_PATH.read_bytes()).hexdigest()


def learned_score(channel: str, subject: str, body: str,
                  destination: str = "",
                  sender: str = "") -> tuple[float, list[str]]:
    """Return (log-odds score, top contributing features)."""
    weights = _weights()
    contribs = sorted(
        ((weights[f], f) for f in learned_features(
            channel, subject, body, destination, sender)
         if f in weights),
        reverse=True)
    score = sum(w for w, _ in contribs)
    top = [f"{f}:{w:+.1f}" for w, f in contribs[:5] if w > 0]
    return score, top
