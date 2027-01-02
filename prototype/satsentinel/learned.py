"""Learned scorer (v9.19, two-band calibration v9.20): Bernoulli
naive Bayes over word + word-pair presence. v9.20 model trained
on burned synthetic sets b-p + cross-style q + cross-style dev
(720, x5 weight), 11,400/class, .example only. See evaluation.py
FROZEN_CONFIG twoband entries for diagnosis/LOSO/band policy.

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
plus a has-destination flag.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

from .canonicalize import canonical_text

LEARNED_THRESHOLD = 3.0
# v9.20 two-band global calibration (Antigravity/Grok/Da Vinci-Claude
# matched structure): high band lifts to warn; overlap band needs
# secondary corroboration to warn, else watch; low band demotes a
# rule-only warn to watch. Freeze requires high confidence: a
# rule freeze below LEARNED_FREEZE_MIN without a hard-danger family
# (seed/secret/code/...) caps to warn (owner decides). One global
# band set (no per-style calibrator: unseen style has none).
# Values chosen on cross-style dev only, frozen before fresh holdout.
LEARNED_LOW = 3.0
LEARNED_HIGH = 15.0
LEARNED_FREEZE_MIN = 12.0
LEARNED_ALPHA = 0.1
LEARNED_TRAIN_SETS = "burned b-p + cross-style q + dev-abcd x5 (synthetic)"
_MODEL_PATH = Path(__file__).with_name("learned_model.json.gz")


def learned_features(channel: str, subject: str, body: str,
                     destination: str = "") -> set[str]:
    text = canonical_text(f"{channel} {subject} {body}")
    text = re.sub(r"https?://\S+", " urltoken ", text)
    text = re.sub(r"\S+@\S+", " emailtoken ", text)
    text = re.sub(r"\d+", " numtoken ", text)
    words = re.findall(r"[a-z][a-z'-]*", text)
    feats = set(words)
    feats.update(f"{a} {b}" for a, b in zip(words, words[1:]))
    if destination:
        feats.add("hasdestination")
    return feats


@lru_cache(maxsize=1)
def _weights() -> dict[str, float]:
    with gzip.open(_MODEL_PATH, "rt", encoding="utf-8") as fh:
        return json.load(fh)["weights"]


def model_checksum() -> str:
    return hashlib.sha256(_MODEL_PATH.read_bytes()).hexdigest()


def learned_score(channel: str, subject: str, body: str,
                  destination: str = "") -> tuple[float, list[str]]:
    """Return (log-odds score, top contributing features)."""
    weights = _weights()
    contribs = sorted(
        ((weights[f], f) for f in learned_features(
            channel, subject, body, destination) if f in weights),
        reverse=True)
    score = sum(w for w, _ in contribs)
    top = [f"{f}:{w:+.1f}" for w, f in contribs[:5] if w > 0]
    return score, top
