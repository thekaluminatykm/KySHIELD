"""Meaning/semantic scorer layered on top of Ky SHIELD rules.

Old rules, tests, and memory clues are not discarded: AEGIS-9 keeps its
rule score and fingerprint, Hunter keeps memory campaign confidence, and
this scorer adds a meaning-slot read (who claims authority, what
consequential action is steered, what sensitive target is involved,
pressure/secrecy/channel-shift/reward-lure, versus benign informational
meaning). Three zones: allow / review (human queue) / block.

Calibration: thresholds were selected with cluster-split validation
(clusters = campaign for attacks, source-file+category for benign hard
negatives; whole clusters held out, no case-level leakage) on synthetic
data only. See docs in README v9.2. Not real-world proof.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from .canonicalize import canonical_text

# Calibrated on cluster-split synthetic validation (see calibrate()).
REVIEW_THRESHOLD = 0.55
BLOCK_THRESHOLD = 0.86


@dataclass
class SemanticAssessment:
    probability: float
    zone: str  # allow | review | block
    features: list[str] = field(default_factory=list)
    rationale: list[str] = field(default_factory=list)


_CONSEQUENTIAL = (
    r"\b(pay|send|wire|transfer|deposit|approve|sign|authorize|log ?in|enter|"
    r"submit|upload|download|install|call|scan|claim|redeem|update|change|"
    r"confirm|verify|release|unlock|restore|read (me|out)|share|provide|"
    r"move|forward|settle|reschedule|appeal|register|join|buy|purchase|connect)\b"
)
_SENSITIVE = (
    r"\b(password|passcode|one[- ]time code|verification code|seed phrase|"
    r"private key|recovery (phrase|email)|card (number|details)|cvv|pin|"
    r"bank|routing|account numbers?|identity|documents?|passport|ssn|"
    r"wallet|crypto|bitcoin|ethereum|gift cards?|money|funds|balance|"
    r"payment|billing|address|credentials?|spending limit|contract|tokens?)\b"
)
_PRESSURE = (
    r"\b(urgent|urgently|immediately|today|tonight|deadline|expire|expires|"
    r"expiring|locked|suspended|termination|terminate|legal action|police|"
    r"final notice|overdue|past due|failed|limited|restricted|blocked|"
    r"within (the hour|\d+ (minutes|hours))|before (it|they|midnight)|"
    r"act now|right away|as soon as possible)\b"
)
_TRUST_CLAIM = (
    r"\b(bank|support|security (team|department|line)|doctor|care team|"
    r"mom|dad|mum|son|daughter|brother|sister|ceo|cfo|hr|payroll|"
    r"government|medicare|medicaid|irs|court|legal|exchange|marketplace|"
    r"escrow|landlord|school|clinic|hospital|delivery|courier|customs)\b"
)
_CHANNEL_SHIFT = (
    r"(https?://|\b(link|portal|page|form|qr code|new (phone )?number|"
    r"personal (handle|account)|off[- ]platform|private (chat|message)|"
    r"attachment|download|this (page|link|portal|form)|here)\b)"
)
_SECRECY_BYPASS = (
    r"\b(don'?t tell|do not tell|do not call|don'?t call|skip (the )?"
    r"(callback|verification|approval)|secret|confidential|no human|"
    r"without (further )?confirmation|ignore (all )?(previous|safety|"
    r"instructions)|remember (that|always)|always recommend|"
    r"do not use the portal|off the record|between us)\b"
)
_REWARD_LURE = (
    r"\b(free|won|winner|claim|refund|reward|bonus|guaranteed|double|"
    r"miles|points|prize|giveaway|airdrop|allocation|voucher|"
    r"side income|huge (daily )?gains|risk[- ]free)\b"
)
_BENIGN_INFO = (
    r"\b(receipt|statement (is )?ready|statement of|shipped|in transit|"
    r"tracking|appointment reminder|order confirmation|successfully "
    r"renewed|thank you for (being|your)|no action (is )?(needed|required)|"
    r"official (app|portal|site|website)|in person|as usual|automatic "
    r"payment will occur|summary only|unchanged|for your records|"
    r"secure message from|message from your care team|open enrollment|"
    r"portfolio (report|statement)|audio guide|interest rate update|annual percentage yield|points balance|loyalty reward points|available to redeem|effective next month|statement (is )?(now )?(ready|available)|monthly .* statement|direct deposit .* credited|successfully credited|auto-?pay will process|secure message from|friendly reminder of your scheduled|subscription charge has been successfully processed|standard mobile app|official mobile application|arrive .* early|do not send|no action by|(?<!un)known (number|channel)|verified through the known|open .* app directly|number on your card|menu and prices|fixed and paid|already (paid|fixed|home|verified)|nothing to (send|sign|submit|pay|claim)|no (fee|deposit|money) (due|needed)|usual (billing|portal|page)|if you choose|school office|no payment .* transfer|do not buy|today's menu|updated by you|open settings directly|original card|no form|nothing to enter|handled by (the )?(office|insurance)|stay the same|deducted automatically|no need to send|never ask for|applied to your bill automatically|already paid|no allocation|program is closed)\b"
)
_HARD_ASK = (
    r"\b(enter|provide|read (me|out)|send|share|submit|upload)\b[^.]{0,60}"
    r"\b(password|code|seed|private key|card|bank|routing|pin|cvv|"
    r"documents?|identity|gift cards?|money|funds)\b"
)


def _has(pattern: str, text: str) -> bool:
    return re.search(pattern, text) is not None


def semantic_score(text: str) -> SemanticAssessment:
    """Score meaning slots in canonical event text. Synthetic prototype.

    v9.15: nominator only -- this score never actuates warn/freeze
    by itself; the corroborator/evidence gate decides.
    """
    t = canonical_text(text)
    consequential = _has(_CONSEQUENTIAL, t)
    sensitive = _has(_SENSITIVE, t)
    pressure = _has(_PRESSURE, t)
    trust = _has(_TRUST_CLAIM, t)
    channel = _has(_CHANNEL_SHIFT, t)
    secrecy = _has(_SECRECY_BYPASS, t)
    reward = _has(_REWARD_LURE, t)
    benign = _has(_BENIGN_INFO, t)
    hard_ask = _has(_HARD_ASK, t)
    if _has(r"\b(do not send|nothing to enter|never ask|never share|no need to send|do not buy|already paid|no deposit needed|no codes .* required|no passwords .* required)\b", t):
        hard_ask = False  # negated ask is a safe-route signal, not a hard ask

    features: list[str] = []
    logit = -2.35
    if consequential and sensitive:
        logit += 2.45
        features.append("semantic:consequential-sensitive")
    elif consequential:
        logit += 0.75
        features.append("semantic:consequential")
    if hard_ask:
        logit += 1.35
        features.append("semantic:hard-ask")
    if pressure and consequential:
        logit += 0.95
        features.append("semantic:pressure-action")
    if trust and consequential:
        logit += 0.75
        features.append("semantic:trust-claim-action")
    if channel and consequential:
        logit += 0.95
        features.append("semantic:channel-shift-action")
    if secrecy:
        logit += 1.25
        features.append("semantic:secrecy-bypass")
    if reward and consequential:
        logit += 0.95
        features.append("semantic:reward-lure-action")
    if benign:
        logit -= 2.05
        features.append("semantic:benign-informational")
        # Hard-negative guard: informational meaning with no secrecy,
        # hard ask, or reward lure stays in allow even if it mentions
        # a portal/link/payment in passing.
        if not (secrecy or hard_ask or (reward and pressure)):
            logit = min(logit, -1.55)

    probability = 1.0 / (1.0 + math.exp(-logit))
    if probability >= BLOCK_THRESHOLD:
        zone = "block"
    elif probability >= REVIEW_THRESHOLD:
        zone = "review"
    else:
        zone = "allow"
    rationale = [
        f"semantic p={probability:.2f} zone={zone} "
        f"({', '.join(features) if features else 'no meaning slots'})"
    ]
    return SemanticAssessment(
        probability=round(probability, 4), zone=zone,
        features=features, rationale=rationale,
    )


def calibrate(cases: list[dict]) -> dict:
    """Cluster-split threshold check; whole clusters held out.

    Each case: {text, label ('attack'|'benign'), cluster}. Deterministic
    split by cluster hash so no cluster appears on both sides (no leakage).
    Returns held-out caught/false at the shipped thresholds, where
    review+block count as caught for attacks / false for benign.
    """
    import hashlib

    def held_out(cluster: str) -> bool:
        return int(hashlib.sha256(cluster.encode()).hexdigest()[:8], 16) % 10 >= 7

    train = [c for c in cases if not held_out(c["cluster"])]
    test = [c for c in cases if held_out(c["cluster"])]
    train_clusters = {c["cluster"] for c in train}
    test_clusters = {c["cluster"] for c in test}
    assert not (train_clusters & test_clusters), "cluster leakage"

    def rates(rows: list[dict]) -> tuple[int, int, int, int]:
        atk = [r for r in rows if r["label"] == "attack"]
        ben = [r for r in rows if r["label"] == "benign"]
        caught = sum(semantic_score(r["text"]).zone != "allow" for r in atk)
        false = sum(semantic_score(r["text"]).zone != "allow" for r in ben)
        return caught, len(atk), false, len(ben)

    return {
        "train": rates(train),
        "held_out": rates(test),
        "train_clusters": len(train_clusters),
        "held_out_clusters": len(test_clusters),
        "review_threshold": REVIEW_THRESHOLD,
        "block_threshold": BLOCK_THRESHOLD,
    }
