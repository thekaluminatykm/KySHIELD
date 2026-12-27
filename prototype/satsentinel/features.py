"""Ky SHIELD v3.9 feature layer — synthetic prototype only.

Four additions, all keyless by construction (agents never hold keys/seeds):
1. UNSEND brake + intent-bound signing check — compare what the user meant
   to approve against what a proposed transaction would actually do, and
   hold (brake) or freeze on mismatch. Honest limit: a confirmed Bitcoin
   transaction cannot be undone; the brake works pre-signing, and an
   RBF conflict-cancel only works pre-confirmation on RBF-signaled inputs.
2. Mirage / honeypot decoy — human-opt-in decoy session that wastes a
   high-confidence scammer's time and harvests indicators they volunteer.
   No money, no keys, no hacking back.
3. Ghost Trace — salted behavioral fingerprint (timing/structure, no PII)
   so a repeat attacker is recognized across new wallets/handles/voices.
4. Sign-the-ask — a trusted contact's one-time signed payment request binds
   amount + exact address + expiry, so a deepfake voice alone cannot move
   money. Production: identity key enrolled in person, shield verifies with
   the public key only. This prototype uses a synthetic HMAC stand-in with
   demo-only material to model the binding; it is NOT real cryptography
   for production and holds no real keys.

All data here is synthetic demo data. Nothing touches real funds.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field

VERSION = "3.9"

# ---------------------------------------------------------------- UNSEND ---

@dataclass(frozen=True)
class Intent:
    """What the user believes they are approving, in plain terms."""
    purpose: str            # e.g. "pay landlord invoice 144"
    destination: str        # exact address/account the user intends
    amount_sats: int
    max_fee_sats: int = 5_000
    allow_future_spend: bool = False  # approvals/allowances granting later moves


@dataclass(frozen=True)
class ProposedTx:
    """What the unsigned transaction/approval would actually do."""
    destination: str
    amount_sats: int
    fee_sats: int = 500
    extra_outputs: tuple[tuple[str, int], ...] = ()  # (destination, sats)
    grants_future_spend: bool = False
    rbf_signaled: bool = True
    confirmed: bool = False


@dataclass
class UnsendVerdict:
    action: str             # release | brake | freeze
    mismatches: list[str] = field(default_factory=list)
    summary: str = ""
    undo_note: str = ""


def unsend_check(intent: Intent, tx: ProposedTx) -> UnsendVerdict:
    """Intent-bound signing check + UNSEND brake (synthetic prototype)."""
    mismatches: list[str] = []
    if tx.destination != intent.destination:
        mismatches.append(
            f"destination swap: you meant {intent.destination}, "
            f"this pays {tx.destination}")
    if tx.amount_sats != intent.amount_sats:
        mismatches.append(
            f"amount mismatch: you meant {intent.amount_sats} sats, "
            f"this sends {tx.amount_sats} sats")
    if tx.fee_sats > intent.max_fee_sats:
        mismatches.append(
            f"abnormal fee: {tx.fee_sats} sats over your {intent.max_fee_sats} cap")
    for dest, sats in tx.extra_outputs:
        mismatches.append(f"hidden extra output: {sats} sats to {dest}")
    if tx.grants_future_spend and not intent.allow_future_spend:
        mismatches.append(
            "grants future spend (approval/allowance) you never asked for — "
            "funds could be moved again later without asking")

    summary = (f"Intent: {intent.purpose} — {intent.amount_sats} sats to "
               f"{intent.destination}. Actual: {tx.amount_sats} sats to "
               f"{tx.destination}, fee {tx.fee_sats} sats"
               + (f", plus {len(tx.extra_outputs)} extra output(s)"
                  if tx.extra_outputs else "") + ".")
    if tx.confirmed:
        undo = ("Already confirmed: Bitcoin cannot be unsent. UNSEND is a "
                "pre-signing brake, not a reversal.")
    elif tx.rbf_signaled:
        undo = ("Pre-confirmation and RBF-signaled: a conflicting spend back "
                "to yourself at a higher fee can still cancel it. The brake "
                "holds signing so you never need that rescue.")
    else:
        undo = ("Not RBF-signaled: once broadcast it likely cannot be "
                "cancelled, so the brake matters before signing.")
    if not mismatches:
        return UnsendVerdict("release", [], summary + " Match — safe to sign.",
                             undo)
    hard = any(k in m for m in mismatches
               for k in ("destination swap", "hidden extra", "future spend"))
    return UnsendVerdict("freeze" if hard else "brake", mismatches,
                         summary + " MISMATCH — do not sign.", undo)

# ---------------------------------------------------------------- Mirage ---

@dataclass
class MiragePlan:
    engaged: bool
    reason: str
    decoy_persona: str = ""
    canary_artifacts: list[str] = field(default_factory=list)
    guardrails: list[str] = field(default_factory=list)
    harvest_targets: list[str] = field(default_factory=list)


MIRAGE_GUARDRAILS = [
    "Human opt-in every time; never engage automatically (false positive "
    "could stall a real bank or relative).",
    "No money, no keys, not even a bait seed; decoy wallet is watch-only.",
    "No hacking back: only talk and record what the attacker volunteers.",
    "Decoy is sandboxed: no tools, no real user data, attacker text is "
    "hostile input (prompt-injection surface stays empty).",
    "No single-report blacklisting: corroborate before warning others — "
    "scammers quote innocent addresses to poison lists.",
]


def mirage_plan(confidence: float, human_opt_in: bool,
                session_tag: str = "synthetic") -> MiragePlan:
    """Honeypot decoy (Mirage/Tar Pit) session plan. Synthetic only."""
    if not human_opt_in:
        return MiragePlan(False, "No human opt-in — Mirage never auto-engages.",
                          guardrails=list(MIRAGE_GUARDRAILS))
    if confidence < 0.80:
        return MiragePlan(False,
                          f"Confidence {confidence:.2f} below 0.80 — block and "
                          "watch instead of decoying a maybe-legit contact.",
                          guardrails=list(MIRAGE_GUARDRAILS))
    canary = [
        f"watch-only decoy address canary-{session_tag}@decoy.example",
        f"canary QR payload https://canary-{session_tag}.example/claim",
        f"watermarked fake invoice INV-{session_tag} (no real funds)",
    ]
    return MiragePlan(
        engaged=True,
        reason="High-confidence scammer + human opt-in: decoy takes over, "
               "burns attacker time, harvests the next disguise.",
        decoy_persona="Slow, confused, cooperative synthetic victim: "
                      "'It says error — do you have another address?'",
        canary_artifacts=canary,
        guardrails=list(MIRAGE_GUARDRAILS),
        harvest_targets=["payout addresses", "backup domains",
                         "supervisor handles", "scripts and QR codes",
                         "cash-out route when canary is reused"],
    )


_INDICATOR_RE = re.compile(
    r"[\w.+-]+@[\w-]+\.example|https?://[\w.-]+\.example\S*|"
    r"\b(?:bc1|tb1)[a-z0-9]{8,}\b", re.I)


def mirage_harvest(transcript: list[str]) -> list[str]:
    """Pull synthetic indicators an attacker volunteered to the decoy."""
    found: list[str] = []
    for line in transcript:
        for hit in _INDICATOR_RE.findall(line):
            if hit not in found:
                found.append(hit)
    return found

# ------------------------------------------------------------ Ghost Trace ---

@dataclass
class GhostTrace:
    fingerprint: str        # salted hash, non-reversible, no PII
    features: dict[str, float]


def _structure_features(messages: list[str],
                        gaps_seconds: list[float]) -> dict[str, float]:
    text = " ".join(messages)
    words = text.split() or [""]
    urgency = sum(text.lower().count(w) for w in
                  ("now", "urgent", "immediately", "hurry", "final", "today"))
    return {
        "msg_count": float(len(messages)),
        "avg_words": sum(len(m.split()) for m in messages) / max(len(messages), 1),
        "avg_gap": (sum(gaps_seconds) / len(gaps_seconds)) if gaps_seconds else 0.0,
        "urgency_per_msg": urgency / max(len(messages), 1),
        "punct_rate": sum(c in "!?." for c in text) / max(len(words), 1),
        "question_rate": text.count("?") / max(len(messages), 1),
    }


def ghost_trace(messages: list[str], gaps_seconds: list[float],
                salt: str = "ky-shield-synthetic-salt") -> GhostTrace:
    """Behavioral fingerprint: rhythm/structure only, never identity/PII."""
    feats = _structure_features(messages, gaps_seconds)
    canonical = "|".join(f"{k}={round(v, 2)}" for k, v in sorted(feats.items()))
    fp = hashlib.sha256(f"{salt}:{canonical}".encode()).hexdigest()[:24]
    return GhostTrace(fingerprint=f"ghost-{fp}", features=feats)


def ghost_similarity(a: GhostTrace, b: GhostTrace) -> float:
    """0..1 similarity of behavioral shape across disguises (synthetic)."""
    keys = sorted(set(a.features) | set(b.features))
    if not keys:
        return 0.0
    dist = 0.0
    for k in keys:
        x, y = a.features.get(k, 0.0), b.features.get(k, 0.0)
        dist += abs(x - y) / (abs(x) + abs(y) + 1.0)
    return max(0.0, 1.0 - dist / len(keys))

# ------------------------------------------------------------ Sign-the-ask ---

@dataclass(frozen=True)
class SignedAsk:
    contact: str            # enrolled trusted contact label (synthetic)
    amount_sats: int
    address: str            # exact destination bound into the ask
    expires_at: str         # ISO timestamp
    nonce: str
    signature: str          # synthetic HMAC stand-in, demo material only


def _ask_canonical(contact: str, amount_sats: int, address: str,
                   expires_at: str, nonce: str) -> bytes:
    return f"{contact}|{amount_sats}|{address}|{expires_at}|{nonce}".encode()


def sign_ask(contact: str, amount_sats: int, address: str, expires_at: str,
             nonce: str, demo_signing_material: str) -> SignedAsk:
    """Model a contact signing a one-time ask. SYNTHETIC stand-in only:
    production uses the contact's enrolled identity key; Ky SHIELD holds
    only the public key and never either party's private keys."""
    sig = hmac.new(demo_signing_material.encode(),
                   _ask_canonical(contact, amount_sats, address,
                                  expires_at, nonce),
                   hashlib.sha256).hexdigest()
    return SignedAsk(contact, amount_sats, address, expires_at, nonce, sig)


@dataclass
class AskVerdict:
    action: str             # release | freeze
    reasons: list[str] = field(default_factory=list)


def verify_ask(ask: SignedAsk, *, amount_sats: int, address: str, now: str,
               demo_verification_material: str,
               seen_nonces: set[str] | None = None) -> AskVerdict:
    """Wallet refuses to sign unless the payment matches the signed ask.
    A deepfake voice gets no vote; only the enrolled device's ask counts."""
    reasons: list[str] = []
    expected = hmac.new(demo_verification_material.encode(),
                        _ask_canonical(ask.contact, ask.amount_sats,
                                       ask.address, ask.expires_at,
                                       ask.nonce),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, ask.signature):
        reasons.append("signature invalid — not from the enrolled contact")
    if amount_sats != ask.amount_sats:
        reasons.append(f"amount {amount_sats} != signed ask {ask.amount_sats}")
    if address != ask.address:
        reasons.append("address swapped — does not match the signed ask")
    if now > ask.expires_at:
        reasons.append("signed ask expired")
    if seen_nonces is not None and ask.nonce in seen_nonces:
        reasons.append("nonce replay — one-time ask already used")
    if reasons:
        return AskVerdict("freeze", reasons)
    return AskVerdict("release",
                      ["matches signed ask from enrolled contact; "
                       "voice alone was never trusted"])
