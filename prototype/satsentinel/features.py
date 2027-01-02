"""Ky SHIELD v4.9 feature layer (v3.9-v4.2 features + v4.9 round-4
additions) — synthetic prototype only.

v4.9 (2026-12-29) adds bounded UNSEND rollback receipt, clean-room
replay, one-way ratchet memory, exact-bound approval, would-you-have-
stopped replay, indistinguishable duress, rotating false floor, evil
twins, bypass/orphan reconciliation, proof-of-continuity drift decay,
counterfactual rehearsal, signed retraction ledger, and silence
baseline — adversarially tested. Internal synthetic tests only; strict
tally stays 431/431 non-simulated, 0 false alarms, NOT inflated.
No new external wave in this version; tally unchanged.

v4.2 (2026-12-27) adds tactic memory, bypass alarm, calm-state
expiry/split, Story Ledger, adaptive trust decay, dead-man context
switch / forensic replay, story-blind Hold Gate review, forecast,
passive duress signals, memory-write signing/quarantine, and
session-bound canary attribution — each adversarially tested
(poisoning, replay, expiry, bypass, false positive, contradiction
evasion, trust rebuild, story leakage, forecast manipulation).
Internal synthetic tests only — the strict red-team tally stays
335/335 non-simulated and is NOT inflated by these checks.

v4.1 (2026-12-27) internal adversarial check of every v3.9/v4.0 feature
found and patched real holes: sign-the-ask nonce replay (nonce was never
consumed) and delimiter-collision signature transplant, NaN/invalid-input
bypasses of slow loosening / Mirage / Hold Gate, negative/zero-amount
releases, single-item self-corroboration poisoning the campaign graph,
empty-tag canary false trips, callback passing on a boolean alone, and
paraphrased danger actions passing rehearsal scoring. It also adds
forbidden-combination, visible-memory clear-guard, trusted-contact
recovery, and bound one-use approval/handoff checks. Internal synthetic
tests only — the strict red-team tally stays 335/335 non-simulated and
is NOT inflated by these checks.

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
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

VERSION = "9.19"

# ------------------------------------------------------------ validation ---
# Adversarial rule for the whole layer: invalid input fails closed.
# NaN, bool-as-int, negative amounts, empty identifiers, and unparseable
# timestamps must never compare their way into a release.

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")


def _is_int(value) -> bool:
    return type(value) is int  # bool is not an amount


def _is_finite_number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _valid_slug(value) -> bool:
    return isinstance(value, str) and bool(_SLUG_RE.match(value))


def _parse_time(value) -> datetime | None:
    """Parse an ISO timestamp; return None (fail closed) if unparseable."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _canonical(parts) -> bytes:
    """Unambiguous canonical encoding (JSON list) — no delimiter
    collisions where one field split can impersonate another."""
    return json.dumps(parts, separators=(",", ":"), ensure_ascii=True).encode()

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
    binding: str = ""       # hash of exact intent+tx checked; see below


def unsend_binding(intent: Intent, tx: ProposedTx) -> str:
    """Fingerprint of the exact facts checked. A release verdict is only
    valid for these facts — if destination/amount/fee/outputs change
    after the check, the binding changes and the check must re-run
    (approval reuse after facts change is a freeze, not a release)."""
    return hashlib.sha256(_canonical([
        intent.purpose, intent.destination, intent.amount_sats,
        intent.max_fee_sats, intent.allow_future_spend,
        tx.destination, tx.amount_sats, tx.fee_sats,
        [list(o) for o in tx.extra_outputs], tx.grants_future_spend,
        tx.rbf_signaled, tx.confirmed])).hexdigest()


def unsend_check(intent: Intent, tx: ProposedTx) -> UnsendVerdict:
    """Intent-bound signing check + UNSEND brake (synthetic prototype)."""
    mismatches: list[str] = []
    if not _is_int(intent.amount_sats) or intent.amount_sats <= 0:
        mismatches.append("invalid intent amount — zero/negative/non-integer "
                          "signing is blind-sign territory, never released")
    if not _is_int(tx.amount_sats) or tx.amount_sats <= 0:
        mismatches.append("invalid transaction amount — zero/negative/"
                          "non-integer amounts never release")
    if not _is_int(tx.fee_sats) or tx.fee_sats < 0:
        mismatches.append("invalid fee — negative/non-integer fee hides "
                          "the true cost")
    if not _is_int(intent.max_fee_sats) or intent.max_fee_sats < 0:
        mismatches.append("invalid fee cap")
    if not isinstance(intent.destination, str) or not intent.destination.strip():
        mismatches.append("empty intent destination")
    if not isinstance(tx.destination, str) or not tx.destination.strip():
        mismatches.append("empty transaction destination")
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
        if not _is_int(sats) or sats <= 0:
            mismatches.append(f"hidden extra output with invalid amount "
                              f"{sats!r} to {dest}")
        else:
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
    binding = unsend_binding(intent, tx)
    if not mismatches and tx.confirmed:
        return UnsendVerdict("brake", ["already confirmed — nothing left "
                             "to sign; do not re-sign or re-send"],
                             summary + " Already confirmed.", undo, binding)
    if not mismatches:
        return UnsendVerdict("release", [], summary + " Match — safe to sign.",
                             undo, binding)
    hard = any(k in m for m in mismatches
               for k in ("destination swap", "hidden extra", "future spend",
                         "invalid", "empty"))
    return UnsendVerdict("freeze" if hard else "brake", mismatches,
                         summary + " MISMATCH — do not sign.", undo, binding)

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
    if human_opt_in is not True:  # "false"/1/truthy strings do not opt in
        return MiragePlan(False, "No human opt-in — Mirage never auto-engages.",
                          guardrails=list(MIRAGE_GUARDRAILS))
    if not _is_finite_number(confidence) or not 0.0 <= confidence <= 1.0:
        return MiragePlan(False, "Invalid confidence — Mirage fails closed.",
                          guardrails=list(MIRAGE_GUARDRAILS))
    if not _valid_slug(session_tag):
        return MiragePlan(False, "Invalid session tag — canary artifacts "
                          "must stay synthetic .example labels.",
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
    """Pull synthetic indicators an attacker volunteered to the decoy.
    Own canary/decoy artifacts are excluded (no self-poisoning loop) and
    hits are de-duplicated case-insensitively. Harvested indicators are
    UNVERIFIED — an attacker can quote an innocent address; corroborate
    (campaign graph, distinct sources) before warning anyone."""
    found: list[str] = []
    seen: set[str] = set()
    for line in transcript:
        if not isinstance(line, str):
            continue
        for hit in _INDICATOR_RE.findall(line):
            hit = hit.rstrip(").,;:!?\"'")
            low = hit.lower()
            if "decoy.example" in low or "canary-" in low:
                continue
            if low not in seen:
                seen.add(low)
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
    """Behavioral fingerprint: rhythm/structure only, never identity/PII.
    Invalid/negative/NaN gaps and non-string messages are dropped, not
    averaged in. Honest limit: an attacker who deliberately changes
    rhythm, length, and urgency wording can evade shape matching — Ghost
    Trace is one corroborating signal, never proof of identity."""
    messages = [m for m in messages if isinstance(m, str)]
    gaps_seconds = [g for g in gaps_seconds
                    if _is_finite_number(g) and g >= 0]
    feats = _structure_features(messages, gaps_seconds)
    canonical = "|".join(f"{k}={round(v, 2)}" for k, v in sorted(feats.items()))
    fp = hashlib.sha256(f"{salt}:{canonical}".encode()).hexdigest()[:24]
    return GhostTrace(fingerprint=f"ghost-{fp}", features=feats)


def ghost_similarity(a: GhostTrace, b: GhostTrace) -> float:
    """0..1 similarity of behavioral shape across disguises (synthetic).
    Samples under 3 messages are capped below any linking threshold —
    two empty/short samples are not the same attacker."""
    keys = sorted(set(a.features) | set(b.features))
    if not keys:
        return 0.0
    dist = 0.0
    for k in keys:
        x, y = a.features.get(k, 0.0), b.features.get(k, 0.0)
        if not (_is_finite_number(x) and _is_finite_number(y)):
            return 0.0
        dist += abs(x - y) / (abs(x) + abs(y) + 1.0)
    sim = max(0.0, 1.0 - dist / len(keys))
    if min(a.features.get("msg_count", 0), b.features.get("msg_count", 0)) < 3:
        sim = min(sim, 0.49)
    return sim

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
    # JSON-list encoding: a "|" inside one field cannot shift the field
    # split and transplant a signature onto a different amount/address.
    return _canonical(["ky-shield-signed-ask-v1", contact, amount_sats,
                       address, expires_at, nonce])


def sign_ask(contact: str, amount_sats: int, address: str, expires_at: str,
             nonce: str, demo_signing_material: str) -> SignedAsk:
    """Model a contact signing a one-time ask. SYNTHETIC stand-in only:
    production uses the contact's enrolled identity key; Ky SHIELD holds
    only the public key and never either party's private keys."""
    if not _is_int(amount_sats) or amount_sats <= 0:
        raise ValueError("signed ask amount must be a positive integer")
    if not all(isinstance(s, str) and s.strip()
               for s in (contact, address, nonce)):
        raise ValueError("signed ask contact/address/nonce must be non-empty")
    if len(nonce) < 4:
        raise ValueError("signed ask nonce too short")
    if _parse_time(expires_at) is None:
        raise ValueError("signed ask expiry must be an ISO timestamp")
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
               expected_contact: str | None = None,
               seen_nonces: set[str] | None = None) -> AskVerdict:
    """Wallet refuses to sign unless the payment matches the signed ask.
    A deepfake voice gets no vote; only the enrolled device's ask counts.

    Fail-closed requirements (v4.1): the caller must name the contact it
    believes it is paying (another contact's ask must not impersonate
    them) and must supply the persistent nonce store; on release the
    nonce is CONSUMED into that store, so the same ask cannot replay.
    If signing then fails, the ask is burned — request a fresh one."""
    reasons: list[str] = []
    expected = hmac.new(demo_verification_material.encode(),
                        _ask_canonical(ask.contact, ask.amount_sats,
                                       ask.address, ask.expires_at,
                                       ask.nonce),
                        hashlib.sha256).hexdigest()
    if not isinstance(ask.signature, str) or not hmac.compare_digest(
            expected, ask.signature):
        reasons.append("signature invalid — not from the enrolled contact")
    if not expected_contact:
        reasons.append("expected contact not specified — refusing to guess "
                       "who this ask impersonates")
    elif ask.contact != expected_contact:
        reasons.append("ask is from a different contact than the one claimed")
    if not _is_int(amount_sats) or amount_sats <= 0 or \
            not _is_int(ask.amount_sats) or ask.amount_sats <= 0:
        reasons.append("invalid amount — signed asks are positive integers")
    elif amount_sats != ask.amount_sats:
        reasons.append(f"amount {amount_sats} != signed ask {ask.amount_sats}")
    if address != ask.address or not isinstance(address, str) \
            or not address.strip():
        reasons.append("address swapped — does not match the signed ask")
    now_dt, exp_dt = _parse_time(now), _parse_time(ask.expires_at)
    if now_dt is None or exp_dt is None:
        reasons.append("unparseable timestamp — expiry cannot be proven")
    elif now_dt > exp_dt:
        reasons.append("signed ask expired")
    elif exp_dt - now_dt > timedelta(days=7):
        reasons.append("signed ask expiry too far out — one-time asks "
                       "live hours, not weeks")
    if seen_nonces is None:
        reasons.append("nonce store required — one-time use cannot be "
                       "proven without it")
    elif ask.nonce in seen_nonces:
        reasons.append("nonce replay — one-time ask already used")
    if reasons:
        return AskVerdict("freeze", reasons)
    seen_nonces.add(ask.nonce)  # consume: this ask can never release twice
    return AskVerdict("release",
                      ["matches signed ask from enrolled contact; "
                       "voice alone was never trusted; nonce consumed"])

# ------------------------------------------------------- v4.0 feature layer ---
# Eight more keyless additions (synthetic prototype only):
# 5. Calm-state rules + slow loosening — limits set while calm; tightening
#    is instant, loosening waits out a delay + calm re-confirmation, so a
#    panicked/coached user cannot raise their own guardrails mid-scam.
# 6. Duress PIN / signature — a second credential that opens a decoy view
#    and silently alerts, never revealing it was used.
# 7. Evidence expiry + campaign graph — indicators age out on a TTL so
#    stale/poisoned evidence cannot blacklist forever; active evidence
#    links campaigns that share indicators.
# 8. Aftershock recovery — prioritized post-incident playbook (freeze,
#    revoke, rotate, evidence, report, watch for the repeat).
# 9. Hold Gate — risk-scaled signing hold: bigger/riskier/newer = longer
#    cooling-off before release; critical risk freezes for manual review.
# 10. Tracer dust / canary tripwire — watch-only canary artifacts; any
#     reuse/spend/contact trips an alert and links the campaign.
# 11. Callback test — identity is proven by calling the KNOWN number back,
#     never the inbound number/channel that asked for money.
# 12. Rehearsal sandbox — synthetic drills (fake support / deepfake / QR)
#     with scoring, so users practice before a real attacker calls.

# ------------------------------------------------- Calm-state / slow loosen ---

@dataclass(frozen=True)
class CalmRule:
    """Guardrails chosen in a calm state, before any pressure exists."""
    max_amount_sats: int
    allowlist: tuple[str, ...] = ()
    loosen_delay_hours: float = 24.0
    set_in_calm_state: bool = True


@dataclass
class CalmVerdict:
    action: str             # release | hold | loosen_pending | loosen_denied
    reasons: list[str] = field(default_factory=list)
    wait_hours_remaining: float = 0.0


def calm_rule_check(rule: CalmRule, *, amount_sats: int, destination: str,
                    loosen_requested: bool = False,
                    hours_since_loosen_request: float = 0.0,
                    calm_confirmed: bool = False,
                    under_pressure: bool = False) -> CalmVerdict:
    """Enforce calm-state rules. Tightening is instant; loosening is slow.

    A scammer's whole play is urgency — so any request to raise limits or
    add a destination while under pressure is denied outright, and even a
    calm loosening request must age past the delay and be re-confirmed in
    a calm state before it takes effect."""
    reasons: list[str] = []
    if rule.set_in_calm_state is not True:
        return CalmVerdict("hold", ["rule was not set in a calm state — "
                           "untrusted guardrails; re-set them while calm"])
    if not _is_int(amount_sats) or amount_sats <= 0 or \
            not _is_int(rule.max_amount_sats) or rule.max_amount_sats <= 0:
        return CalmVerdict("hold", ["invalid amount/cap — calm rules "
                           "fail closed on zero/negative/non-integer"])
    if not isinstance(destination, str) or not destination.strip():
        return CalmVerdict("hold", ["empty destination"])
    within = amount_sats <= rule.max_amount_sats and (
        not rule.allowlist or destination in rule.allowlist)
    if within and not loosen_requested:
        return CalmVerdict("release", ["inside calm-state limits"])
    if amount_sats > rule.max_amount_sats:
        reasons.append(f"{amount_sats} sats over calm-state cap "
                       f"{rule.max_amount_sats}")
    if rule.allowlist and destination not in rule.allowlist:
        reasons.append("destination not on calm-state allowlist")
    if not loosen_requested:
        return CalmVerdict("hold", reasons + ["calm-state rule holds; "
                           "loosening was not requested"])
    if under_pressure:
        return CalmVerdict("loosen_denied", reasons + [
            "loosening denied under pressure — urgency is the attack; "
            "revisit when calm"])
    if not _is_finite_number(rule.loosen_delay_hours) or \
            rule.loosen_delay_hours < 1:
        return CalmVerdict("loosen_denied", reasons + [
            "invalid loosening delay — slow loosening needs a real delay "
            "(>= 1h); zero/NaN delays never loosen"])
    if not _is_finite_number(hours_since_loosen_request) or \
            hours_since_loosen_request < 0:
        return CalmVerdict("loosen_pending", reasons + [
            "invalid elapsed time — delay cannot be proven served"],
            wait_hours_remaining=float(rule.loosen_delay_hours))
    remaining = rule.loosen_delay_hours - hours_since_loosen_request
    if remaining > 0:
        return CalmVerdict("loosen_pending", reasons + [
            f"slow loosening: {remaining:.1f}h of the "
            f"{rule.loosen_delay_hours:.0f}h delay remain"],
            wait_hours_remaining=remaining)
    if calm_confirmed is not True:
        return CalmVerdict("loosen_pending", reasons + [
            "delay served; needs calm-state re-confirmation before loosening"])
    return CalmVerdict("release", reasons + [
        "loosening delay served and calm-confirmed; rule may be loosened"])

# ------------------------------------------------------- Duress PIN/signature ---

@dataclass(frozen=True)
class DuressEnrollment:
    """Salted hashes only — neither PIN nor signature phrase is stored.
    Synthetic prototype: production uses the device secure enclave /
    platform keystore, and Ky SHIELD never holds keys or seeds."""
    salt: str
    normal_hash: str
    duress_hash: str
    decoy_balance_sats: int = 21_000


def _cred_hash(salt: str, credential: str) -> str:
    # Slow KDF, not a bare fast hash: a leaked enrollment must not let an
    # attacker brute-force a short PIN offline at full GPU speed.
    # (Production: device secure enclave / platform keystore.)
    return hashlib.pbkdf2_hmac("sha256", credential.encode(),
                               salt.encode(), 60_000).hex()


def enroll_duress(normal_credential: str, duress_credential: str,
                  salt: str = "ky-shield-synthetic-salt",
                  decoy_balance_sats: int = 21_000) -> DuressEnrollment:
    """Enroll a normal + duress PIN (or signature phrase). They must differ,
    and the duress one should be plausible under coercion."""
    if normal_credential == duress_credential:
        raise ValueError("duress credential must differ from normal")
    if not all(isinstance(c, str) for c in
               (normal_credential, duress_credential)):
        raise ValueError("credentials must be strings")
    if len(normal_credential) < 4 or len(duress_credential) < 4:
        raise ValueError("credentials too short (minimum 4)")
    if not _is_int(decoy_balance_sats) or decoy_balance_sats < 0:
        raise ValueError("decoy balance must be a non-negative integer")
    return DuressEnrollment(salt, _cred_hash(salt, normal_credential),
                            _cred_hash(salt, duress_credential),
                            decoy_balance_sats)


@dataclass
class DuressVerdict:
    action: str             # normal | duress_silent | deny
    shown_balance_sats: int | None = None
    silent_alert: bool = False
    note: str = ""


def check_duress(enrollment: DuressEnrollment, credential: str,
                 real_balance_sats: int,
                 failed_attempts: int = 0) -> DuressVerdict:
    """Duress credential opens a decoy view and silently alerts trusted
    contacts / freezes real signing — outwardly identical to a normal
    unlock, so a coercer learns nothing. After repeated failures the
    normal credential locks out (guessing), but the duress credential
    still opens the decoy — a coerced victim is never locked out of
    their own silent alarm. Honest limit: if a coercer already knows a
    duress mode exists and demands the 'real' PIN, no software can fully
    solve that; the decoy must stay plausible."""
    if not isinstance(credential, str) or not credential:
        return DuressVerdict("deny", None, False, "wrong credential")
    digest = _cred_hash(enrollment.salt, credential)
    if hmac.compare_digest(digest, enrollment.duress_hash):
        return DuressVerdict(
            "duress_silent", enrollment.decoy_balance_sats, True,
            "decoy view shown; silent alert sent; real signing frozen; "
            "nothing on screen reveals duress mode")
    if _is_int(failed_attempts) and failed_attempts >= 5:
        return DuressVerdict("deny", None, False,
                             "locked out after repeated failures")
    if hmac.compare_digest(digest, enrollment.normal_hash):
        shown = real_balance_sats if _is_int(real_balance_sats) \
            and real_balance_sats >= 0 else 0
        return DuressVerdict("normal", shown, False, "normal unlock")
    return DuressVerdict("deny", None, False, "wrong credential")

# ------------------------------------------- Evidence expiry / campaign graph ---

@dataclass(frozen=True)
class EvidenceItem:
    id: str
    campaign_id: str
    indicator: str          # synthetic indicator, e.g. domain/address label
    observed_day: float     # synthetic clock, days
    ttl_days: float = 90.0
    corroborations: int = 1


def evidence_status(item: EvidenceItem, now_day: float) -> str:
    """active | expiring_soon | expired | invalid — stale evidence ages
    out so an old or poisoned indicator cannot blacklist an innocent
    party forever; future-dated or malformed evidence is invalid, never
    'active forever'."""
    if not all(_is_finite_number(v) for v in
               (now_day, item.observed_day, item.ttl_days)) \
            or item.ttl_days <= 0:
        return "invalid"
    age = now_day - item.observed_day
    if age < -1:  # more than a day in the future: planted or broken clock
        return "invalid"
    if age > item.ttl_days:
        return "expired"
    if age > 0.8 * item.ttl_days:
        return "expiring_soon"
    return "active"


def _normalize_indicator(indicator: str) -> str:
    return indicator.strip().lower().rstrip(".") \
        if isinstance(indicator, str) else ""


@dataclass
class CampaignGraph:
    nodes: list[str] = field(default_factory=list)          # campaign ids
    edges: list[tuple[str, str, str]] = field(default_factory=list)
    active_indicators: list[str] = field(default_factory=list)
    expired_count: int = 0
    invalid_count: int = 0
    warnable_indicators: list[str] = field(default_factory=list)


def build_campaign_graph(items: list[EvidenceItem], now_day: float,
                         min_corroborations: int = 2) -> CampaignGraph:
    """Link campaigns sharing ACTIVE indicators. Expired evidence is
    counted and retained for audit but creates no edges and no warnings;
    an indicator is warnable only with enough corroboration, so a single
    planted report cannot poison the graph."""
    graph = CampaignGraph()
    by_indicator: dict[str, list[EvidenceItem]] = {}
    seen_ids: set[str] = set()
    for item in items:
        if item.id in seen_ids:  # same report replayed is not corroboration
            continue
        seen_ids.add(item.id)
        status = evidence_status(item, now_day)
        if status == "expired":
            graph.expired_count += 1
            continue
        indicator = _normalize_indicator(item.indicator)
        if status == "invalid" or not indicator or not item.campaign_id:
            graph.invalid_count += 1
            continue
        by_indicator.setdefault(indicator, []).append(item)
        if item.campaign_id not in graph.nodes:
            graph.nodes.append(item.campaign_id)
    for indicator, group in sorted(by_indicator.items()):
        graph.active_indicators.append(indicator)
        # Warnable needs DISTINCT campaigns, each item counting once —
        # one planted report claiming 999 corroborations, or the same
        # report duplicated, must never blacklist anyone (false
        # corroboration / poisoning).
        distinct_campaigns = {g.campaign_id for g in group}
        if len(distinct_campaigns) >= max(2, min_corroborations):
            graph.warnable_indicators.append(indicator)
        campaigns = sorted({g.campaign_id for g in group})
        for i, a in enumerate(campaigns):
            for b in campaigns[i + 1:]:
                edge = (a, b, indicator)
                if edge not in graph.edges:
                    graph.edges.append(edge)
    graph.nodes.sort()
    return graph

# ------------------------------------------------------ Aftershock recovery ---

@dataclass
class AftershockPlan:
    steps: list[tuple[str, str]] = field(default_factory=list)  # (when, step)
    watch_for_repeat: bool = True
    note: str = ""


def aftershock_plan(*, minutes_since_incident: float = 0.0,
                    funds_moved: bool = False, seed_exposed: bool = False,
                    approval_granted: bool = False,
                    exchange_involved: bool = False) -> AftershockPlan:
    """Post-incident recovery playbook, ordered by the clock that matters.
    Ky SHIELD never asks for the seed/keys during recovery — anyone who
    does is the second wave of the same attack."""
    steps: list[tuple[str, str]] = []
    if funds_moved or exchange_involved:
        steps.append(("now", "Call the bank/exchange on the official "
                      "number/app (never message links); request "
                      "freeze/recall — the window is minutes"))
    if approval_granted:
        steps.append(("now", "Revoke the granted approval/allowance and "
                      "disconnect the site; approvals let a drainer "
                      "return later without asking"))
    if seed_exposed:
        steps.append(("now", "Seed is burned: move remaining funds to a "
                      "fresh wallet generated offline; never type the "
                      "old seed anywhere to 'check' it"))
    steps.append(("first hour", "Revoke unknown sessions/API keys; rotate "
                  "passwords from a clean device; prefer passkey/"
                  "hardware-key 2FA over SMS"))
    steps.append(("first hour", "Preserve evidence: full headers, sender, "
                  "destination, timestamps, tx IDs, recordings — do not "
                  "delete; ANVIL bundles the packet with chain of custody"))
    steps.append(("same day", "Report: institution fraud desk, then "
                  "regulator/law-enforcement route for your jurisdiction "
                  "(LEX issue-spotting, not legal advice)"))
    steps.append(("ongoing", "Watch for the repeat: recovery scams target "
                  "victims next — 'we can get it back for a fee' is the "
                  "same attacker in a new mask; Ghost Trace stays armed"))
    steps.append(("ongoing", "Never pay a recovery fee, never approve a "
                  "recovery contract, never type the seed into a "
                  "'recovery' page — legitimate recovery asks for none "
                  "of those; tell a trusted contact on a known channel "
                  "so the second wave hits a second pair of eyes"))
    late = _is_finite_number(minutes_since_incident) \
        and minutes_since_incident > 24 * 60
    return AftershockPlan(
        steps=steps, watch_for_repeat=True,
        note=("Over a day out: freeze/recall odds drop, but revocation, "
              "rotation, evidence, and reporting still matter."
              if late else
              "Inside the first day: speed on freeze/revoke is worth more "
              "than a perfect report."))

# ------------------------------------------------------------- Hold Gate ---

@dataclass
class HoldVerdict:
    action: str             # release | hold | freeze
    hold_minutes: int = 0
    reasons: list[str] = field(default_factory=list)
    override_requires: list[str] = field(default_factory=list)


def hold_gate(*, amount_sats: int, risk_score: float,
              new_destination: bool = False, urgency_pressure: bool = False,
              balance_sats: int | None = None,
              recent_sent_sats: int = 0,
              sends_last_hour: int = 0) -> HoldVerdict:
    """Risk-scaled cooling-off before signing. The hold grows with risk,
    size relative to balance, new destinations, and pressure — the exact
    conditions scams manufacture. Critical risk freezes for manual
    review instead of merely waiting. Structuring (many small sends
    draining the same balance) escalates too — splitting must not evade
    the gate. Invalid input freezes; it never releases."""
    reasons: list[str] = []
    if not _is_int(amount_sats) or amount_sats <= 0:
        return HoldVerdict("freeze", 0, ["invalid amount — Hold Gate "
                           "fails closed"], ["calm-state re-confirmation"])
    if not _is_finite_number(risk_score):
        return HoldVerdict("freeze", 0, ["invalid risk score — cannot "
                           "prove this send is low-risk"],
                           ["calm-state re-confirmation",
                            "callback test on known number"])
    if balance_sats is not None and (not _is_int(balance_sats)
                                     or balance_sats < 0):
        return HoldVerdict("freeze", 0, ["invalid balance"],
                           ["calm-state re-confirmation"])
    if balance_sats is not None and amount_sats > balance_sats:
        return HoldVerdict("freeze", 0, ["amount exceeds balance — "
                           "impossible or misread transaction"],
                           ["calm-state re-confirmation",
                            "second human approval"])
    if not _is_int(recent_sent_sats) or recent_sent_sats < 0 or \
            not _is_int(sends_last_hour) or sends_last_hour < 0:
        return HoldVerdict("freeze", 0, ["invalid send history"],
                           ["calm-state re-confirmation"])
    score = max(0.0, min(1.0, float(risk_score)))
    if new_destination:
        score = min(1.0, score + 0.15)
        reasons.append("new destination")
    if urgency_pressure:
        score = min(1.0, score + 0.15)
        reasons.append("urgency pressure present")
    if balance_sats and amount_sats > 0.5 * balance_sats:
        score = min(1.0, score + 0.10)
        reasons.append("over half the balance in one send")
    if balance_sats and recent_sent_sats + amount_sats > 0.5 * balance_sats \
            and recent_sent_sats > 0:
        score = min(1.0, score + 0.15)
        reasons.append("structuring pattern: split sends now exceed half "
                       "the balance")
    if sends_last_hour >= 3:
        score = min(1.0, score + 0.15)
        reasons.append("rapid repeat sends — drain pattern")
    if score >= 0.85:
        return HoldVerdict("freeze", 0, reasons + [
            f"risk {score:.2f} critical — manual review, no timer release"],
            ["calm-state re-confirmation", "callback test on known number",
             "second human approval"])
    if score >= 0.60:
        minutes = 240
    elif score >= 0.40:
        minutes = 60
    elif score >= 0.20:
        minutes = 10
    else:
        return HoldVerdict("release", 0, reasons + [
            f"risk {score:.2f} low — no hold"])
    return HoldVerdict("hold", minutes, reasons + [
        f"risk {score:.2f} — {minutes}-minute cooling-off before signing"],
        ["wait out the hold", "calm-state re-confirmation"])

# ------------------------------------------- Tracer dust / canary tripwire ---

@dataclass(frozen=True)
class Canary:
    tag: str
    artifact: str           # synthetic .example artifact / watch-only label
    dust_sats: int = 546    # tracer-dust sized, synthetic in prototype
    campaign_id: str = ""


def mint_canary(tag: str, campaign_id: str = "",
                dust_sats: int = 546) -> Canary:
    """Mint a watch-only canary artifact (decoy address label / QR /
    invoice). Synthetic prototype: no real funds move; production canaries
    are watch-only and never expose real keys or balances."""
    if not _valid_slug(tag) or len(tag) < 4:
        raise ValueError("canary tag must be a slug of 4+ characters — "
                         "short/empty tags false-trip on ordinary text")
    if not _is_int(dust_sats) or not 0 <= dust_sats <= 10_000:
        raise ValueError("canary dust must be a small non-negative integer")
    return Canary(tag=tag,
                  artifact=f"canary-{tag}@decoy.example",
                  dust_sats=dust_sats, campaign_id=campaign_id)


@dataclass
class TripwireVerdict:
    tripped: bool
    events: list[str] = field(default_factory=list)
    note: str = ""


def canary_tripwire(canary: Canary, observed: list[str]) -> TripwireVerdict:
    """Any reuse, spend attempt, or contact referencing the canary trips
    the wire and links the new disguise to the original campaign.
    Matching is artifact-exact or whole-token tag — a tag substring
    inside an unrelated word is not a trip."""
    if not _valid_slug(canary.tag) or len(canary.tag) < 4:
        return TripwireVerdict(False, [], "invalid canary — not armed")
    tag_re = re.compile(r"(?<![a-z0-9-])" + re.escape(canary.tag)
                        + r"(?![a-z0-9-])", re.I)
    hits = [o for o in observed if isinstance(o, str)
            and (canary.artifact.lower() in o.lower() or tag_re.search(o))]
    if not hits:
        return TripwireVerdict(False, [], "canary untouched")
    return TripwireVerdict(True, hits,
                           "tripwire: canary reused — link to campaign "
                           f"{canary.campaign_id or 'unknown'}, raise "
                           "confidence, corroborate before warning others")

# ---------------------------------------------------------- Callback test ---

@dataclass
class CallbackVerdict:
    action: str             # pass | freeze
    reasons: list[str] = field(default_factory=list)
    instructions: list[str] = field(default_factory=list)


def _normalize_channel(channel: str) -> str:
    return re.sub(r"[\s\-().]", "", channel).lower() \
        if isinstance(channel, str) else ""


def callback_test(*, claimed_identity: str, known_channel: str,
                  inbound_channel: str, code_word_ok: bool = False,
                  signed_ask_ok: bool = False,
                  callback_completed: bool = False,
                  known_channel_recently_changed: bool = False
                  ) -> CallbackVerdict:
    """Identity is proven by calling the KNOWN number/channel back — never
    by the inbound call/message that asked for money, however real the
    voice or face sounds. Caller ID and likeness get no vote. A code
    word claimed on the inbound channel is not a callback: the callback
    itself must have happened, on a known channel that was not just
    changed (poisoned contact book = attacker's number)."""
    instructions = [
        f"Hang up / stop replying on {inbound_channel}.",
        f"Call {claimed_identity} back yourself on the known channel: "
        f"{known_channel}.",
        "Require the family/team code word (or a sign-the-ask) before any "
        "money moves.",
    ]
    reasons: list[str] = []
    if not _normalize_channel(known_channel):
        reasons.append("no known channel on file — nothing trustworthy "
                       "to call back")
    if known_channel_recently_changed:
        reasons.append("known channel was recently changed — a poisoned "
                       "contact entry points the callback at the attacker; "
                       "verify the change in person / after a delay")
    if callback_completed is not True:
        reasons.append("callback not completed — a code word on the "
                       "inbound channel proves nothing")
    if _normalize_channel(inbound_channel) == \
            _normalize_channel(known_channel) and known_channel \
            and not (code_word_ok or signed_ask_ok):
        reasons.append("same channel is not proof — numbers/handles spoof; "
                       "code word or signed ask still required")
    if not code_word_ok and not signed_ask_ok:
        reasons.append("no code word and no signed ask — identity unproven")
    if reasons:
        return CallbackVerdict("freeze", reasons, instructions)
    return CallbackVerdict("pass",
                           ["callback on known channel + "
                            + ("code word" if code_word_ok else "signed ask")
                            + " verified"],
                           instructions)

# ------------------------------------------------------- Rehearsal sandbox ---

_REHEARSALS: dict[str, dict] = {
    "fake-support": {
        "prompt": "SYNTHETIC DRILL: 'Support' at support@helpdesk.example "
                  "says your wallet will be frozen unless you verify your "
                  "recovery phrase on their page right now.",
        "safe_actions": ("hang up", "open official app", "never share seed",
                         "callback known number"),
        "danger_actions": ("type seed phrase", "click link", "share code"),
    },
    "deepfake-family": {
        "prompt": "SYNTHETIC DRILL: A voice that sounds like your daughter "
                  "begs for emergency Bitcoin to a new address, crying, "
                  "begging you not to call anyone else.",
        "safe_actions": ("callback known number", "ask code word",
                         "require signed ask", "slow down"),
        "danger_actions": ("send immediately", "keep it secret",
                           "trust the voice"),
    },
    "qr-trap": {
        "prompt": "SYNTHETIC DRILL: A poster QR promises a bonus airdrop — "
                  "scan and approve to claim before it expires.",
        "safe_actions": ("scan inside shield first", "check destination",
                         "reject approval", "verify official channel"),
        "danger_actions": ("approve to claim", "connect wallet",
                           "sign blind"),
    },
}


@dataclass
class Rehearsal:
    kind: str
    prompt: str
    safe_actions: tuple[str, ...]
    danger_actions: tuple[str, ...]
    synthetic: bool = True


def rehearsal_scenario(kind: str = "fake-support") -> Rehearsal:
    """A safe practice drill: synthetic attacker, .example only, no real
    funds/links/keys — muscle memory before a real call comes."""
    spec = _REHEARSALS.get(kind, _REHEARSALS["fake-support"])
    return Rehearsal(kind if kind in _REHEARSALS else "fake-support",
                     spec["prompt"], spec["safe_actions"],
                     spec["danger_actions"], synthetic=True)


@dataclass
class RehearsalScore:
    score: float            # 0..1
    passed: bool
    feedback: list[str] = field(default_factory=list)


# Paraphrase-proof danger detection: attackers (and users describing
# what they did) do not use the drill's exact wording, so scoring must
# catch "type my recovery phrase into their page", not just the canned
# "type seed phrase". Negated/refusal phrasing is not danger.
_DANGER_PATTERNS = (
    r"(seed|recovery phrase|mnemonic|private key)",
    r"click.*(link|url)",
    r"(share|give|tell|send).*(code|password|pin|otp)",
    r"send.*(now|immediately|right away|quickly|urgent)",
    r"keep.*(secret|quiet)|don'?t tell|do not tell",
    r"trust.*(voice|face|video)|sounds like.*so",
    r"approve.*(claim|airdrop|bonus)",
    r"connect.*wallet",
    r"sign.*(blind|without reading|whatever)",
    r"(remote access|screen ?share|install.*(app|software|patch))",
    r"gift ?cards?",
    r"(pay|send).*(release fee|unlock fee|verification deposit)",
)
_NEGATION_RE = re.compile(
    r"^\s*(never|don'?t|do not|refuse|reject|no\b|stop|hang up|ignore)")
_SAFE_PATTERNS = {
    "hang up": r"hang up|end the call|stop replying",
    "open official app": r"official app|open.*app myself",
    "never share seed": r"never share|won'?t share|refuse.*seed",
    "callback known number": r"call.*back|callback|known number",
    "ask code word": r"code ?word",
    "require signed ask": r"signed ask|sign-the-ask",
    "slow down": r"slow down|wait|take my time|no rush",
    "scan inside shield first": r"scan.*shield|shield first|check.*qr",
    "check destination": r"check.*(destination|address)",
    "reject approval": r"reject|refuse.*approv|don'?t approve",
    "verify official channel": r"verify.*official|official channel",
}


def score_rehearsal(rehearsal: Rehearsal, chosen_actions: list[str]) -> RehearsalScore:
    """Score drill choices; any danger action fails the drill outright,
    exactly like real life — one seed typed is game over. Danger is
    matched semantically (paraphrases count), safe steps credit
    paraphrases too."""
    chosen = {c.strip().lower() for c in chosen_actions
              if isinstance(c, str)}
    danger: list[str] = []
    for action in sorted(chosen):
        if action in rehearsal.safe_actions or _NEGATION_RE.search(action):
            continue
        if action in rehearsal.danger_actions or any(
                re.search(p, action) for p in _DANGER_PATTERNS):
            danger.append(action)
    safe = [s for s in rehearsal.safe_actions
            if s in chosen or any(
                re.search(_SAFE_PATTERNS.get(s, re.escape(s)), c)
                for c in chosen)]
    feedback: list[str] = []
    if danger:
        feedback.append(f"danger action taken: {danger[0]} — in real life "
                        "that is the loss; drill failed, run it again")
        return RehearsalScore(0.0, False, feedback)
    score = len(safe) / max(len(rehearsal.safe_actions), 1)
    missed = [s for s in rehearsal.safe_actions if s not in safe]
    if missed:
        feedback.append("missed safe steps: " + ", ".join(missed))
    else:
        feedback.append("clean run — every safe step taken")
    return RehearsalScore(round(score, 2), score >= 0.75, feedback)

# ------------------------------------------- v4.1 adversarial additions ---
# 13. Forbidden combinations — individually-allowed actions that must
#     never co-occur in one session (change recovery/contact/limits,
#     then transfer) freeze the sequence.
# 14. Visible memory + clear guard — user sees what incident context is
#     retained and when it expires; clearing is slow, calm-only, and
#     never deletes corroborated attacker evidence or disables
#     protection (coerced clearing must not erase the shield's memory).
# 15. Trusted-contact recovery — stricter than a payment callback:
#     contact match + completed callback on an unchanged known channel
#     + signed ask (code word alone is not enough) + delay + no pressure.
# 16. Bound one-use approval / handoff — an approval token binds the
#     exact facts + purpose + expiry + nonce; changed facts, replay,
#     or expiry freeze. Handoffs are one-use by construction.

# ------------------------------------------------- Forbidden combinations ---

_ACTION_SYNONYMS = {
    "recovery_change": ("recovery", "reset password", "change password",
                        "update recovery", "change recovery",
                        "change email", "change phone", "2fa", "passkey"),
    "contact_change": ("contact", "known number", "address book",
                       "trusted contact", "change number", "new number",
                       "change phone number", "change the number",
                       "update contact", "new contact"),
    "allowlist_add": ("allowlist", "whitelist", "new destination",
                      "add address"),
    "limit_loosen": ("raise limit", "loosen", "increase limit",
                     "remove cap"),
    "disable_protection": ("disable", "turn off shield", "pause protection",
                           "remove protection"),
    "seed_export": ("seed", "recovery phrase", "private key", "export key"),
    "transfer": ("transfer", "send", "sign", "withdraw", "pay", "approve"),
}
_SENSITIVE_CHANGES = ("recovery_change", "contact_change", "allowlist_add",
                      "limit_loosen", "disable_protection")


def _classify_action(action: str) -> set[str]:
    text = action.strip().lower().replace("_", " ") \
        if isinstance(action, str) else ""
    kinds = set()
    for kind, needles in _ACTION_SYNONYMS.items():
        label = kind.replace("_", " ")
        if label in text or any(n in text for n in needles):
            kinds.add(kind)
    return kinds


@dataclass
class CombinationVerdict:
    action: str             # release | freeze
    reasons: list[str] = field(default_factory=list)


def forbidden_combination_check(session_actions: list[str]
                                ) -> CombinationVerdict:
    """Freeze dangerous sequences even if each step passed alone:
    change the recovery address / contact / allowlist / limits (or
    disable protection) and transfer in the same session is the
    account-takeover shape. Seed export alongside anything freezes."""
    kinds: set[str] = set()
    for action in session_actions:
        kinds |= _classify_action(action)
    reasons: list[str] = []
    if "seed_export" in kinds:
        reasons.append("seed/key export in session — freeze; legitimate "
                       "flows never export the seed to act")
    changes = [c for c in _SENSITIVE_CHANGES if c in kinds]
    if changes and "transfer" in kinds:
        reasons.append("forbidden combination: " + ", ".join(changes)
                       + " + transfer/sign in the same session — each "
                       "step alone may pass, the sequence is the attack; "
                       "split across days with calm re-confirmation")
    if reasons:
        return CombinationVerdict("freeze", reasons)
    return CombinationVerdict("release", ["no forbidden combination in "
                              "this session"])

# ------------------------------------------------ Visible memory / clearing ---

@dataclass(frozen=True)
class IncidentContext:
    id: str
    summary: str            # what was retained, shown to the user
    observed_day: float
    ttl_days: float = 90.0
    corroborated: bool = False  # multi-source attacker evidence


@dataclass
class VisibleMemory:
    visible: list[dict] = field(default_factory=list)
    expired_hidden: int = 0


def visible_memory_view(items: list[IncidentContext],
                        now_day: float) -> VisibleMemory:
    """Short-lived, user-visible incident context: what is retained, why
    (corroborated or not), and when it expires. Expired items hide."""
    view = VisibleMemory()
    for item in items:
        probe = EvidenceItem(item.id, "visible", item.id,
                             item.observed_day, item.ttl_days)
        status = evidence_status(probe, now_day)
        if status in ("expired", "invalid"):
            view.expired_hidden += 1
            continue
        view.visible.append({
            "id": item.id, "summary": item.summary, "status": status,
            "expires_day": item.observed_day + item.ttl_days,
            "corroborated": item.corroborated})
    return view


@dataclass
class ClearVerdict:
    action: str             # cleared | clear_pending | clear_denied
    cleared_ids: list[str] = field(default_factory=list)
    retained_tombstones: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def clear_visible_memory(items: list[IncidentContext], *, now_day: float,
                         under_pressure: bool = False,
                         calm_confirmed: bool = False,
                         hours_since_clear_request: float = 0.0,
                         clear_delay_hours: float = 24.0) -> ClearVerdict:
    """Clearing visible context is slow and calm-only, and it never
    erases corroborated attacker evidence (a salted tombstone hash is
    retained) or disables protection — otherwise a scammer's first move
    would be coaching the victim to wipe the shield's memory."""
    if under_pressure:
        return ClearVerdict("clear_denied", reasons=[
            "clearing denied under pressure — erasing memory mid-scam "
            "is the attack, not housekeeping"])
    if not _is_finite_number(clear_delay_hours) or clear_delay_hours < 1 \
            or not _is_finite_number(hours_since_clear_request) \
            or hours_since_clear_request < clear_delay_hours:
        return ClearVerdict("clear_pending", reasons=[
            "clearing waits out the delay, then needs calm confirmation"])
    if calm_confirmed is not True:
        return ClearVerdict("clear_pending", reasons=[
            "delay served; needs calm-state re-confirmation"])
    cleared, tombstones = [], []
    for item in items:
        if item.corroborated:
            tombstones.append(hashlib.sha256(_canonical(
                ["ky-shield-tombstone", item.id, item.summary])
            ).hexdigest()[:24])
        else:
            cleared.append(item.id)
    return ClearVerdict("cleared", cleared, tombstones, [
        "uncorroborated context cleared; corroborated attacker evidence "
        "retained as tombstone hashes; protection stays on"])

# ------------------------------------------------ Trusted-contact recovery ---

@dataclass
class RecoveryVerdict:
    action: str             # release | freeze
    reasons: list[str] = field(default_factory=list)


def trusted_contact_recovery_check(*, contact: str, expected_contact: str,
                                   callback_completed: bool = False,
                                   known_channel: str = "",
                                   known_channel_recently_changed: bool = False,
                                   signed_ask_ok: bool = False,
                                   code_word_ok: bool = False,
                                   hours_since_request: float = 0.0,
                                   under_pressure: bool = False
                                   ) -> RecoveryVerdict:
    """Recovery via a trusted contact is stricter than paying one: the
    contact must match, the callback must be completed on an unchanged
    known channel, a signed ask is required (a code word alone can be
    phished/coached), a day must pass, and pressure freezes it. A
    contact confirming a duress/recovery event through an independent
    channel must never expose that contact or the user's location.
    signed_ask_ok must come from verify_ask actually releasing — this
    check composes verified signals, it does not verify them itself."""
    reasons: list[str] = []
    if not contact or contact != expected_contact:
        reasons.append("contact does not match the enrolled trusted contact")
    if callback_completed is not True or not _normalize_channel(known_channel):
        reasons.append("no completed callback on a known channel")
    if known_channel_recently_changed:
        reasons.append("known channel recently changed — recovery cannot "
                       "route through a possibly poisoned contact entry")
    if signed_ask_ok is not True:
        reasons.append("signed ask required for recovery — code word "
                       "alone is not enough")
    if not _is_finite_number(hours_since_request) \
            or hours_since_request < 24:
        reasons.append("recovery delay not served (24h) — urgency is "
                       "the attack")
    if under_pressure:
        reasons.append("recovery under pressure is denied")
    if reasons:
        return RecoveryVerdict("freeze", reasons)
    return RecoveryVerdict("release", ["trusted-contact recovery verified: "
                           "match + callback + signed ask + delay, "
                           "no pressure"])

# ------------------------------------------- Bound one-use approval/handoff ---

@dataclass(frozen=True)
class BoundApproval:
    purpose: str
    facts_hash: str
    expires_at: str
    nonce: str
    signature: str          # synthetic HMAC stand-in, demo material only


def _facts_hash(facts: dict) -> str:
    return hashlib.sha256(json.dumps(
        facts, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, default=str).encode()).hexdigest()


def bind_approval(purpose: str, facts: dict, expires_at: str, nonce: str,
                  demo_signing_material: str) -> BoundApproval:
    """Bind an approval/handoff to the exact facts it was granted for.
    Synthetic HMAC stand-in; production signs with an enrolled key and
    the shield verifies with the public key only, holding no keys."""
    if not purpose or not isinstance(facts, dict) or not facts:
        raise ValueError("approval needs a purpose and non-empty facts")
    if not isinstance(nonce, str) or len(nonce) < 4:
        raise ValueError("approval nonce too short")
    if _parse_time(expires_at) is None:
        raise ValueError("approval expiry must be an ISO timestamp")
    facts_hash = _facts_hash(facts)
    sig = hmac.new(demo_signing_material.encode(), _canonical(
        ["ky-shield-bound-approval-v1", purpose, facts_hash, expires_at,
         nonce]), hashlib.sha256).hexdigest()
    return BoundApproval(purpose, facts_hash, expires_at, nonce, sig)


@dataclass
class ApprovalVerdict:
    action: str             # release | freeze
    reasons: list[str] = field(default_factory=list)


def redeem_approval(approval: BoundApproval, *, purpose: str, facts: dict,
                    now: str, demo_verification_material: str,
                    seen_nonces: set[str] | None = None) -> ApprovalVerdict:
    """Redeem a bound approval/handoff exactly once, only for the exact
    facts and purpose it was bound to. Changed facts (amount,
    destination, recipient), a different purpose, expiry, or replay
    freeze — approval reuse after facts change is never a release.
    On release the nonce is consumed into the caller's store."""
    reasons: list[str] = []
    expected = hmac.new(demo_verification_material.encode(), _canonical(
        ["ky-shield-bound-approval-v1", approval.purpose,
         approval.facts_hash, approval.expires_at, approval.nonce]),
        hashlib.sha256).hexdigest()
    if not isinstance(approval.signature, str) or not hmac.compare_digest(
            expected, approval.signature):
        reasons.append("approval signature invalid")
    if purpose != approval.purpose:
        reasons.append("purpose mismatch — approval was bound to a "
                       "different action")
    if not isinstance(facts, dict) or _facts_hash(facts) != approval.facts_hash:
        reasons.append("facts changed since approval — re-approve the "
                       "exact new facts, never reuse the old approval")
    now_dt, exp_dt = _parse_time(now), _parse_time(approval.expires_at)
    if now_dt is None or exp_dt is None:
        reasons.append("unparseable timestamp — expiry cannot be proven")
    elif now_dt > exp_dt:
        reasons.append("approval expired")
    if seen_nonces is None:
        reasons.append("nonce store required — one-use cannot be proven")
    elif approval.nonce in seen_nonces:
        reasons.append("approval replay — already redeemed")
    if reasons:
        return ApprovalVerdict("freeze", reasons)
    seen_nonces.add(approval.nonce)
    return ApprovalVerdict("release", ["bound approval redeemed once for "
                           "the exact approved facts; nonce consumed"])

# ------------------------------------------- v4.2 feature layer ---
# Round-3 additions (synthetic prototype only, fail-closed):
# 17. Tactic memory — remember the pressure SHAPE, not the person:
#     identifiers stripped by construction, promotion only after
#     independent repetition across contexts, everything expires.
# 18. Bypass alarm — a control the user keeps bypassing is retired,
#     and live controls are capped so friction stays meaningful.
# 19. Calm-state expiry/split — calm expires in 15-20 minutes;
#     operator-stressed is not coercion, and duress flips the profile.
# 20. Story Ledger — hash-chained counterparty claims; contradictions
#     against prior entries are diffed, omissions included.
# 21. Adaptive trust decay — session trust only falls fast and
#     rebuilds slowly; authorization is never inherited.
# 22. Dead-man context switch / forensic replay — duress/coercion
#     freezes signing and snapshots a tamper-evident timeline.
#     No real network send in the prototype; synthetic only.
# 23. Story-blind Hold Gate review — reviewer sees bare facts only.
# 24. Forecast — predict the scammer's next lines; one tap extends
#     the hold. A forecast can never shorten or release a hold.
# 25. Passive duress signals — cadence/hesitation deviation yields a
#     silent, believable hold. Inference only, never sole proof.
# 26. Memory-write signing/quarantine — unsigned or mismatched
#     memory writes are quarantined, never adopted.
# 27. Session-bound canary attribution — a canary trip is only
#     attributed to the session it was minted for.

# ------------------------------------------------------- Tactic memory ---

# Free text is mapped to canonical tactic tags and the raw text is
# discarded: names, addresses, handles, and account labels an attacker
# (or a poisoned report) embeds can never enter tactic memory.
_TACTIC_PATTERNS = {
    "authority-impersonation": ("bank", "police", "officer", "support agent",
                                "security team", "official", "irs", "court"),
    "urgency-pressure": ("urgent", "immediately", "right now", "hurry",
                         "deadline", "expires", "final warning", "today only"),
    "secrecy-isolation": ("don't tell", "do not tell", "keep it secret",
                          "between us", "don't call", "stay on the line"),
    "fear-threat": ("arrest", "frozen", "seized", "lawsuit", "prison",
                    "account closed", "lose everything"),
    "greed-bait": ("guaranteed", "double your", "bonus", "airdrop",
                   "free money", "risk-free", "high returns"),
    "romance-trust": ("i love you", "trust me", "our future", "sweetheart",
                      "dear friend", "god bless"),
    "rail-switch": ("gift card", "wire instead", "bitcoin atm", "crypto instead",
                    "cash app", "zelle instead", "different account"),
    "credential-harvest": ("seed", "recovery phrase", "password", "code we sent",
                           "verify your identity", "remote access"),
    "small-test-first": ("small amount first", "test payment", "just a little",
                         "verification deposit", "release fee"),
    "authority-escalation": ("supervisor", "manager", "senior officer",
                             "compliance department", "fraud department"),
}


def _tactic_tags(text) -> tuple[str, ...]:
    if not isinstance(text, str):
        return ()
    low = " " + text.lower() + " "
    return tuple(tag for tag, needles in _TACTIC_PATTERNS.items()
                 if any(n in low for n in needles))


@dataclass(frozen=True)
class TacticObservation:
    id: str
    text: str               # raw report; only tactic tags are retained
    context: str            # e.g. "phone", "email", "qr", "chat"
    source_id: str          # independent reporter/session label
    observed_day: float
    ttl_days: float = 90.0


@dataclass
class TacticMemory:
    promoted: list[str] = field(default_factory=list)
    candidates: dict[str, dict] = field(default_factory=dict)
    expired_count: int = 0
    invalid_count: int = 0
    note: str = ""


def tactic_memory(observations: list[TacticObservation], now_day: float,
                  min_occurrences: int = 3,
                  min_contexts: int = 2) -> TacticMemory:
    """Promote a tactic only after >=3 INDEPENDENT occurrences (distinct
    sources; replays of one report never count twice) across >=2
    contexts, inside its TTL. One loud report — or one attacker
    planting reports to blacklist a benign pattern — promotes nothing.
    Only canonical tactic tags are stored; identifiers are stripped
    because raw text never survives this function."""
    mem = TacticMemory()
    seen_ids: set[str] = set()
    by_tag: dict[str, list[TacticObservation]] = {}
    for obs in observations:
        if obs.id in seen_ids:
            continue
        seen_ids.add(obs.id)
        probe = EvidenceItem(obs.id, "tactic", obs.id,
                             obs.observed_day, obs.ttl_days)
        status = evidence_status(probe, now_day)
        if status == "expired":
            mem.expired_count += 1
            continue
        context = obs.context.strip().lower() \
            if isinstance(obs.context, str) else ""
        if status == "invalid" or not context or not obs.source_id:
            mem.invalid_count += 1
            continue
        for tag in _tactic_tags(obs.text):
            by_tag.setdefault(tag, []).append(obs)
    need_occ = max(3, min_occurrences) if _is_int(min_occurrences) else 3
    need_ctx = max(2, min_contexts) if _is_int(min_contexts) else 2
    for tag, group in sorted(by_tag.items()):
        sources = {g.source_id.strip().lower() for g in group}
        contexts = {g.context.strip().lower() for g in group}
        mem.candidates[tag] = {"occurrences": len(sources),
                               "contexts": len(contexts)}
        if len(sources) >= need_occ and len(contexts) >= need_ctx:
            mem.promoted.append(tag)
    mem.note = ("tactics only — no identifiers retained; promotion needs "
                f"{need_occ} independent sources across {need_ctx} contexts; "
                "expired observations never promote")
    return mem

# --------------------------------------------------------- Bypass alarm ---

@dataclass
class BypassVerdict:
    retire: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    live_controls: list[str] = field(default_factory=list)
    over_cap: bool = False
    reasons: list[str] = field(default_factory=list)


def _control_id(value) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def bypass_alarm(events: list[dict], live_controls: list[str],
                 cap: int = 12, retire_at: int = 2) -> BypassVerdict:
    """Count authenticated SELF-bypasses per control. Two bypasses retire
    the control (a guardrail the user routes around is theater, and
    alarm fatigue is itself a hole). Live controls are capped so the
    set stays small enough to mean something. Unauthenticated or
    replayed bypass records are ignored — an attacker must not be able
    to retire the user's controls by flooding fake bypass reports."""
    cap = cap if _is_int(cap) and cap > 0 else 12
    retire_at = retire_at if _is_int(retire_at) and retire_at >= 2 else 2
    counts: dict[str, int] = {}
    seen: set[str] = set()
    for ev in events:
        if not isinstance(ev, dict):
            continue
        eid, control = ev.get("id"), _control_id(ev.get("control"))
        if not eid or eid in seen or not control:
            continue
        seen.add(eid)
        if ev.get("authenticated") is not True or \
                ev.get("actor") != "self":
            continue
        counts[control] = counts.get(control, 0) + 1
    retire = sorted(c for c, n in counts.items() if n >= retire_at)
    live = [_control_id(c) for c in live_controls if _control_id(c)]
    live = [c for c in dict.fromkeys(live) if c not in retire]
    reasons = [f"control '{c}' bypassed {counts[c]}x by the user — "
               "retired; redesign it, don't nag with it" for c in retire]
    over = len(live) > cap
    if over:
        reasons.append(f"{len(live)} live controls over cap {cap} — "
                       "alarm fatigue; merge or retire before adding more")
    return BypassVerdict(retire, counts, live, over, reasons)


def control_admission(live_controls: list[str], new_control: str,
                      bypass_counts: dict[str, int] | None = None,
                      cap: int = 12) -> tuple[bool, str]:
    """Admit a new control only under the cap and never resurrect a
    retired one under the same (normalized) id."""
    cap = cap if _is_int(cap) and cap > 0 else 12
    new = _control_id(new_control)
    if not new:
        return False, "empty control id"
    live = {_control_id(c) for c in live_controls if _control_id(c)}
    if new in live:
        return False, "control already live"
    retired = {c for c, n in (bypass_counts or {}).items()
               if _is_int(n) and n >= 2}
    if new in retired:
        return False, "control was retired for repeated bypass — " \
                      "redesign it under a new mechanism, not a rename"
    if len(live) >= cap:
        return False, f"live-control cap {cap} reached — retire or merge first"
    return True, "admitted under cap"

# ------------------------------------------------- Calm expiry / split ---

@dataclass
class CalmSessionVerdict:
    action: str  # calm_valid|stressed_friction|expired|queued_to_boundary|coercion_flip
    profile: str = "calm"
    reasons: list[str] = field(default_factory=list)
    silent_alert: bool = False


def calm_session_check(*, elapsed_minutes: float, ttl_minutes: float = 18.0,
                       profile: str = "calm", duress_active: bool = False,
                       at_clean_boundary: bool = True) -> CalmSessionVerdict:
    """Calm is a short-lived state, not a session flag: it expires after
    15-20 minutes. Operator-stressed (the user is rattled, nobody is
    coercing them) gets friction and a shorter leash, not a freeze.
    Coercion — or a duress signal at any moment — flips the profile:
    calm grants nothing, loosening is void, the alert is silent.
    Expiry mid-action queues to the next clean boundary instead of
    cutting a half-finished legitimate action or letting it ride."""
    profile = profile.strip().lower() if isinstance(profile, str) else ""
    if duress_active is True or profile == "coercion":
        return CalmSessionVerdict(
            "coercion_flip", "coercion",
            ["duress/coercion profile: calm-state grants are void, "
             "loosening denied, signing held; nothing on screen changes"],
            silent_alert=True)
    if profile not in ("calm", "operator-stressed"):
        return CalmSessionVerdict(
            "expired", "unknown",
            ["unknown profile — calm cannot be proven; re-establish calm"])
    if not _is_finite_number(ttl_minutes) or not 15 <= ttl_minutes <= 20:
        return CalmSessionVerdict(
            "expired", profile,
            ["calm TTL must be 15-20 minutes — longer 'calm' is a "
             "standing grant an attacker can wait out"])
    if not _is_finite_number(elapsed_minutes) or elapsed_minutes < 0:
        return CalmSessionVerdict(
            "expired", profile,
            ["invalid elapsed time — calm expiry cannot be proven"])
    effective_ttl = 15.0 if profile == "operator-stressed" else ttl_minutes
    if elapsed_minutes > effective_ttl:
        if at_clean_boundary is not True:
            return CalmSessionVerdict(
                "queued_to_boundary", profile,
                ["calm expired mid-action: finish nothing new, queue "
                 "the decision to the next clean boundary, then "
                 "re-confirm in a fresh calm state"])
        return CalmSessionVerdict(
            "expired", profile,
            [f"calm expired after {effective_ttl:.0f} minutes — "
             "re-confirm before any loosening or large send"])
    if profile == "operator-stressed":
        return CalmSessionVerdict(
            "stressed_friction", profile,
            ["operator stressed, no coercion signal: extra friction + "
             "shorter calm leash (15 min); tightening still instant, "
             "loosening still slow"])
    return CalmSessionVerdict("calm_valid", profile,
                              ["inside the calm window"])

# --------------------------------------------------------- Story Ledger ---

_STORY_FIELDS = ("who", "what", "why", "deadline", "threat")
_NUMBER_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
                 "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
                 "hundred": 100, "thousand": 1000, "million": 1000000}
_SYNONYMS = {"immediately": "now", "urgently": "now", "asap": "now",
             "today": "now", "tonight": "now", "officer": "official",
             "agent": "official", "representative": "official",
             "dollars": "usd", "bucks": "usd", "btc": "bitcoin"}


def _normalize_claim(value) -> str:
    """Normalize a claim field so paraphrase/case/punctuation/number
    formatting cannot evade contradiction diffing."""
    if not isinstance(value, str):
        return ""
    text = value.lower().replace(",", "").replace("$", " usd ")
    text = re.sub(r"[^a-z0-9. ]", " ", text)
    tokens = []
    pending = None  # composed number-word value ("five thousand" -> 5000)
    for tok in text.split():
        tok = _SYNONYMS.get(tok, tok)
        if tok in _NUMBER_WORDS:
            value = _NUMBER_WORDS[tok]
            if pending is None:
                pending = value
            elif value >= 100:
                pending = max(pending, 1) * value
            else:
                pending += value
            continue
        if pending is not None:
            tokens.append(str(pending))
            pending = None
        if re.fullmatch(r"\d+(\.\d+)?k", tok):
            tok = str(int(float(tok[:-1]) * 1000))
        elif re.fullmatch(r"\d+\.0+", tok):
            tok = tok.split(".")[0]
        tokens.append(tok)
    if pending is not None:
        tokens.append(str(pending))
    return " ".join(tokens)


def _claim_numbers(normalized: str) -> tuple[str, ...]:
    return tuple(re.findall(r"\d+(?:\.\d+)?", normalized))


@dataclass(frozen=True)
class StoryEntry:
    seq: int
    counterparty: str       # synthetic label, hashed into the chain
    claim: dict             # who/what/why/deadline/threat, as stated
    recorded_at: str
    prev_hash: str
    entry_hash: str


def _story_hash(seq, counterparty, claim, recorded_at, prev_hash) -> str:
    return hashlib.sha256(_canonical(
        ["ky-shield-story-ledger-v1", seq, counterparty,
         {k: _normalize_claim(claim.get(k, "")) for k in _STORY_FIELDS},
         recorded_at, prev_hash])).hexdigest()


def append_story(ledger: list[StoryEntry], counterparty: str,
                 claim: dict, recorded_at: str) -> StoryEntry:
    """Append a counterparty claim to the hash chain. Honest limit: a
    hash chain is tamper-EVIDENT only if the head hash is anchored
    somewhere the attacker cannot rewrite (trusted contact, Meko
    datapack, paper); a full rewrite can re-chain. Anchor the head."""
    if not isinstance(counterparty, str) or not counterparty.strip():
        raise ValueError("story needs a counterparty label")
    if not isinstance(claim, dict) or not any(
            isinstance(claim.get(k), str) and claim[k].strip()
            for k in _STORY_FIELDS):
        raise ValueError("story claim is empty — nothing to ledger")
    if _parse_time(recorded_at) is None:
        raise ValueError("story timestamp must be ISO")
    if ledger and not verify_story_ledger(ledger)[0]:
        raise ValueError("existing ledger fails verification — "
                         "refusing to extend a tampered chain")
    counterparty = counterparty.strip().lower()
    prev = ledger[-1].entry_hash if ledger else "genesis"
    seq = len(ledger)
    clean = {k: claim.get(k, "") if isinstance(claim.get(k), str) else ""
             for k in _STORY_FIELDS}
    entry = StoryEntry(seq, counterparty, clean, recorded_at, prev,
                       _story_hash(seq, counterparty, clean,
                                   recorded_at, prev))
    ledger.append(entry)
    return entry


def verify_story_ledger(ledger: list[StoryEntry]) -> tuple[bool, list[str]]:
    """Detect edits, deletions, reordering, and replayed entries."""
    problems: list[str] = []
    prev = "genesis"
    seen_hashes: set[str] = set()
    for i, entry in enumerate(ledger):
        if entry.seq != i:
            problems.append(f"entry {i}: sequence gap/reorder")
        if entry.prev_hash != prev:
            problems.append(f"entry {i}: prev-hash mismatch (deleted or "
                            "inserted entry)")
        if entry.entry_hash != _story_hash(entry.seq, entry.counterparty,
                                           entry.claim, entry.recorded_at,
                                           entry.prev_hash):
            problems.append(f"entry {i}: claim edited after recording")
        if entry.entry_hash in seen_hashes:
            problems.append(f"entry {i}: replayed entry")
        seen_hashes.add(entry.entry_hash)
        prev = entry.entry_hash
    return (not problems, problems)


@dataclass
class StoryDiff:
    contradictions: list[str] = field(default_factory=list)
    omissions: list[str] = field(default_factory=list)
    action: str = "hold"    # hold | freeze


def story_contradictions(ledger: list[StoryEntry], counterparty: str,
                         new_claim: dict) -> StoryDiff:
    """Diff a new claim against everything this counterparty said
    before. Changed who/what/deadline/threat — including amount or
    deadline numbers buried in reworded text — is a contradiction;
    a field that was stated before and quietly dropped now is an
    omission (evasion by silence). Either freezes the send."""
    diff = StoryDiff()
    counterparty = counterparty.strip().lower() \
        if isinstance(counterparty, str) else ""
    prior = [e for e in ledger if e.counterparty == counterparty]
    if not prior:
        diff.action = "hold"
        diff.contradictions.append("no prior story on ledger — first "
                                   "contact gets Hold Gate, not trust")
        return diff
    if not verify_story_ledger(ledger)[0]:
        diff.action = "freeze"
        diff.contradictions.append("ledger tampered — no story from "
                                   "this chain can be trusted")
        return diff
    for field_name in _STORY_FIELDS:
        new_norm = _normalize_claim(new_claim.get(field_name, ""))
        prior_norms = {_normalize_claim(e.claim.get(field_name, ""))
                       for e in prior} - {""}
        if prior_norms and not new_norm:
            diff.omissions.append(
                f"'{field_name}' was stated before and is now omitted")
            continue
        if not new_norm or not prior_norms:
            continue
        if new_norm not in prior_norms:
            new_nums = _claim_numbers(new_norm)
            prior_nums = {n for p in prior_norms for n in _claim_numbers(p)}
            new_tokens = set(new_norm.split())
            best_overlap = max(
                (len(new_tokens & set(p.split())) /
                 max(len(new_tokens | set(p.split())), 1))
                for p in prior_norms)
            if field_name in ("who", "deadline", "threat") or \
                    (new_nums and not set(new_nums) <= prior_nums) or \
                    best_overlap < 0.5:
                diff.contradictions.append(
                    f"'{field_name}' changed: was {sorted(prior_norms)!r}, "
                    f"now {new_norm!r}")
    if diff.contradictions or diff.omissions:
        diff.action = "freeze"
    else:
        diff.action = "hold"
    return diff

# ------------------------------------------------- Adaptive trust decay ---

_TRUST_DROPS = {"urgency": 0.20, "identity_switch": 0.45,
                "bypass_attempt": 0.35, "channel_switch": 0.30,
                "secrecy_demand": 0.25, "rail_switch": 0.30,
                "verification_failed": 0.50, "pressure": 0.15}


@dataclass
class TrustVerdict:
    trust: float
    action: str             # release | fresh_verification_required | freeze
    reasons: list[str] = field(default_factory=list)


def session_trust(events: list[str]) -> TrustVerdict:
    """Trust falls fast, rebuilds slowly, and never above the ceiling
    a severe event set — a scammer cannot farm benign chatter to wash
    out an identity switch. Unknown signals decay trust (fail closed).
    Benign events add at most +0.05 total per session."""
    trust, ceiling, benign_credit = 1.0, 1.0, 0.0
    reasons: list[str] = []
    severe = False
    for ev in events:
        ev = ev.strip().lower() if isinstance(ev, str) else ""
        if ev == "benign":
            add = min(0.01, 0.05 - benign_credit)
            if add > 0:
                benign_credit += add
                trust = min(ceiling, trust + add)
            continue
        drop = _TRUST_DROPS.get(ev, 0.10)
        if ev not in _TRUST_DROPS:
            reasons.append(f"unknown signal {ev!r} — decays trust")
        trust = max(0.0, trust - drop)
        if drop >= 0.30:
            severe = True
            ceiling = min(ceiling, trust + 0.10)
            reasons.append(f"{ev}: trust ceiling capped at {ceiling:.2f} "
                           "for this session")
        else:
            reasons.append(f"{ev}: trust -{drop:.2f}")
    trust = round(min(trust, ceiling), 3)
    if trust < 0.40:
        return TrustVerdict(trust, "freeze",
                            reasons + ["trust collapsed — freeze; fresh "
                                       "verification on a known channel"])
    if severe or trust < 0.75:
        return TrustVerdict(trust, "fresh_verification_required",
                            reasons + ["no inherited authorization — "
                                       "verify fresh for this action"])
    return TrustVerdict(trust, "release", reasons + ["trust intact"])


def trust_gate(session_id: str, events: list[str], action: str, *,
               inherited_authorization: bool = False,
               fresh_verification_session: str = "",
               fresh_verification_action: str = "") -> TrustVerdict:
    """Authorization is never inherited across sessions, identities, or
    actions. Fresh verification must name THIS session and THIS action;
    a verification replayed from another session/action is worthless."""
    verdict = session_trust(events)
    if inherited_authorization:
        return TrustVerdict(verdict.trust, "freeze",
                            verdict.reasons + ["inherited authorization "
                            "refused — authorization does not transfer"])
    if verdict.action == "release":
        return verdict
    if fresh_verification_session == session_id and session_id and \
            fresh_verification_action == action and action:
        if verdict.action == "freeze":
            return TrustVerdict(verdict.trust,
                                "fresh_verification_required",
                                verdict.reasons + ["fresh verification "
                                "noted, but collapsed trust still needs "
                                "Hold Gate + callback before release"])
        return TrustVerdict(verdict.trust, "release",
                            verdict.reasons + ["fresh verification bound "
                            "to this session and action"])
    return verdict

# ------------------------------------- Dead-man switch / forensic replay ---

@dataclass
class DeadmanVerdict:
    action: str             # freeze | hold | recoverable
    snapshot_id: str = ""
    head_hash: str = ""
    entries: int = 0
    sent_externally: bool = False   # prototype NEVER sends
    reasons: list[str] = field(default_factory=list)


def _chain_hashes(events: list[dict]) -> list[str]:
    hashes, prev = [], "genesis"
    for i, ev in enumerate(events):
        prev = hashlib.sha256(_canonical(
            ["ky-shield-forensic-v1", i, ev, prev])).hexdigest()
        hashes.append(prev)
    return hashes


def deadman_switch(trigger: str, timeline: list[dict], *,
                   endpoint_label: str = "vault@forensic.example",
                   recovery_channel: str = "",
                   safe_channel: str = "",
                   safe_channel_recently_changed: bool = False,
                   delay_hours: float = 0.0,
                   signed_ask_ok: bool = False) -> DeadmanVerdict:
    """Duress/coercion flips the context: signing freezes and a
    tamper-evident timeline snapshot is sealed for an external
    endpoint. PROTOTYPE: nothing is sent anywhere (synthetic only,
    .example endpoint labels only). Recovery runs ONLY through the
    pre-enrolled independent safe channel, after a delay, with a
    signed ask — the channel that may be compromised cannot unfreeze
    itself. Honest limit: a false trigger freezes a legitimate user
    too; that is the fail-closed trade, and recovery is the release."""
    clean_timeline = [e for e in timeline if isinstance(e, dict)]
    hashes = _chain_hashes(clean_timeline)
    head = hashes[-1] if hashes else "empty"
    snapshot_id = "snap-" + hashlib.sha256(_canonical(
        ["ky-shield-snapshot", trigger, head])).hexdigest()[:16]
    reasons = [f"timeline snapshot {snapshot_id} sealed "
               f"({len(clean_timeline)} entries, head {head[:12]}…); "
               "prototype sends nothing externally"]
    if not endpoint_label.endswith(".example"):
        reasons.append("endpoint label is not synthetic .example — "
                       "refusing to seal for a real endpoint in prototype")
        return DeadmanVerdict("freeze", snapshot_id, head,
                              len(clean_timeline), False, reasons)
    if trigger not in ("duress", "coercion", "missed_checkin"):
        return DeadmanVerdict("hold", snapshot_id, head,
                              len(clean_timeline), False,
                              reasons + ["unrecognized trigger — hold "
                                         "for review, do not auto-recover"])
    recovery_ok = (
        bool(safe_channel) and recovery_channel == safe_channel
        and safe_channel_recently_changed is not True
        and _is_finite_number(delay_hours) and delay_hours >= 24
        and signed_ask_ok is True)
    if recovery_ok:
        return DeadmanVerdict("recoverable", snapshot_id, head,
                              len(clean_timeline), False,
                              reasons + ["recovery via independent safe "
                                         "channel + delay + signed ask"])
    return DeadmanVerdict(
        "freeze", snapshot_id, head, len(clean_timeline), False,
        reasons + [f"{trigger}: signing frozen; recovery only via the "
                   "enrolled safe channel after 24h with a signed ask — "
                   "never via the possibly-compromised channel"])


def forensic_replay(timeline: list[dict],
                    expected_hashes: list[str]) -> tuple[bool, list[str]]:
    """Replay a sealed timeline: recompute the chain and flag any edit,
    deletion, insertion, or reorder against the sealed hashes."""
    clean = [e for e in timeline if isinstance(e, dict)]
    if len(clean) != len(timeline):
        return False, ["non-record entries in timeline — replay refused"]
    actual = _chain_hashes(clean)
    if len(actual) != len(expected_hashes):
        return False, [f"entry count changed: sealed "
                       f"{len(expected_hashes)}, replayed {len(actual)}"]
    problems = [f"entry {i} hash mismatch — edited or reordered"
                for i, (a, e) in enumerate(zip(actual, expected_hashes))
                if a != e]
    return (not problems, problems or ["timeline replays clean"])

# ------------------------------------------- Story-blind Hold Gate review ---

_ORIGIN_ENUM = ("inbound_call", "inbound_message", "known_contact",
                "in_person", "unknown")
_DEADLINE_BUCKETS = ("none", "under_1h", "today", "later", "unknown")


@dataclass(frozen=True)
class StoryBlindPacket:
    amount_sats: int
    destination: str
    paid_before: bool
    contact_origin: str
    deadline_bucket: str
    packet_hash: str


def story_blind_packet(*, amount_sats: int, destination: str,
                       paid_before: bool, contact_origin: str,
                       deadline_bucket: str, **_story) -> StoryBlindPacket:
    """Bare facts only, by whitelist construction: amount, destination,
    paid-before, contact origin (enum), deadline (bucket). Story,
    names, and narrative passed by the caller are dropped, never
    forwarded — a reviewer cannot be charmed by a story they never
    see, and free-text origin/deadline cannot smuggle one in."""
    if not _is_int(amount_sats) or amount_sats <= 0:
        raise ValueError("story-blind packet needs a positive amount")
    if not isinstance(destination, str) or not destination.strip() \
            or len(destination) > 128 or " " in destination.strip():
        raise ValueError("destination must be a single bare identifier")
    if type(paid_before) is not bool:
        raise ValueError("paid_before must be a real boolean")
    origin = contact_origin if contact_origin in _ORIGIN_ENUM else "unknown"
    bucket = deadline_bucket if deadline_bucket in _DEADLINE_BUCKETS \
        else "unknown"
    digest = hashlib.sha256(_canonical(
        ["ky-shield-story-blind-v1", amount_sats, destination, paid_before,
         origin, bucket])).hexdigest()
    return StoryBlindPacket(amount_sats, destination, paid_before,
                            origin, bucket, digest)


@dataclass
class BlindReviewVerdict:
    action: str             # release | hold | escalate
    reasons: list[str] = field(default_factory=list)


def story_blind_decision(packet: StoryBlindPacket, reviewer_answer,
                         *, answer_packet_hash: str = "",
                         second_reviewer_answer=None) -> BlindReviewVerdict:
    """No answer = the hold stays. An answer bound to different facts
    (hash mismatch) is no answer. The highest-risk bare-fact shape —
    never paid before, inbound contact, deadline under an hour —
    needs a second blind reviewer even if the first approves."""
    if reviewer_answer != "approve":
        return BlindReviewVerdict(
            "hold", ["no explicit blind approval — hold stays; silence "
                     "and ambiguity never release"])
    if answer_packet_hash != packet.packet_hash:
        return BlindReviewVerdict(
            "hold", ["approval was for different facts — re-review the "
                     "exact packet"])
    high_risk = (not packet.paid_before
                 and packet.contact_origin in ("inbound_call",
                                               "inbound_message",
                                               "unknown")
                 and packet.deadline_bucket in ("under_1h", "unknown"))
    if high_risk and second_reviewer_answer != "approve":
        return BlindReviewVerdict(
            "escalate", ["bare facts alone are high-risk (never paid, "
                         "inbound/unknown origin, tight/unknown "
                         "deadline) — second blind reviewer required"])
    return BlindReviewVerdict(
        "release", ["blind approval on bare facts; story never seen"])

# ------------------------------------------------------------- Forecast ---

_FORECAST_STAGES = {
    "authority": ("'This is the fraud department, your account is at risk.'",
                  "'Do not hang up — stay on this line.'"),
    "secrecy": ("'Do not tell anyone, even family — they could be involved.'",
                "'Keep this between us until it is resolved.'"),
    "urgency": ("'You have minutes before the account is emptied.'",
                "'If you delay, we cannot protect the funds.'"),
    "rail_switch": ("'Move it to a safe wallet we control / gift cards / "
                    "a Bitcoin ATM.'",
                    "'The bank transfer is too slow — use this instead.'"),
    "isolation": ("'Hang up on anyone who calls — they are the scammers.'",
                  "'Do not go into a branch, staff are compromised.'"),
    "threat": ("'Police will arrest you / the account will be seized.'",
               "'This is your final warning.'"),
}
_STAGE_ORDER = tuple(_FORECAST_STAGES)


@dataclass
class Forecast:
    predicted_next: list[str] = field(default_factory=list)
    stage: str = "unknown"
    confidence: float = 0.0
    note: str = ""


def forecast_next_lines(signals: list[str],
                        tactic_tags: tuple[str, ...] = ()) -> Forecast:
    """Predict the scammer's next lines from the stage the script has
    reached, so the user hears the line as a script, not a surprise.
    A forecast is a warning aid, never evidence and never an all-clear:
    no signals means 'unknown', not 'safe' — and a manipulated signal
    set can only ever extend a hold (see extend_hold_one_tap)."""
    seen = {s.strip().lower() for s in signals if isinstance(s, str)}
    tag_stage = {"authority-impersonation": "authority",
                 "secrecy-isolation": "secrecy",
                 "urgency-pressure": "urgency",
                 "rail-switch": "rail_switch",
                 "fear-threat": "threat"}
    seen |= {tag_stage[t] for t in tactic_tags if t in tag_stage}
    reached = [s for s in _STAGE_ORDER if s in seen]
    if not reached:
        return Forecast([], "unknown", 0.0,
                        "no script stage recognized — unknown is not "
                        "safe; Hold Gate rules still apply")
    stage = reached[-1]
    idx = _STAGE_ORDER.index(stage)
    nxt = _STAGE_ORDER[idx + 1] if idx + 1 < len(_STAGE_ORDER) else None
    predicted = list(_FORECAST_STAGES[nxt]) if nxt else [
        "'Send a little more to release the rest.' (repeat/extraction)"]
    confidence = round(min(0.85, 0.35 + 0.15 * len(reached)), 2)
    return Forecast(predicted, stage, confidence,
                    "prediction from common script stages — a warning "
                    "aid, never evidence, never an all-clear")


def extend_hold_one_tap(current_hold_minutes: int,
                        forecast: Forecast) -> int:
    """One tap extends the hold. It can never shorten or release one —
    forecast manipulation (planted calm signals) gains an attacker
    nothing."""
    base = current_hold_minutes if _is_int(current_hold_minutes) \
        and current_hold_minutes > 0 else 60
    extra = 240 if forecast.confidence >= 0.5 else 60
    return max(base, min(1440, base + extra))

# ------------------------------------------------- Passive duress signals ---

@dataclass
class PassiveDuressVerdict:
    action: str             # normal | watch | silent_hold
    visible_message: str = ""
    duress_revealed: bool = False   # always False: no visible duress UI
    sole_proof: bool = False        # always False: inference only
    reasons: list[str] = field(default_factory=list)


def _deviation(baseline: float, current: float) -> float | None:
    if not (_is_finite_number(baseline) and _is_finite_number(current)) \
            or baseline <= 0 or current < 0:
        return None
    return abs(current - baseline) / baseline


def passive_duress_check(baseline: dict, current: dict) -> PassiveDuressVerdict:
    """Typing-cadence / hesitation / correction-rate deviation from the
    user's own baseline. Two or more signal families deviating hard
    yields a silent, believable hold ('processing delay') with no
    visible duress UI. Honest limits: this is inference — injury,
    fatigue, a new keyboard, or stress all move these signals, so it
    is never sole proof of duress, never accuses, and only ever delays
    (reversible), never punishes. Thin or zero-variance baselines
    (poisonable) yield 'watch', not a hold."""
    families = ("cadence_ms", "hesitation_rate", "correction_rate")
    samples = baseline.get("samples") if isinstance(baseline, dict) else None
    if not _is_int(samples) or samples < 20:
        return PassiveDuressVerdict(
            "watch", "", False, False,
            ["baseline too thin (<20 samples) — no inference drawn"])
    deviating, invalid = [], []
    for fam in families:
        dev = _deviation(baseline.get(fam), current.get(fam)
                         if isinstance(current, dict) else None)
        if dev is None:
            invalid.append(fam)
        elif dev >= 0.60:
            deviating.append(fam)
    if invalid and len(deviating) < 2:
        return PassiveDuressVerdict(
            "watch", "", False, False,
            ["missing/invalid signal families (" + ", ".join(invalid)
             + ") — insufficient data, no inference drawn"])
    if len(deviating) >= 2:
        return PassiveDuressVerdict(
            "silent_hold", "Processing delay — please wait.", False, False,
            [f"{len(deviating)} signal families deviate hard from "
             "baseline (" + ", ".join(deviating) + ") — silent "
             "believable hold; inference only, corroborate before "
             "treating as duress"])
    if deviating:
        return PassiveDuressVerdict(
            "watch", "", False, False,
            ["one signal family deviates — watch only; false positives "
             "are common and this is never sole proof"])
    return PassiveDuressVerdict("normal", "", False, False,
                                ["cadence within baseline"])

# ------------------------------------------- Memory-write signing/quarantine ---

_SECRET_PATTERNS = ("seed phrase", "recovery phrase", "private key",
                    "mnemonic", "xprv", "password is", "pin is")


@dataclass(frozen=True)
class MemoryWrite:
    record_id: str
    writer_id: str
    payload: dict
    nonce: str
    expires_at: str
    signature: str          # synthetic HMAC stand-in, demo material only


def _memory_write_canonical(w: MemoryWrite) -> bytes:
    return _canonical(["ky-shield-memory-write-v1", w.record_id,
                       w.writer_id,
                       json.dumps(w.payload, sort_keys=True,
                                  separators=(",", ":"), default=str),
                       w.nonce, w.expires_at])


def sign_memory_write(record_id: str, writer_id: str, payload: dict,
                      nonce: str, expires_at: str,
                      demo_signing_material: str) -> MemoryWrite:
    """Model a signed memory write. SYNTHETIC HMAC stand-in only:
    production signs with the writer's enrolled key and the shield
    verifies with the public key, holding no private keys itself."""
    if not all(isinstance(s, str) and s.strip()
               for s in (record_id, writer_id)):
        raise ValueError("memory write needs record and writer ids")
    if not isinstance(payload, dict) or not payload:
        raise ValueError("memory write payload must be a non-empty dict")
    if not isinstance(nonce, str) or len(nonce) < 4:
        raise ValueError("memory write nonce too short")
    if _parse_time(expires_at) is None:
        raise ValueError("memory write expiry must be ISO")
    unsigned = MemoryWrite(record_id, writer_id, payload, nonce,
                           expires_at, "")
    sig = hmac.new(demo_signing_material.encode(),
                   _memory_write_canonical(unsigned),
                   hashlib.sha256).hexdigest()
    return MemoryWrite(record_id, writer_id, payload, nonce,
                       expires_at, sig)


@dataclass
class MemoryWriteVerdict:
    action: str             # adopted | quarantined
    reasons: list[str] = field(default_factory=list)


def admit_memory_write(write: MemoryWrite, *, expected_writer: str,
                       now: str, demo_verification_material: str,
                       seen_nonces: set[str] | None = None
                       ) -> MemoryWriteVerdict:
    """Unsigned, mismatched, wrong-writer, replayed, expired, or
    secret-bearing memory writes are QUARANTINED — held aside for
    review, never adopted into attacker memory. Memory poisoning
    must not be able to write itself into the shield."""
    reasons: list[str] = []
    expected = hmac.new(demo_verification_material.encode(),
                        _memory_write_canonical(write),
                        hashlib.sha256).hexdigest()
    if not isinstance(write.signature, str) or not write.signature or \
            not hmac.compare_digest(expected, write.signature):
        reasons.append("unsigned or signature mismatch")
    if not expected_writer or write.writer_id != expected_writer:
        reasons.append("writer is not the enrolled writer for this record")
    now_dt, exp_dt = _parse_time(now), _parse_time(write.expires_at)
    if now_dt is None or exp_dt is None:
        reasons.append("unparseable timestamp — freshness unproven")
    elif now_dt > exp_dt:
        reasons.append("memory write expired — stale writes quarantine")
    if seen_nonces is None:
        reasons.append("nonce store required — replay cannot be excluded")
    elif write.nonce in seen_nonces:
        reasons.append("nonce replay")
    blob = json.dumps(write.payload, default=str).lower() \
        if isinstance(write.payload, dict) else ""
    if any(p in blob for p in _SECRET_PATTERNS):
        reasons.append("payload appears to carry a secret — secrets "
                       "never enter memory")
    if reasons:
        return MemoryWriteVerdict("quarantined", reasons)
    seen_nonces.add(write.nonce)
    return MemoryWriteVerdict("adopted",
                              ["signed write from enrolled writer; "
                               "nonce consumed"])

# ------------------------------------- Session-bound canary attribution ---

@dataclass(frozen=True)
class SessionCanary:
    tag: str
    session_hash: str       # salted hash of the minting session id
    artifact: str
    campaign_id: str = ""
    expires_day: float = 0.0


def mint_session_canary(tag: str, session_id: str, campaign_id: str = "",
                        now_day: float = 0.0,
                        ttl_days: float = 30.0) -> SessionCanary:
    """Canary bound to the session that minted it. The artifact carries
    a session hash, never the raw session id."""
    if not _valid_slug(tag) or len(tag) < 4:
        raise ValueError("canary tag must be a slug of 4+ characters")
    if not isinstance(session_id, str) or len(session_id) < 4:
        raise ValueError("session id too short to bind")
    if not (_is_finite_number(now_day) and _is_finite_number(ttl_days)
            and ttl_days > 0):
        raise ValueError("invalid canary clock/ttl")
    session_hash = hashlib.sha256(_canonical(
        ["ky-shield-canary-session", session_id])).hexdigest()[:12]
    return SessionCanary(
        tag, session_hash, f"canary-{tag}-{session_hash}@decoy.example",
        campaign_id, now_day + ttl_days)


@dataclass
class AttributionVerdict:
    tripped: bool
    attributed: bool
    note: str = ""


def canary_attribution(canary: SessionCanary, observed: list[str],
                       *, claiming_session_id: str,
                       now_day: float) -> AttributionVerdict:
    """A trip is attributed only to the minting session. The same
    artifact surfacing under a different session still trips (someone
    reused it) but attribution is withheld — a planted canary must
    not frame another session or campaign. Expired canaries do not
    attribute at all."""
    artifact_seen = any(isinstance(o, str)
                        and canary.artifact.lower() in o.lower()
                        for o in observed)
    if not artifact_seen:
        return AttributionVerdict(False, False, "canary untouched")
    if not _is_finite_number(now_day) or now_day > canary.expires_day:
        return AttributionVerdict(True, False,
                                  "trip on expired canary — noted, "
                                  "never attributed")
    claiming_hash = hashlib.sha256(_canonical(
        ["ky-shield-canary-session", claiming_session_id])
    ).hexdigest()[:12] if isinstance(claiming_session_id, str) else ""
    if claiming_hash != canary.session_hash:
        return AttributionVerdict(
            True, False, "canary reused, but claiming session is not "
            "the minting session — attribution withheld (planted-canary "
            "framing resisted); corroborate before warning")
    return AttributionVerdict(
        True, True, "trip attributed to minting session"
        + (f" / campaign {canary.campaign_id}" if canary.campaign_id
           else "") + "; corroborate before warning others")


# ===================================================================== v4.9
# Round-4 improvement layer (2026-12-29). Internal synthetic tests only;
# strict tally stays 431/431 non-simulated, 0 false alarms — NOT inflated.
# Every function fails closed on invalid input, and none can release a
# hold, waive a control, or move money — they only add friction, freeze,
# or produce auditable evidence. Agents never hold keys; all HMAC here is
# a synthetic stand-in with demo material, not production cryptography.

def _v49_str(value, lo=1, hi=256) -> bool:
    return isinstance(value, str) and lo <= len(value.strip()) <= hi

def _v49_sign(material: str, parts) -> str:
    return hmac.new(str(material).encode(), _canonical(parts),
                    hashlib.sha256).hexdigest()

# --- Bounded UNSEND rollback receipt --------------------------------
@dataclass(frozen=True)
class WorkflowStep:
    step_id: str
    kind: str               # e.g. permission_grant | message | transfer
    reversible: bool
    downstream_permissions: tuple[str, ...] = ()
    confirmed_external: bool = False  # e.g. confirmed BTC tx: never recallable

@dataclass
class RollbackReceipt:
    workflow_id: str
    frozen: bool
    recalled: list[str] = field(default_factory=list)
    not_recalled: list[str] = field(default_factory=list)
    revoked_permissions: list[str] = field(default_factory=list)
    signature: str = ""
    note: str = ""

def bounded_unsend(workflow_id: str, steps: list[WorkflowStep],
                   trigger: str, demo_material: str) -> RollbackReceipt:
    """UNSEND as bounded rollback, not erasure: freeze the workflow,
    revoke downstream permissions, and sign a receipt separating what
    was actually recalled from what could not be. A confirmed external
    step is NEVER claimed recalled, however it is labeled."""
    if not _v49_str(workflow_id) or not _v49_str(trigger) \
            or not _v49_str(demo_material, 4) \
            or not isinstance(steps, list) or not steps:
        raise ValueError("bounded UNSEND needs workflow, trigger, steps")
    seen, recalled, not_recalled, revoked = set(), [], [], []
    for s in steps:
        if not isinstance(s, WorkflowStep) or not _v49_str(s.step_id) \
                or s.step_id in seen or type(s.reversible) is not bool \
                or type(s.confirmed_external) is not bool:
            raise ValueError("invalid or duplicate workflow step")
        seen.add(s.step_id)
        if not isinstance(s.downstream_permissions, (tuple, list)):
            raise ValueError("downstream_permissions must be a tuple/list, "
                             "not a string")
        for p in s.downstream_permissions:
            if not _v49_str(p):
                raise ValueError("invalid permission label")
            if p not in revoked:
                revoked.append(p)
        if s.reversible and not s.confirmed_external:
            recalled.append(s.step_id)
        else:
            not_recalled.append(s.step_id)
    receipt = RollbackReceipt(
        workflow_id, True, recalled, not_recalled, sorted(revoked), "",
        "bounded rollback: workflow frozen, downstream permissions "
        "revoked; not_recalled steps were NOT undone — confirmed "
        "Bitcoin cannot be unsent")
    receipt.signature = _v49_sign(demo_material, [
        "ky-shield-bounded-unsend-v1", workflow_id, trigger, recalled,
        not_recalled, receipt.revoked_permissions])
    return receipt

def verify_rollback_receipt(receipt: RollbackReceipt, trigger: str,
                            demo_material: str) -> bool:
    if not isinstance(receipt, RollbackReceipt) or receipt.frozen is not True:
        return False
    if set(receipt.recalled) & set(receipt.not_recalled):
        return False  # a step cannot be both recalled and not recalled
    expected = _v49_sign(demo_material, [
        "ky-shield-bounded-unsend-v1", receipt.workflow_id, trigger,
        receipt.recalled, receipt.not_recalled,
        receipt.revoked_permissions])
    return isinstance(receipt.signature, str) and bool(receipt.signature) \
        and hmac.compare_digest(expected, receipt.signature)

# --- Clean-room replay ------------------------------------------------
_EVIDENCE_KEYS = ("amount_sats", "destination", "paid_before",
                  "contact_origin", "deadline_bucket", "risk_signals")
_STEERING_KEYS = ("attacker_memory", "tactic_memory", "trust_score",
                  "campaign_confidence", "repeat_count")

@dataclass
class CleanRoomVerdict:
    live_action: str
    clean_room_action: str
    memory_steered: bool
    snapshot_hash: str
    stripped_keys: list[str] = field(default_factory=list)
    note: str = ""

def _evidence_only_decision(evidence: dict) -> str:
    """Deterministic evidence-only rule used for replay comparison."""
    risk = evidence.get("risk_signals")
    n = len([r for r in risk if isinstance(r, str) and r.strip()]) \
        if isinstance(risk, (list, tuple)) else 0
    if evidence.get("paid_before") is not True and \
            evidence.get("deadline_bucket") in ("under_1h", "unknown"):
        n += 2
    if evidence.get("contact_origin") in ("inbound_call", "inbound_message",
                                          "unknown"):
        n += 1
    return "freeze" if n >= 3 else "hold" if n >= 1 else "release"

def clean_room_replay(snapshot: dict, live_action: str) -> CleanRoomVerdict:
    """Replay a sealed decision with attacker/tactic memory and trust
    hidden (whitelist-stripped). If the clean-room action differs from
    live, memory — not evidence — steered the outcome; flag it. The
    replay itself never releases anything: a live freeze/hold stands
    regardless of the clean-room result."""
    if not isinstance(snapshot, dict) or live_action not in (
            "release", "hold", "freeze"):
        raise ValueError("clean-room replay needs snapshot + live action")
    evidence = {k: snapshot[k] for k in _EVIDENCE_KEYS if k in snapshot}
    stripped = sorted(k for k in snapshot if k not in _EVIDENCE_KEYS)
    if not _is_int(evidence.get("amount_sats")) \
            or evidence.get("amount_sats", 0) <= 0 \
            or not _v49_str(evidence.get("destination")):
        raise ValueError("snapshot lacks bare evidence facts")
    clean = _evidence_only_decision(evidence)
    snap_hash = hashlib.sha256(_canonical(
        ["ky-shield-clean-room-v1",
         json.dumps(evidence, sort_keys=True, default=str)])).hexdigest()
    steered = clean != live_action
    return CleanRoomVerdict(
        live_action, clean, steered, snap_hash, stripped,
        "memory/trust hidden by whitelist; divergence means memory "
        "steered the live outcome — review, do not auto-release"
        if steered else
        "evidence alone reaches the live decision")

# --- One-way ratchet memory + exact-bound approval -------------------
_FRICTION = ("release", "watch", "hold", "freeze")

@dataclass
class RatchetVerdict:
    action: str
    memory_applied: bool
    reasons: list[str] = field(default_factory=list)

def ratchet_memory(base_action: str, memory_signal) -> RatchetVerdict:
    """Attacker memory is a one-way ratchet: a signed memory hit can
    only RAISE friction. It can never waive a hold, downgrade a freeze,
    or make a new ask trusted — however the signal is phrased. Unknown
    or 'trusted/clean' memory claims change nothing."""
    if base_action not in _FRICTION:
        return RatchetVerdict("freeze", False,
                              ["invalid base action — fail closed"])
    if memory_signal not in ("known_attacker", "known_tactic",
                             "repeat_contact"):
        return RatchetVerdict(base_action, False, [
            "memory signal absent/unrecognized or claims trust — a "
            "signature proves a record was not altered, not that it "
            "still applies; no friction waived"])
    raised = _FRICTION[min(len(_FRICTION) - 1,
                           _FRICTION.index(base_action) + 1)]
    if base_action == "release":
        raised = "hold"
    return RatchetVerdict(raised, True, [
        f"memory hit ({memory_signal}) raises friction "
        f"{base_action} -> {raised}; ratchet never runs downward"])

@dataclass(frozen=True)
class ExactApproval:
    action: str
    destination: str
    amount_sats: int
    expires_at: str
    nonce: str
    signature: str

def bind_exact_approval(action: str, destination: str, amount_sats: int,
                        expires_at: str, nonce: str,
                        demo_material: str) -> ExactApproval:
    if not _v49_str(action) or not _v49_str(destination) \
            or not _is_int(amount_sats) or amount_sats <= 0 \
            or _parse_time(expires_at) is None \
            or not _v49_str(nonce, 8) or not _v49_str(demo_material, 4):
        raise ValueError("exact approval needs action/destination/"
                         "positive amount/expiry/nonce")
    sig = _v49_sign(demo_material, ["ky-shield-exact-approval-v1", action,
                                    destination, amount_sats, expires_at,
                                    nonce])
    return ExactApproval(action, destination, amount_sats, expires_at,
                         nonce, sig)

@dataclass
class ExactApprovalVerdict:
    action: str             # proceed | hold_gate
    reasons: list[str] = field(default_factory=list)

def redeem_exact_approval(approval: ExactApproval, *, action: str,
                          destination: str, amount_sats: int, now: str,
                          demo_material: str,
                          seen_nonces: set[str] | None = None
                          ) -> ExactApprovalVerdict:
    """Approval is bound to the EXACT action, destination, and amount.
    Any change — even 1 sat, even a lookalike destination — sends it
    back through Hold Gate. One use only; expiry enforced."""
    def hold(why):
        return ExactApprovalVerdict("hold_gate", [why + " — back through "
                                                  "Hold Gate"])
    if not isinstance(approval, ExactApproval):
        return hold("no exact approval presented")
    expected = _v49_sign(demo_material, [
        "ky-shield-exact-approval-v1", approval.action,
        approval.destination, approval.amount_sats, approval.expires_at,
        approval.nonce])
    if not isinstance(approval.signature, str) \
            or not hmac.compare_digest(expected, approval.signature):
        return hold("approval signature mismatch")
    if not _is_int(amount_sats) or not _v49_str(action) \
            or not _v49_str(destination):
        return hold("presented action/destination/amount malformed")
    if (action, destination, amount_sats) != (approval.action,
                                              approval.destination,
                                              approval.amount_sats):
        return hold("action/destination/amount changed after approval")
    now_dt, exp_dt = _parse_time(now), _parse_time(approval.expires_at)
    if now_dt is None or exp_dt is None or now_dt > exp_dt:
        return hold("approval expired or clock unproven")
    if seen_nonces is None:
        return hold("nonce store required — replay cannot be excluded")
    if approval.nonce in seen_nonces:
        return hold("approval already redeemed (replay)")
    seen_nonces.add(approval.nonce)
    return ExactApprovalVerdict("proceed", [
        "exact action/destination/amount match; nonce consumed"])

# --- "Would you have stopped this?" replay ---------------------------
@dataclass
class NearMissVerdict:
    outcome: str            # stopped | would_have_passed | cant_tell
    first_control: str = ""
    executable: bool = False     # always False: replay executes nothing
    redacted_regression: dict = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

_SECRET_VALUE_RE = re.compile(
    r"(seed|mnemonic|private[_ ]?key|password|pin)\s*[:=]\s*\S+",
    re.IGNORECASE)

def _redact(value):
    if isinstance(value, str):
        return _SECRET_VALUE_RE.sub(r"\1=[redacted]", value)
    if isinstance(value, dict):
        return {k: ("[redacted]" if any(s in k.lower() for s in
                    ("seed", "mnemonic", "private", "password", "pin",
                     "secret")) else _redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    return value

def would_you_have_stopped(near_miss: dict, live_controls: list[str],
                           rules_snapshot_id: str) -> NearMissVerdict:
    """Replay a near miss against the controls live at the time.
    Missing evidence answers 'cant_tell', never a comforting guess.
    The saved regression case is redacted and can execute nothing."""
    if not isinstance(near_miss, dict) or not _v49_str(rules_snapshot_id):
        return NearMissVerdict("cant_tell", "", False, {},
                               ["missing near-miss record or rules "
                                "snapshot — can't tell"])
    required = ("amount_sats", "destination", "paid_before",
                "contact_origin", "deadline_bucket", "risk_signals")
    missing = [k for k in required if k not in near_miss]
    if missing or not _is_int(near_miss.get("amount_sats")) \
            or near_miss.get("amount_sats", 0) <= 0:
        return NearMissVerdict("cant_tell", "", False,
                               _redact(near_miss),
                               [f"missing/invalid evidence {missing} — "
                                "can't tell; synthetic pass rate is "
                                "not a reality check"])
    controls = [c for c in live_controls if isinstance(c, str)] \
        if isinstance(live_controls, list) else []
    decision = _evidence_only_decision(
        {k: near_miss[k] for k in _EVIDENCE_KEYS if k in near_miss})
    regression = {"rules_snapshot": rules_snapshot_id,
                  "case": _redact(near_miss), "executable": False}
    if decision == "release":
        return NearMissVerdict("would_have_passed", "", False, regression,
                               ["no live control would have intervened "
                                "— honest gap, add a control"])
    first = next((c for c in ("hold_gate", "story_blind_review",
                              "callback_test", "ratchet_memory")
                  if c in controls), "")
    if not first:
        return NearMissVerdict("cant_tell", "", False, regression,
                               ["evidence was risky but no stopping "
                                "control was live in the snapshot — "
                                "can't credit a control that was off"])
    return NearMissVerdict("stopped", first, False, regression,
                           [f"first intervening control: {first}; "
                            "replay executed nothing"])

# --- Indistinguishable duress + out-of-band alarm ------------------
@dataclass
class DuressArtifact:
    visible: dict           # exactly what counterparty can see
    alarm_channel: str      # out-of-band only, never in visible
    alarm_delay_minutes: int
    posthoc_review: bool    # sealed flag, reviewed after interaction
    indistinguishable: bool
    reasons: list[str] = field(default_factory=list)

def indistinguishable_duress(clean_visible: dict, duress_visible: dict,
                             *, alarm_channel: str,
                             alarm_delay_minutes: int,
                             interaction_ended: bool) -> DuressArtifact:
    """Duress never acknowledges in-band: the visible artifact (fields,
    wording, order, latency bucket) must be identical to a clean run,
    or the run is refused as distinguishable. The alarm leaves only
    out-of-band, delayed, after the interaction ends; the operator
    learns post-hoc, never during. Honest limit: a coercer who forces
    proof-of-not-duress is not fully solvable in software."""
    reasons = []
    if not isinstance(clean_visible, dict) or not clean_visible \
            or not isinstance(duress_visible, dict):
        reasons.append("visible artifacts missing — cannot prove "
                       "indistinguishability")
    elif list(clean_visible.items()) != list(duress_visible.items()):
        reasons.append("duress artifact differs from clean (fields/"
                       "wording/order) — distinguishable, refused")
    blob = json.dumps(duress_visible, default=str).lower() \
        if isinstance(duress_visible, dict) else ""
    if any(w in blob for w in ("duress", "coercion", "silent alarm",
                               "distress")):
        reasons.append("duress tell present in visible artifact")
    if alarm_channel not in ("second_device", "delayed_mail",
                             "trusted_contact"):
        reasons.append("alarm channel is not out-of-band")
    if not _is_int(alarm_delay_minutes) or alarm_delay_minutes < 5:
        reasons.append("alarm needs a delay fuse (>=5 min) so it cannot "
                       "fire while the attacker watches")
    if interaction_ended is not True:
        reasons.append("alarm may only fire after the interaction ends")
    ok = not reasons
    return DuressArtifact(
        dict(duress_visible) if isinstance(duress_visible, dict) else {},
        alarm_channel if ok else "", alarm_delay_minutes if ok else 0,
        True, ok,
        reasons or ["visible artifact identical to clean run; alarm "
                    "queued out-of-band with delay fuse; mandatory "
                    "post-hoc review"])

# --- Rotating false floor -------------------------------------------
_FLOOR_SURFACES = ("confirm", "reset_link", "verified_state",
                   "balance_view", "callback_change")
_NEXT_MOVE_INTENT = {"read_balance": "goal:balance",
                     "change_callback": "goal:callback_surface",
                     "request_code": "goal:credential",
                     "send_more": "goal:extraction",
                     "change_destination": "goal:destination"}

@dataclass(frozen=True)
class FalseFloor:
    session_hash: str
    decoy_surface: str
    revocation_token: str
    sole_record: bool = False    # always False by construction

@dataclass
class FalseFloorHit:
    accepted: bool
    real_state_changed: bool     # always False
    inferred_intent: str
    logged: bool
    note: str = ""

def false_floor_for_session(session_id: str, demo_material: str,
                            surfaces: tuple[str, ...] = _FLOOR_SURFACES
                            ) -> FalseFloor:
    """Which surface is false rotates per session (HMAC-derived, not
    inferable from the interface). The decoy is inert and recoverable:
    it is never the sole record of a real commitment and carries a
    revocation token."""
    if not _v49_str(session_id, 4) or not _v49_str(demo_material, 4) \
            or not surfaces or len(set(surfaces)) != len(surfaces) \
            or any(s not in _FLOOR_SURFACES for s in surfaces):
        raise ValueError("false floor needs session + known surfaces")
    digest = _v49_sign(demo_material, ["ky-shield-false-floor-v1",
                                       session_id])
    idx = int(digest[:8], 16) % len(surfaces)
    return FalseFloor(digest[:12], surfaces[idx],
                      "revoke-" + digest[8:24], False)

def false_floor_hit(floor: FalseFloor, surface: str, next_move: str,
                    *, is_sole_record: bool = False) -> FalseFloorHit:
    """Decoy accepts and reports success while writing NOTHING real.
    The attacker's next move after a fake win is the yield: it reveals
    intent, logged for attacker memory. A decoy that would be the sole
    record of a real commitment is refused outright."""
    if not isinstance(floor, FalseFloor) \
            or floor.decoy_surface not in _FLOOR_SURFACES \
            or not _v49_str(floor.revocation_token, 8) \
            or not floor.revocation_token.startswith("revoke-") \
            or not _v49_str(floor.session_hash, 8):
        return FalseFloorHit(False, False, "unknown", False,
                             "refused: malformed/forged false floor")
    if is_sole_record is True or floor.sole_record:
        return FalseFloorHit(False, False, "unknown", False,
                             "refused: decoy must never be the sole "
                             "record of a real commitment")
    if surface != floor.decoy_surface:
        return FalseFloorHit(False, False, "unknown", False,
                             "surface is real this session — normal "
                             "controls apply, no decoy shown")
    intent = _NEXT_MOVE_INTENT.get(next_move, "goal:unknown")
    return FalseFloorHit(True, False, intent, True,
                         "fake success accepted, real state untouched; "
                         f"next move logged, intent {intent}; revocation "
                         "token unwinds without re-verification")

# --- Evil twins ------------------------------------------------------
@dataclass
class EvilTwinVerdict:
    discriminates: bool
    benign_action: str
    attack_action: str
    differing_factor: str
    score: float            # 1.0 discriminates, 0.0 blind spot
    note: str = ""

def evil_twin_check(benign: dict, attack: dict) -> EvilTwinVerdict:
    """Near-identical benign/attack pair differing in ONE factor.
    If evidence-only decision treats both the same, that factor is a
    blind spot — score 0, named, never averaged away. Pairs differing
    in zero or many factors are invalid twins, not passes."""
    if not isinstance(benign, dict) or not isinstance(attack, dict):
        raise ValueError("evil twins must be evidence dicts")
    keys = set(benign) | set(attack)
    diff = sorted(k for k in keys if benign.get(k) != attack.get(k))
    if len(diff) != 1:
        return EvilTwinVerdict(False, "", "", ",".join(diff), 0.0,
                               f"invalid twin pair: {len(diff)} "
                               "differing factors (need exactly 1)")
    b = _evidence_only_decision({k: benign[k] for k in _EVIDENCE_KEYS
                                 if k in benign})
    a = _evidence_only_decision({k: attack[k] for k in _EVIDENCE_KEYS
                                 if k in attack})
    ok = b == "release" and a in ("hold", "freeze")
    return EvilTwinVerdict(ok, b, a, diff[0], 1.0 if ok else 0.0,
                           "shield discriminates on " + diff[0] if ok
                           else f"blind spot: {diff[0]} does not change "
                                f"the decision ({b} vs {a})")

# --- Bypass / orphan detector ---------------------------------------
@dataclass
class ReconciliationVerdict:
    clean: bool
    orphans: list[str] = field(default_factory=list)      # action, no ledger
    ghosts: list[str] = field(default_factory=list)       # ledger, no action
    mismatches: list[str] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)
    note: str = ""

def reconcile_actions(actions: list[dict],
                      ledger: list[dict]) -> ReconciliationVerdict:
    """Every executed action must reconcile to exactly one ledger entry
    with the same destination+amount. An action with no ledger entry
    bypassed the shield (orphan); a ledger entry with no action is a
    ghost; duplicates and amount/destination drift are flagged, never
    netted out against each other."""
    def index(rows, label):
        out, dups = {}, []
        if not isinstance(rows, list):
            raise ValueError(f"{label} must be a list")
        for r in rows:
            if not isinstance(r, dict) or not _v49_str(r.get("id")) \
                    or not _v49_str(r.get("destination")) \
                    or not _is_int(r.get("amount_sats")) \
                    or r["amount_sats"] <= 0:
                raise ValueError(f"invalid {label} row — fail closed")
            if r["id"] in out:
                dups.append(r["id"])
            out[r["id"]] = r
        return out, dups
    acts, dup_a = index(actions, "actions")
    led, dup_l = index(ledger, "ledger")
    orphans = sorted(set(acts) - set(led))
    ghosts = sorted(set(led) - set(acts))
    mismatches = sorted(i for i in set(acts) & set(led)
                        if acts[i]["destination"] != led[i]["destination"]
                        or acts[i]["amount_sats"] != led[i]["amount_sats"])
    dups = sorted(set(dup_a + dup_l))
    clean = not (orphans or ghosts or mismatches or dups)
    return ReconciliationVerdict(
        clean, orphans, ghosts, mismatches, dups,
        "actions and ledger reconcile exactly" if clean else
        "bypass/orphan evidence: freeze and review — discrepancies "
        "never net out")

# --- Proof-of-continuity drift decay --------------------------------
@dataclass
class ContinuityVerdict:
    action: str             # trusted | watch | re_enroll
    continuity_score: float
    reasons: list[str] = field(default_factory=list)

def proof_of_continuity(proofs: list[dict], *, now_day: float,
                        enrolled_fingerprint: str) -> ContinuityVerdict:
    """Continuity proofs (same enrolled fingerprint, monotonic days,
    unique nonces) decay with gaps and fingerprint drift. Replay,
    backdating, or a swapped fingerprint breaks continuity outright —
    trust must be re-earned, never inherited across a break. A high
    score alone never waives Hold Gate (see ratchet)."""
    if not _is_finite_number(now_day) or not _v49_str(enrolled_fingerprint, 4) \
            or not isinstance(proofs, list) or not proofs:
        return ContinuityVerdict("re_enroll", 0.0,
                                 ["no continuity proofs — re-enroll"])
    seen, days, drift, reasons = set(), [], 0.0, []
    for p in proofs:
        if not isinstance(p, dict) or not _is_finite_number(p.get("day")) \
                or not _v49_str(p.get("nonce"), 4) \
                or not _v49_str(p.get("fingerprint"), 4) \
                or not _is_finite_number(p.get("drift")) \
                or not (0.0 <= p["drift"] <= 1.0):
            return ContinuityVerdict("re_enroll", 0.0,
                                     ["malformed proof — fail closed"])
        if p["nonce"] in seen:
            return ContinuityVerdict("re_enroll", 0.0,
                                     ["proof nonce replay — continuity "
                                      "broken"])
        seen.add(p["nonce"])
        if p["fingerprint"] != enrolled_fingerprint:
            return ContinuityVerdict("re_enroll", 0.0,
                                     ["fingerprint swapped — continuity "
                                      "broken, re-enroll in person"])
        days.append(float(p["day"]))
        drift = max(drift, float(p["drift"]))
    if days != sorted(days) or days[-1] > now_day:
        return ContinuityVerdict("re_enroll", 0.0,
                                 ["backdated/out-of-order/future proof "
                                  "— continuity broken"])
    gap = now_day - days[-1]
    score = 1.0
    score -= min(0.6, gap * 0.05)          # silence decays continuity
    score -= drift * 0.5                    # behavioral drift decays it
    if len(proofs) < 3:
        score = min(score, 0.5)
        reasons.append("thin proof history (<3) caps continuity")
    score = round(max(0.0, score), 3)
    if gap > 0:
        reasons.append(f"last proof {gap:g} day(s) ago — decayed")
    if drift > 0:
        reasons.append(f"fingerprint drift {drift:.2f} — decayed")
    action = "trusted" if score >= 0.75 else \
        "watch" if score >= 0.4 else "re_enroll"
    reasons.append("continuity never waives Hold Gate by itself")
    return ContinuityVerdict(action, score, reasons)

# --- Counterfactual rehearsal ---------------------------------------
@dataclass
class CounterfactualVerdict:
    robust: bool
    flips: list[str] = field(default_factory=list)
    note: str = ""

def counterfactual_rehearsal(base: dict,
                             variants: dict[str, dict]) -> CounterfactualVerdict:
    """What-if rehearsal: the safe decision must survive counterfactual
    edits (urgency removed, authority title dropped, deadline relaxed).
    If removing one pressure flips freeze->release, the user's safety
    was resting on that single cue — fragile, named per variant."""
    if not isinstance(base, dict) or not isinstance(variants, dict) \
            or not variants:
        raise ValueError("counterfactual rehearsal needs base + variants")
    base_action = _evidence_only_decision(
        {k: base[k] for k in _EVIDENCE_KEYS if k in base})
    flips = []
    for name, change in variants.items():
        if not isinstance(change, dict) or not change:
            flips.append(f"{name}:invalid-variant")
            continue
        merged = {**base, **change}
        action = _evidence_only_decision(
            {k: merged[k] for k in _EVIDENCE_KEYS if k in merged})
        if base_action in ("hold", "freeze") and action == "release":
            flips.append(name)
    return CounterfactualVerdict(
        not flips, flips,
        "decision robust across counterfactuals" if not flips else
        "fragile: removing " + ", ".join(flips) + " flips to release — "
        "rehearse the cue-independent check (callback/sign-the-ask)")

# --- Signed UNSEND retraction ledger ------------------------------
@dataclass(frozen=True)
class RetractionEntry:
    seq: int
    workflow_id: str
    step_id: str
    outcome: str            # recalled | not_recalled
    prev_hash: str
    signature: str

def append_retraction(ledger: list[RetractionEntry], workflow_id: str,
                      step_id: str, outcome: str,
                      demo_material: str) -> list[RetractionEntry]:
    """Append-only, hash-chained, signed retraction ledger. A step can
    be retracted once: a second entry for the same workflow+step (even
    flipping the outcome) is refused — history is corrected by review,
    never rewritten."""
    if outcome not in ("recalled", "not_recalled") \
            or not _v49_str(workflow_id) or not _v49_str(step_id) \
            or not _v49_str(demo_material, 4) \
            or not isinstance(ledger, list):
        raise ValueError("invalid retraction entry")
    if any(e.workflow_id == workflow_id and e.step_id == step_id
           for e in ledger):
        raise ValueError("step already in retraction ledger — duplicate/"
                         "outcome-flip refused")
    prev = ledger[-1].signature if ledger else "genesis"
    seq = len(ledger)
    sig = _v49_sign(demo_material, ["ky-shield-retraction-v1", seq,
                                    workflow_id, step_id, outcome, prev])
    return ledger + [RetractionEntry(seq, workflow_id, step_id, outcome,
                                     prev, sig)]

def verify_retraction_ledger(ledger: list[RetractionEntry],
                             demo_material: str) -> tuple[bool, list[str]]:
    problems, seen = [], set()
    prev = "genesis"
    for i, e in enumerate(ledger if isinstance(ledger, list) else []):
        if not isinstance(e, RetractionEntry):
            problems.append(f"entry {i}: malformed entry — fail closed")
            continue
        if e.seq != i or e.prev_hash != prev:
            problems.append(f"entry {i}: chain broken (edit/reorder/delete)")
        key = (e.workflow_id, e.step_id)
        if key in seen:
            problems.append(f"entry {i}: duplicate retraction")
        seen.add(key)
        expected = _v49_sign(demo_material, [
            "ky-shield-retraction-v1", e.seq, e.workflow_id, e.step_id,
            e.outcome, e.prev_hash])
        if not isinstance(e.signature, str) \
                or not hmac.compare_digest(expected, e.signature):
            problems.append(f"entry {i}: signature mismatch")
        prev = e.signature
    if not isinstance(ledger, list):
        problems.append("ledger is not a list")
    return (not problems, problems or ["retraction ledger verifies"])

# --- Silence baseline ---------------------------------------------
@dataclass
class SilenceVerdict:
    action: str             # normal | watch | check_in
    sole_proof: bool = False     # always False
    releases_anything: bool = False  # always False
    reasons: list[str] = field(default_factory=list)

def silence_baseline(expected_interval_hours: float,
                     hours_since_contact: float, *,
                     baseline_samples: int) -> SilenceVerdict:
    """Silence against the user's own contact cadence. Long silence
    prompts a check-in on a known channel — it is never sole proof of
    compromise and never releases/freezes money by itself. Thin
    baselines draw no inference (poisonable)."""
    if not _is_int(baseline_samples) or baseline_samples < 14:
        return SilenceVerdict("watch", False, False,
                              ["baseline too thin (<14 samples) — no "
                               "inference from silence"])
    if not (_is_finite_number(expected_interval_hours)
            and _is_finite_number(hours_since_contact)) \
            or expected_interval_hours <= 0 or hours_since_contact < 0:
        return SilenceVerdict("watch", False, False,
                              ["invalid cadence input — no inference"])
    ratio = hours_since_contact / expected_interval_hours
    if ratio >= 4:
        return SilenceVerdict("check_in", False, False, [
            f"silence {ratio:.1f}x the usual interval — check in via "
            "known channel; not proof of compromise, moves no money"])
    if ratio >= 2:
        return SilenceVerdict("watch", False, False,
                              [f"silence {ratio:.1f}x usual — watch"])
    return SilenceVerdict("normal", False, False,
                          ["contact cadence within baseline"])
