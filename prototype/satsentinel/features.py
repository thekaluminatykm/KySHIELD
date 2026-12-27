"""Ky SHIELD v4.1 feature layer (v3.9 + v4.0 features, v4.1 adversarial
hardening) — synthetic prototype only.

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

VERSION = "4.1"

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
