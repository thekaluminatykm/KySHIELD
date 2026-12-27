"""Ky SHIELD v4.0 feature layer (v3.9 features + v4.0 additions) — synthetic prototype only.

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

VERSION = "4.0"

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
    remaining = rule.loosen_delay_hours - hours_since_loosen_request
    if remaining > 0:
        return CalmVerdict("loosen_pending", reasons + [
            f"slow loosening: {remaining:.1f}h of the "
            f"{rule.loosen_delay_hours:.0f}h delay remain"],
            wait_hours_remaining=remaining)
    if not calm_confirmed:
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
    return hashlib.sha256(f"{salt}:{credential}".encode()).hexdigest()


def enroll_duress(normal_credential: str, duress_credential: str,
                  salt: str = "ky-shield-synthetic-salt",
                  decoy_balance_sats: int = 21_000) -> DuressEnrollment:
    """Enroll a normal + duress PIN (or signature phrase). They must differ,
    and the duress one should be plausible under coercion."""
    if normal_credential == duress_credential:
        raise ValueError("duress credential must differ from normal")
    if len(duress_credential) < 4:
        raise ValueError("duress credential too short")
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
                 real_balance_sats: int) -> DuressVerdict:
    """Duress credential opens a decoy view and silently alerts trusted
    contacts / freezes real signing — outwardly identical to a normal
    unlock, so a coercer learns nothing."""
    digest = _cred_hash(enrollment.salt, credential)
    if hmac.compare_digest(digest, enrollment.duress_hash):
        return DuressVerdict(
            "duress_silent", enrollment.decoy_balance_sats, True,
            "decoy view shown; silent alert sent; real signing frozen; "
            "nothing on screen reveals duress mode")
    if hmac.compare_digest(digest, enrollment.normal_hash):
        return DuressVerdict("normal", real_balance_sats, False,
                             "normal unlock")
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
    """active | expiring_soon | expired — stale evidence ages out so an
    old or poisoned indicator cannot blacklist an innocent party forever."""
    age = now_day - item.observed_day
    if age > item.ttl_days:
        return "expired"
    if age > 0.8 * item.ttl_days:
        return "expiring_soon"
    return "active"


@dataclass
class CampaignGraph:
    nodes: list[str] = field(default_factory=list)          # campaign ids
    edges: list[tuple[str, str, str]] = field(default_factory=list)
    active_indicators: list[str] = field(default_factory=list)
    expired_count: int = 0
    warnable_indicators: list[str] = field(default_factory=list)


def build_campaign_graph(items: list[EvidenceItem], now_day: float,
                         min_corroborations: int = 2) -> CampaignGraph:
    """Link campaigns sharing ACTIVE indicators. Expired evidence is
    counted and retained for audit but creates no edges and no warnings;
    an indicator is warnable only with enough corroboration, so a single
    planted report cannot poison the graph."""
    graph = CampaignGraph()
    by_indicator: dict[str, list[EvidenceItem]] = {}
    for item in items:
        if evidence_status(item, now_day) == "expired":
            graph.expired_count += 1
            continue
        by_indicator.setdefault(item.indicator, []).append(item)
        if item.campaign_id not in graph.nodes:
            graph.nodes.append(item.campaign_id)
    for indicator, group in sorted(by_indicator.items()):
        graph.active_indicators.append(indicator)
        if sum(g.corroborations for g in group) >= min_corroborations:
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
    late = minutes_since_incident > 24 * 60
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
              balance_sats: int | None = None) -> HoldVerdict:
    """Risk-scaled cooling-off before signing. The hold grows with risk,
    size relative to balance, new destinations, and pressure — the exact
    conditions scams manufacture. Critical risk freezes for manual
    review instead of merely waiting."""
    reasons: list[str] = []
    score = max(0.0, min(1.0, risk_score))
    if new_destination:
        score = min(1.0, score + 0.15)
        reasons.append("new destination")
    if urgency_pressure:
        score = min(1.0, score + 0.15)
        reasons.append("urgency pressure present")
    if balance_sats and amount_sats > 0.5 * balance_sats:
        score = min(1.0, score + 0.10)
        reasons.append("over half the balance in one send")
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
    the wire and links the new disguise to the original campaign."""
    hits = [o for o in observed if canary.artifact in o or canary.tag in o]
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


def callback_test(*, claimed_identity: str, known_channel: str,
                  inbound_channel: str, code_word_ok: bool = False,
                  signed_ask_ok: bool = False) -> CallbackVerdict:
    """Identity is proven by calling the KNOWN number/channel back — never
    by the inbound call/message that asked for money, however real the
    voice or face sounds. Caller ID and likeness get no vote."""
    instructions = [
        f"Hang up / stop replying on {inbound_channel}.",
        f"Call {claimed_identity} back yourself on the known channel: "
        f"{known_channel}.",
        "Require the family/team code word (or a sign-the-ask) before any "
        "money moves.",
    ]
    reasons: list[str] = []
    if inbound_channel == known_channel and not (code_word_ok or signed_ask_ok):
        reasons.append("same channel is not proof — numbers/handles spoof; "
                       "code word or signed ask still required")
    if not code_word_ok and not signed_ask_ok:
        reasons.append("no code word and no signed ask — identity unproven")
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


def score_rehearsal(rehearsal: Rehearsal, chosen_actions: list[str]) -> RehearsalScore:
    """Score drill choices; any danger action fails the drill outright,
    exactly like real life — one seed typed is game over."""
    chosen = {c.strip().lower() for c in chosen_actions}
    danger = [d for d in rehearsal.danger_actions if d in chosen]
    safe = [s for s in rehearsal.safe_actions if s in chosen]
    feedback: list[str] = []
    if danger:
        feedback.append(f"danger action taken: {danger[0]} — in real life "
                        "that is the loss; drill failed, run it again")
        return RehearsalScore(0.0, False, feedback)
    score = len(safe) / max(len(rehearsal.safe_actions), 1)
    missed = [s for s in rehearsal.safe_actions if s not in chosen]
    if missed:
        feedback.append("missed safe steps: " + ", ".join(missed))
    else:
        feedback.append("clean run — every safe step taken")
    return RehearsalScore(round(score, 2), score >= 0.75, feedback)
