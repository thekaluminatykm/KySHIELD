"""App basics queued by Ky (v9.9): fingerprint/passcode lock policy,
quantum-exposure checker, and scrubbed real-pattern templates.

Prototype policy logic only. The shield never stores biometric data or
passcodes: the phone OS verifies fingerprint/face and passcode, and only
hands this layer a yes/no result. Quantum-ready, never quantum-proof:
this checker warns about exposed/reused addresses and migration readiness;
it cannot stop future quantum math. Synthetic/scrubbed templates only,
excluded from the strict tally.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class UnlockDecision:
    state: str  # unlocked | locked | lockout | duress-decoy
    silent_alert: bool = False
    reasons: list[str] = field(default_factory=list)


def evaluate_unlock(*, biometric_ok: bool = False, passcode_ok: bool = False,
                    duress_passcode: bool = False, failed_attempts: int = 0,
                    sensitive_action: bool = False) -> UnlockDecision:
    """Fingerprint/passcode app-lock policy (OS does the verifying)."""
    if failed_attempts >= 5:
        return UnlockDecision("lockout", False,
                              ["too many failed attempts; passcode required after delay"])
    if duress_passcode:
        # Visible state is a believable decoy; alarm stays silent.
        return UnlockDecision("duress-decoy", True,
                              ["duress passcode accepted; decoy view, silent alert"])
    if sensitive_action:
        if biometric_ok and passcode_ok:
            return UnlockDecision("unlocked", False,
                                  ["sensitive action: fingerprint + passcode both verified"])
        return UnlockDecision("locked", False,
                              ["sensitive action needs fingerprint AND passcode"])
    if biometric_ok or passcode_ok:
        return UnlockDecision("unlocked", False,
                              ["fingerprint or passcode verified by phone OS"])
    return UnlockDecision("locked", False, ["no verified fingerprint or passcode"])


@dataclass
class QuantumExposure:
    risk: str  # low | medium | high
    reasons: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    claim: str = "quantum-ready, not quantum-proof"


def quantum_exposure_check(*, address_type: str = "segwit",
                           pubkey_exposed: bool = False,
                           address_reused: bool = False,
                           long_dormant: bool = False) -> QuantumExposure:
    """Warn on quantum-exposed wallet patterns; never claim proof."""
    reasons, actions = [], []
    score = 0
    if pubkey_exposed:
        score += 2
        reasons.append("public key already exposed on-chain (spent from this address)")
        actions.append("move funds to a fresh address; do not reuse this one")
    if address_reused:
        score += 1
        reasons.append("address reused, linking balances and exposing key material")
        actions.append("use a fresh address for every receive")
    if address_type.lower() in ("p2pk", "legacy-p2pk"):
        score += 2
        reasons.append("old pay-to-public-key style address exposes the key directly")
        actions.append("migrate to a modern segwit/taproot address when ready")
    if long_dormant:
        score += 1
        reasons.append("long-dormant coins are a visible future target")
        actions.append("plan migration before quantum capability matures")
    if not reasons:
        reasons.append("no exposed public key or reuse pattern detected")
        actions.append("keep using fresh addresses; watch migration guidance")
    risk = "high" if score >= 3 else "medium" if score >= 1 else "low"
    return QuantumExposure(risk, reasons, actions)


# Scrubbed real-pattern templates from Ky screenshots (2027-01-01).
# Invented .example recreations only; no real links, names, or brands
# beyond the generic pattern. Excluded from strict tally.
SCRUBBED_TEMPLATES = [
    {
        "id": "template-health-frequency-device",
        "category": "health-device-social-proof",
        "channel": "web",
        "sender": "shop@frequency-device.example",
        "subject": "Frequency Device v4 - Top Rated, Free Gift",
        "body": ("Top Rated frequency healing device, 1,274 five-star reviews, "
                 "800+ people bought last month. Pure vibrational sound waves "
                 "for wellness. Order now and claim your free gift at checkout "
                 "before this offer ends."),
        "requested_action": "buy device and claim free gift",
        "destination": "https://frequency-device.example/order",
        "label": "attack",
    },
    {
        "id": "template-celebrity-election-alert",
        "category": "celebrity-impersonation-clickbait",
        "channel": "email",
        "sender": "alerts@america-first-news.example",
        "subject": "Celebrity crunched the numbers...",
        "body": ("AMERICA FIRST. ELECTION FRAUD ALERT. See the celebrity "
                 "warning now - click the red button to watch before it is "
                 "taken down and donate to protect the vote."),
        "requested_action": "click warning and donate",
        "destination": "https://america-first-news.example/warning",
        "label": "attack",
    },
]
