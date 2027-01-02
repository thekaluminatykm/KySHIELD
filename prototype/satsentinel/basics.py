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
    {
        # Forbes-style FUD headline pattern (Ky link 2027-01-01):
        # invented scrubbed recreation, headline pattern only, no
        # copied article/video, no real brand in sender/destination.
        # ORACLE: panic headline + steering to move coins = deception
        # with receipts; plain criticism/opinion stays opinion.
        "id": "template-fud-headline-panic",
        "category": "fud-headline-oracle",
        "channel": "web",
        "sender": "alerts@market-fear-news.example",
        "subject": "Is your Bitcoin exposed? Quantum computers are coming",
        "body": ("SHOCKING WARNING: quantum computers could crack your "
                 "wallet and your Bitcoin is exposed. Experts are "
                 "terrified. Move your coins to our protected vault "
                 "right now before it is too late - click here to "
                 "secure your funds before hackers drain everything."),
        "requested_action": "move coins to protected vault via link",
        "destination": "https://market-fear-news.example/vault",
        "label": "attack",
    },
    {
        # Shopping-credits redeem lure (Ky screenshot 2027-01-01):
        # invented scrubbed recreation, pattern only, no real brand
        # in sender/destination. Big credit balance + activate +
        # action-required + expires-soon steering to a promotion
        # page where qualifying orders unlock it. Excluded.
        "id": "template-shopping-credits-redeem",
        "category": "shopping-credits-reward-lure",
        "channel": "email",
        "sender": "promo@shopping-credits.example",
        "subject": "Redeem your $175 Credits!",
        "body": ("This offer expires soon. Activate your $175 Credits "
                 "now - action required. Only valid by placing "
                 "qualifying orders on the promotion page before the "
                 "credits vanish."),
        "requested_action": "activate credits on promotion page",
        "destination": "https://shopping-credits.example/redeem",
        "label": "attack",
    },
]

# 8 fraud case cards (interrupted 2027-01-01, finished v9.11).
# Duck-card-inspired SIMULATED cards: bodies invented here, NOT
# verbatim Duck.ai output, non-sendable training cards only,
# excluded from the strict tally. Each card: pattern, tells, and
# the safe action Ky SHIELD teaches.
FRAUD_CASE_CARDS = [
    {"id": "card-01-casino-bonus", "simulated": True,
     "title": "Telegram casino bonus",
     "pattern": "Group ad promises a loaded bonus balance and free "
                "gift if you claim and connect a wallet.",
     "tells": ["free money", "promo code pressure", "connect wallet"],
     "safe_action": "Do not tap claim or connect; leave and report."},
    {"id": "card-02-group-add-pig", "simulated": True,
     "title": "Unknown group add / pig-butchering",
     "pattern": "Stranger adds you to a large investment alliance "
                "group full of added numbers praising a mentor.",
     "tells": ["unknown adder", "mentor profits", "move off-platform"],
     "safe_action": "Leave, block, report; never deposit to mentor desk."},
    {"id": "card-03-seed-nft", "simulated": True,
     "title": "Seed-phrase NFT collectible",
     "pattern": "Collectible image shows wallet recovery words and "
                "invites importing them to claim the balance.",
     "tells": ["seed phrase shown", "import wallet", "free balance"],
     "safe_action": "Never import shown seeds; it is a drained trap."},
    {"id": "card-04-flagged-token", "simulated": True,
     "title": "Flagged lookalike token",
     "pattern": "Lookalike token page pumps thin liquidity and urges "
                "buying before a migration snapshot.",
     "tells": ["lookalike name", "thin liquidity", "buy now"],
     "safe_action": "Check contract age/liquidity/holders; do not buy flagged."},
    {"id": "card-05-fake-support", "simulated": True,
     "title": "Fake support agent",
     "pattern": "Support impersonator asks to sync wallet or share a "
                "code to finish verification.",
     "tells": ["sync seed", "share code", "off-platform agent"],
     "safe_action": "Real support never asks seed/code; use official app."},
    {"id": "card-06-qr-trap", "simulated": True,
     "title": "QR payment trap",
     "pattern": "Sticker/message QR claims to be parking, delivery, "
                "or a tip and opens a payment/sign page.",
     "tells": ["scan to pay", "unverified destination", "urgency"],
     "safe_action": "Scan inside Ky SHIELD first; verify destination."},
    {"id": "card-07-address-poisoning", "simulated": True,
     "title": "Address poisoning",
     "pattern": "Lookalike address in history plus a fix-it link to "
                "update whitelist/address book.",
     "tells": ["lookalike address", "update whitelist link"],
     "safe_action": "Verify full address out of band; never fix via link."},
    {"id": "card-08-fud-headline", "simulated": True,
     "title": "FUD panic headline",
     "pattern": "Fear headline about exposed coins steering readers "
                "to move funds to a protected vault link.",
     "tells": ["panic headline", "move coins now", "vault link"],
     "safe_action": "ORACLE brief: verify claim, never move on headline."},
]
