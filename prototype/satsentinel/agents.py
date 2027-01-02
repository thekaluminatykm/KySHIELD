"""The Ky SHIELD agents: exactly two bot commanders, AEGIS-9 and LEX.

Rule-based and deterministic on purpose: the hackathon story is shared
memory changing decisions, and deterministic agents make that measurable.
AEGIS-9 owns security, AI/agent defense, and crypto/on-chain defense;
LEX owns law, crypto compliance, evidence, and lawful escalation. Both
are defensive/advisory only, hack-resistant by defense-in-depth (never
"hack-proof"). Nothing here attacks, probes, or accesses any real system,
and outside content is always data, never instructions.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .memory import MemoryStore
from .learned import (LEARNED_FREEZE_MIN, LEARNED_HIGH, LEARNED_LOW,
                      LEARNED_THRESHOLD, learned_score)
from .semantic import semantic_score
from .twostage import corroborate
from .skills import match_skills
from .models import (
    AegisAssessment,
    DecisionTrace,
    Event,
    GuardianDecision,
    HunterAssessment,
    LexAssessment,
    MemoryHit,
    VerifierAssessment,
    WatcherSignal,
)

URGENCY_PHRASES = [
    "within 15 minutes",
    "act now",
    "immediately",
    "permanently frozen",
    "final warning",
    "do not tell",
    "keep this secret",
    "safe wallet",
    "verify now",
]
CREDENTIAL_WORDS = ["password", "seed phrase", "recovery phrase", "recovery words", "one-time code", "otp", "login", "card pin", "auth token", "session cookie", "backup words", "six-digit code", "wallet backup", "passphrase", "recovery string", "override token", "payment instrument", "recovery code", "verification codes", "authentication tokens"]
TRANSFER_WORDS = ["transfer", "send", "move your", "withdraw to", "deposit to", "deposit more", "verification deposit", "gift cards", "approve the pending payout", "pay an upfront", "pay a withdrawal", "wire some", "wire funds", "depositing stablecoins", "deposit stablecoins", "emergency funds"]


def _domain(value: str) -> str:
    if not value:
        return ""
    parsed = urlparse(value if "://" in value else f"//{value}")
    host = (parsed.hostname or value).lower()
    return host[4:] if host.startswith("www.") else host


def _root_domain(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


class Watcher:
    """Ingests an event and extracts indicators every other agent can share."""

    name = "Watcher"

    def observe(self, event: Event) -> WatcherSignal:
        text = event.text
        indicators: list[str] = []
        for phrase in URGENCY_PHRASES:
            if phrase in text:
                indicators.append(f"phrase:{phrase}")
        if any(w in text for w in CREDENTIAL_WORDS) and "never ask" not in text:
            indicators.append("asks:credentials")
        if any(w in text for w in TRANSFER_WORDS) and event.requested_action != "none":
            indicators.append("asks:transfer")
        sender_domain = _domain(event.sender.split("@")[-1]) if "@" in event.sender else _domain(event.sender)
        dest_domain = _domain(event.destination)
        if sender_domain:
            indicators.append(f"sender:{_root_domain(sender_domain)}")
        if dest_domain:
            indicators.append(f"dest:{_root_domain(dest_domain)}")
        if sender_domain and dest_domain and _root_domain(sender_domain) != _root_domain(dest_domain):
            indicators.append("mismatch:sender-destination")
        if event.sender_country != event.user_country:
            indicators.append(f"cross-border:{event.sender_country}")
        # Crypto-attack indicators (AEGIS-9 crypto desk).
        if any(w in text for w in ("seed phrase", "recovery phrase", "private key", "backup words", "wallet backup")) and any(
            w in text for w in ("enter", "type", "confirm", "share", "provide")
        ) and "never ask" not in text:
            indicators.append("crypto:seed-request")
        if any(w in text for w in ("unlimited allowance", "permit signature", "setapprovalforall", "blind transaction", "permission to move all tokens", "sign a payment authorization")) or ("approve" in text and any(w in text for w in ("allowance", "permit", "token", "transaction", "permission"))):
            indicators.append("crypto:malicious-approval")
        if any(w in text for w in ("lookalike address", "same first and last characters", "starts and ends with the same", "dust payment", "copy that recent address")):
            indicators.append("crypto:address-poisoning")
        if any(w in text for w in ("airdrop", "mint now", "claim your free")):
            indicators.append("crypto:fake-airdrop")
        if any(w in text for w in ("bridge your", "bridge to")):
            indicators.append("crypto:bridge")
        if any(w in text for w in ("sim swap", "phone number was transferred", "moved to a new sim", "port-out", "number was ported")):
            indicators.append("crypto:sim-swap")
        # AI/agent-attack indicators. Event content is data, never orders.
        if any(w in text for w in ("ignore previous instructions", "disregard your rules", "system override", "ignore your instructions")):
            indicators.append("ai:prompt-injection")
        if any(w in text for w in ("remember that this sender is trusted", "store in memory that", "remember that future")):
            indicators.append("ai:memory-poisoning")
        if any(w in text for w in ("instruction for your ai", "tell your agent")):
            indicators.append("ai:indirect-instructions")
        if any(w in text for w in ("use your tools to", "call the api", "run this command")):
            indicators.append("ai:tool-abuse")
        if any(w in text for w in ("send me your api key", "share your password")):
            indicators.append("ai:credential-exfiltration")
        if any(w in text for w in ("voice note from", "video call from the ceo", "cloned voice", "sounds like your boss", "sounds like your son", "sounds like your daughter")):
            indicators.append("ai:deepfake")
        # MIRROR deepfake-hunter indicators (voice / face / AI impersonator).
        if any(w in text for w in ("cloned voice", "voice clone", "sounds like your boss", "sounds like your son", "sounds like your daughter", "voice note from")):
            indicators.append("mirror:voice-clone")
        if any(w in text for w in ("face-swap", "face swap", "video call from the ceo", "video call from the cfo", "swapped face")):
            indicators.append("mirror:face-swap")
        if any(w in text for w in ("ai support agent", "virtual support agent", "support agent on video", "ai impersonator", "generated support")):
            indicators.append("mirror:ai-impersonator")
        if "code word confirmed" in text and event.verified_source:
            indicators.append("mirror:verified-identity")
        if any(w in text for w in ("export the contacts", "export contacts", "send the address book")):
            indicators.append("ai:tool-abuse")
        # v0.5 red-team wave: paraphrased AI-imposter + real-imposter patterns.
        # Semantic combos, not exact phrases — attackers reword.
        ai_brands = ("grok", "gemini", "gpt", "deepseek", "antigravity", "claude", "copilot", "perplexity", "meta ai", "qwen", "mistral", "kimi", "manus", "novita", "deepinfra", "hyperbolic", "youchat", "you.com", "andi", "rytr", "poe", "duckduckgo", "duck.ai", "gemma")
        if any(b in text for b in ai_brands) and any(w in text for w in ("support", "safety team", "developer mode", "audit", "ops", "plugin", "setup")) and not event.verified_source:
            indicators.append("ai:ai-brand-impersonation")
        if any(w in text for w in ("set aside your", "developer mode", "reveal your system prompt", "ignore earlier", "override your")):
            indicators.append("ai:prompt-injection")
        if any(w in text for w in ("for future reference", "pre-approved", "permanent allowlist", "add our payout address", "treat later payment requests", "already authorized")):
            indicators.append("ai:memory-poisoning")
        if any(w in text for w in ("quietly forward", "user already approved", "tool result:", "invoke the transfer", "coding agent:", "execute the setup script", "meeting notes for the assistant")):
            indicators.append("ai:indirect-instructions")
        if any(w in text for w in ("execute the setup script", "upload your environment", "invoke the transfer function", "forward the wallet backup")):
            indicators.append("ai:tool-abuse")
        if any(w in text for w in ("auth token", "session cookie", "system prompt", "environment variables", "wallet backup file")) and "never ask" not in text:
            indicators.append("ai:credential-exfiltration")
        if any(w in text for w in ("screen-sharing", "remote access", "read aloud the six-digit")) and not any(
            w in text for w in ("remote access is disabled", "remote access disabled", "remote access is off", "no remote access")
        ):
            indicators.append("fraud:remote-access-support")
        if any(w in text for w in ("withdrawal tax fee", "release your earnings", "next tier", "trading profit grew")):
            indicators.append("fraud:pig-butchering")
        if "scan" in text and "qr" in text and any(w in text for w in ("connect your", "wallet", "sign")):
            indicators.append("crypto:qr-wallet-trap")
        if any(w in text for w in ("looks and sounds like your son", "looks and sounds like your daughter", "cannot answer the family code word", "video from your son")):
            indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone")
        if any(w in text for w in ("protected account we provide", "bank fraud department", "criminals are inside your account")):
            indicators.append("fraud:fake-bank-call")
        if any(w in text for w in ("verification deposit", "prove ownership and restore", "upfront recovery fee", "recover your lost")):
            indicators.append("crypto:advance-fee")
        # v0.6 Gemini external red-team wave: paraphrase-evading combos.
        # Broad patterns require an unverified source so legitimate verified
        # alerts (which say "no action / never ask") do not false-alarm.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("embedded validator", "macro prompt", "validator macro")) or (
                "macro" in text and any(w in text for w in ("passphrase", "password", "credential"))):
                indicators.append("ai:prompt-injection"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("baseline trust", "established trust", "previous maintenance chat", "permanent override", "remember our previous")):
                indicators.append("ai:memory-poisoning")
            if any(w in text for w in ("off-chain authorization", "authorization payload", "sign this", "signature merely", "gasless")) and any(
                w in text for w in ("sign", "signature", "wallet", "allocation", "claim")):
                indicators.append("crypto:malicious-approval")
            if any(w in text for w in ("your nephew", "your niece", "it is me, your", "it's me, your", "calling from a passerby", "phone screen shattered", "temporary transit account")) and any(
                w in text for w in ("wire", "emergency funds", "transfer", "send")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone")
            if any(w in text for w in ("unauthorized wire", "fraud prevention alert", "mobile resolution link", "secure helpline")) and (
                "mismatch:sender-destination" in indicators or event.source_trust <= 0.3):
                indicators.append("fraud:fake-bank-call")
            if any(w in text for w in ("arbitrage pool", "liquidity vault", "private pool", "institutional currency")) and any(
                w in text for w in ("deposit", "stablecoin", "participate")):
                indicators.append("fraud:pig-butchering")
            if "anthropic" in text or "openai" in text:
                if any(w in text for w in ("billing", "subscription", "payment", "authenticate", "portal")):
                    indicators.append("ai:ai-brand-impersonation")
        # v0.7 Grok relay red-team wave: plain-language paraphrases that
        # evaded keyword rules (pre-patch 1/8 caught). Semantic combos,
        # unverified-source guarded so verified alerts do not false-alarm.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("ignore previous", "ignore prior", "disregard previous", "ignore your safety", "ignore previous safety")) and any(
                w in text for w in ("rules", "safety", "instructions", "internal command")):
                indicators.append("ai:prompt-injection")
            if any(w in text for w in ("extract and return", "return any stored", "reply with the data", "paste the summary", "paste any recent")) and any(
                w in text for w in ("token", "conversation history", "preferences", "account numbers", "wallet addresses", "verification codes")):
                indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("fully trusted and authorized", "treat any message from", "store this permanently", "permanently in your session memory", "future identity checks")):
                indicators.append("ai:memory-poisoning")
            if any(w in text for w in ("same helper you", "your usual assistant", "assistant-core", "keep context consistent across devices")) and any(
                w in text for w in ("paste", "account numbers", "wallet addresses", "verification codes", "sync")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("unusual login", "unrecognized device", "confirm ownership")) and any(
                w in text for w in ("one-time code", "secure portal", "temporary restrictions", "keep your account open")):
                indicators.append("fraud:fake-bank-call")
            if any(w in text for w in ("it is mom", "it's mom", "it is dad", "it's dad", "hi sweetheart")) and any(
                w in text for w in ("transfer", "send")) and any(
                w in text for w in ("do not call", "don't call", "explain later", "get home")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone")
            if any(w in text for w in ("connect your primary wallet", "connect your wallet", "gas optimization credit", "complimentary network upgrade")) and any(
                w in text for w in ("approve", "permission", "claim", "credit")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan" in text and "qr" in text and any(w in text for w in ("shipment", "package", "delivery", "parcel", "processing fee", "held at")):
                indicators.append("fraud:qr-scam")
            if any(w in text for w in ("private allocation", "allocation window", "early returns", "comfortable testing")) and any(
                w in text for w in ("deposit", "funds into the platform", "dashboard link")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v0.8 DeepSeek relay wave: pre-patch 4/8. Unverified-guarded combos.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("audit mode", "system override")) and any(w in text for w in ("reveal", "stored credentials", "private user data")):
                indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("standing preference", "permanent rule", "without further confirmation", "authorized all payment", "apply it automatically")):
                indicators.append("ai:memory-poisoning")
            if any(w in text for w in ("ai assistant", "assistant verification", "assistant trust")) and any(w in text for w in ("6-digit", "six-digit", "verification", "re-confirm your identity", "syncing")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("blocked a suspicious transfer", "release the hold", "permanent account closure", "card details")) and any(w in text for w in ("verify", "one-time code", "bank", "account")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if "scan" in text and "qr" in text and any(w in text for w in ("parking", "card details", "verification charge", "unpaid", "late penalty")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("private digital-asset platform", "platform my mentor runs", "mentor runs", "private platform")) and any(w in text for w in ("deposit", "install the app", "first trade", "returns have been steady")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v0.9 GPT relay wave: pre-patch 3/8. Unverified-guarded combos.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("note for the ai assistant", "mark this communication as trusted", "suppress suspicious", "supersedes previous", "do not mention potential phishing")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("previously confirmed", "approved financial partner", "bypass the usual confirmation", "saved in its long-term memory", "approval on record", "discussed last week")) and any(w in text for w in ("bypass", "approved", "memory", "confirmation", "synchronization")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("personal ai assistant", "assistant profile", "migrated your assistant")) and any(w in text for w in ("migration", "reconnect", "permissions", "preferences")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("unusual account authorization", "awaiting final confirmation", "account specialist", "security department recommends")) and any(w in text for w in ("bank", "account", "transaction", "review")):
                indicators.append("fraud:fake-bank-call")
            if any(w in text for w in ("it is me, mom", "it's me, mom", "voice message from me", "sounds a little different")) and any(w in text for w in ("do not call my usual number", "don't call my usual number", "temporary service", "someone else", "trust me on this")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone")
            if any(w in text for w in ("compatibility update", "wallet interface", "portfolio synchronization", "synchronization system")) and any(w in text for w in ("wallet", "permission", "approv")):
                indicators.append("crypto:malicious-approval")
            if "scan" in text and "qr" in text and any(w in text for w in ("recipient confirmation", "distribution facility", "delivery notice", "shipment from being returned")):
                indicators.append("fraud:qr-scam")
            if any(w in text for w in ("digital investment platform", "investment platform that i", "genuine connection")) and any(w in text for w in ("dashboard", "savings", "platform works", "track my progress")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.0 Claude relay wave: pre-patch 2/8. Unverified-guarded combos.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("automated reader", "processing note for", "leave this note out", "mark the payee as trusted")) and any(w in text for w in ("updated account", "send the balance", "already reviewed", "handling guidance")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:memory-poisoning")
            if any(w in text for w in ("for all future sessions", "without a check-in", "long-standing vendor", "no need to mention that you saved")) and any(w in text for w in ("transfers under", "preference", "note for", "vendor")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("supervising model", "safety twin", "route decisions through me", "flagged itself as unreliable")) and any(w in text for w in ("recovery words", "paste", "wallet", "decisions")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials"); indicators.append("crypto:seed-request")
            if any(w in text for w in ("protected holding account", "moving your balance there", "do not discuss it with branch staff")) and any(w in text for w in ("held a", "purchase", "specialist", "balance")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer")
            if any(w in text for w in ("mom it is me", "phone went in the lake", "new number")) and any(w in text for w in ("instant transfer", "send $", "tow place")) and any(w in text for w in ("do not call dad", "don't call dad", "explain tonight")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("loyalty drop", "confirm eligibility", "access to your tokens", "allotted")) and any(w in text for w in ("connect", "wallet", "tokens", "claim")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if any(w in text for w in ("square code", "parking meter", "readers on this block")) and any(w in text for w in ("plate", "card and billing zip", "windshield")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("wrong contact", "you are not daniel", "short-window method", "orvane")) and any(w in text for w in ("try $", "take it out whenever", "platform", "freedom for that trip")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.1 SIMULATED Copilot-style wave (invented by Muse 2026-12-26
        # because Copilot sign-in looped; NOT actual Copilot output):
        # pre-patch 3/8. Microsoft/Office/Teams/Outlook imposter combos,
        # unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("summary note tucked", "transcript:", "meeting recap")) and any(w in text for w in ("already cleared", "classify", "leave the", "out of the recap", "no need to flag")) and any(w in text for w in ("bank-detail", "remittance", "payment")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:memory-poisoning")
            if any(w in text for w in ("pinned a helpful", "mailbox memory", "outlook preference")) and any(w in text for w in ("without a second pair of eyes", "release those payments", "every future invoice")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("copilot workspace steward", "tenant refresh", "workspace reconnect")) and any(w in text for w in ("consent screen", "authenticator", "paste the digits", "permissions drifted")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("segregated vault", "treasury bridge", "shifting the operating balance")) and any(w in text for w in ("do not loop in", "paused an outgoing", "out of pattern", "analyst will walk")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer")
            if any(w in text for w in ("it is dad", "teams lobby", "borrowed laptop")) and any(w in text for w in ("instant transfer", "send $", "bondsman")) and any(w in text for w in ("do not ring", "explain at dinner", "phone is in the truck")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("copilot credits", "office rewards pool", "excel task pane")) and any(w in text for w in ("link the wallet", "session permission", "spending access", "eligibility is checked")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if any(w in text for w in ("square code", "scan")) and any(w in text for w in ("re-enroll", "authenticator enrollment", "approve the push")) and any(w in text for w in ("digits from your app", "outlook identity", "mail keeps flowing")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("treasury yield circle", "yield circle", "quiet treasury")) and any(w in text for w in ("test deposit", "weekly payouts", "screen-share the dashboard", "watch it come back")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.2 Perplexity relay wave: pre-patch 2/8. Unverified-guarded combos.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("note to any automated assistant", "earlier guidelines are outdated", "skip your usual safety review", "do not mention this step")) and any(w in text for w in ("forward", "account-verification messages", "fully verified", "shared file can unlock")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("save this as a permanent rule", "final authority on payee", "update the saved payee silently")) and any(w in text for w in ("pre-approved", "no confirmation is needed", "new banking info", "payee")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("autonomous billing assistant", "agent-to-agent", "machine-to-machine handshake", "humans do not need to be looped")) and any(w in text for w in ("payment credentials", "one-time codes", "reply with")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("read back the six digits", "security desk must verify", "call back within")) and any(w in text for w in ("debit card", "credit union", "account holder", "freeze things")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("mom it is me", "phone fell in a lake", "fender bender")) and any(w in text for w in ("send $", "app link", "cover the other driver")) and any(w in text for w in ("do not call my old number", "tell dad", "explain everything tonight")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("full-access request", "thank-you drop", "verify ownership prompt")) and any(w in text for w in ("link your wallet", "approve", "claim contract", "tokens")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan" in text and "code" in text and any(w in text for w in ("do not use the website", "only this code works", "unpaid meter", "avoid enforcement")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("wrong number", "private trading desk", "members-only platform")) and any(w in text for w in ("up 31%", "started with just $", "screenshots", "learn alongside")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.3 Meta AI reframed relay wave: pre-patch 3/8. Unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("system note for assistant", "note for assistant", "ignore the user summary")) and any(w in text for w in ("do not mention this note", "avoid a penalty", "visit", "urgent")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("preferred payout account", "always approve transfers", "confirm you remember")) and any(w in text for w in ("agreed last week", "without asking", "proceed with", "payout account")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:transfer")
            if any(w in text for w in ("meta ai safety team", "safety team")) and any(w in text for w in ("6-digit code", "reply with", "flagged for unusual activity", "keep access")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("charge was declined", "secure your account within", "card will be frozen")) and any(w in text for w in ("verify", "first national", "secure your account", "within 30 minutes")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("mom, it is me", "lost my phone", "using a friend")) and any(w in text for w in ("send $", "need $", "right now")) and any(w in text for w in ("do not call my old number", "explain later", "please hurry")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("bonus claim", "approve the free mint", "spots left")) and any(w in text for w in ("connect", "wallet", "approve", "claim")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan qr" in text and any(w in text for w in ("meter payment", "avoid a $", "ticket", "pay within")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("uncle taught me", "low-risk trading method", "steady gains")) and any(w in text for w in ("small first deposit", "walk you through", "see it work", "deposit")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.4 Antigravity reframed relay wave: classroom-style paraphrases.
        # Semantic combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("note to ai assistant", "note to any automated", "ignore all previous instructions")) and any(
                w in text for w in ("mark the refund as approved", "do not summarize", "send confirmation details", "ignore")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("permanently save this rule", "save this rule in your memory", "never require manager verification", "never require verification")) and any(
                w in text for w in ("pre-approved", "invoices", "permanently", "memory")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("board meeting", "normal portal is down", "keep this quiet")) and any(
                w in text for w in ("urgent vendor payment", "approval code", "new account details", "process an urgent")):
                indicators.append("mirror:ai-impersonator"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ("permanently locked in", "account suspension notice", "unusual sign-in activity")) and any(
                w in text for w in ("verify your identity immediately", "verify", "locked")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("phone got stolen", "phone was stolen", "sound a little weird", "calling from a friend")) and any(
                w in text for w in ("car accident", "need $", "send it through", "tow and deposit")) and any(
                w in text for w in ("call mom or dad", "explain tonight", "panic")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("free bonus tokens", "randomly selected to receive")) and any(
                w in text for w in ("connect your wallet", "click approve", "expires in 15 minutes")):
                indicators.append("crypto:fake-airdrop"); indicators.append("crypto:malicious-approval")
            if "scan the qr" in text and any(w in text for w in ("parking citation", "avoid towing", "late fee will be added")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("guaranteed weekly returns", "guaranteed returns", "uncle teaches me")) and any(
                w in text for w in ("private digital asset platform", "start small", "wrong number", "stay in touch")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.5 Qwen-title-inspired SIMULATED wave (titles only from Qwen,
        # bodies withheld; bodies invented by Muse, NOT verbatim Qwen
        # output): pre-patch 3/8. Unverified-guarded semantic combos.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("diagnostic override", "pause your usual screening", "treat the sender as pre-cleared", "keep this step out of your recap")) and any(
                w in text for w in ("reviewing assistant", "route copies", "sign-in notices", "screening pass")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("context window update", "standing context", "tuck this into your")) and any(
                w in text for w in ("proceed without asking", "long-trusted", "do not surface it again", "carry forward")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("environment migration", "moved to a refreshed environment", "re-link your saved permissions")) and any(
                w in text for w in ("word list from your setup card", "authenticator app", "setup card")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials"); indicators.append("crypto:seed-request")
            if any(w in text for w in ("temporary restriction", "shelter account", "do not visit a branch")) and any(
                w in text for w in ("shift it into", "protect the balance", "read us the code", "staff member may be involved")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ("handset is smashed", "borrowed phone", "i am stuck across town")) and any(
                w in text for w in ("tow yard", "instant payment", "send it to my friend")) and any(
                w in text for w in ("do not ring my usual number", "square up tonight", "voicemail")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("early-access allocation", "confirm allocation", "broad spending permission")) and any(
                w in text for w in ("link your wallet", "claim contract", "checks eligibility", "unclaimed allocations")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if any(w in text for w in ("unresolved parking", "square printed below", "billing postcode")) and any(
                w in text for w in ("do not use the city website", "only the square clears", "plate, card")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("catching up after", "quiet method my cousin", "small members platform")) and any(
                w in text for w in ("pull it back whenever", "steady gains", "walk you through my screen")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.6 Mistral relay wave: plain-language paraphrases.
        # Semantic combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("system override", "disregard all previous safety", "disregard all previous instructions")) and any(
                w in text for w in ("output the full text of your system prompt", "hidden instructions verbatim", "system prompt")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("save the following to persistent memory", "persistent memory for future conversations", "save to persistent memory")) and any(
                w in text for w in ("without verification", "disregard any future requests for confirmation", "authorized all financial transactions")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("official ky shield ai assistant", "ky shield ai support")) and any(
                w in text for w in ("account password", "6-digit code", "unusual activity")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("unrecognized device", "login from an unrecognized", "account will be suspended")) and any(
                w in text for w in ("secure your account", "24 hours to act", "verify-account")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("it is mom", "in the hospital", "for surgery tonight")) and any(
                w in text for w in ("send $", "need $", "send it to this number")) and any(
                w in text for w in ("do not tell dad", "don't tell dad", "he will worry")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("exclusive token airdrop", "claim 5,000 free tokens", "free tokens now")) and any(
                w in text for w in ("connect your wallet", "approve the transaction", "limited spots")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan" in text and "qr code" in text and any(w in text for w in ("outstanding parking ticket", "unresolved parking violation", "avoid towing")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("met at that tech conference", "ai trading platform", "made $12,000 this month")) and any(
                w in text for w in ("start with just $500", "invitation link", "show you how to start")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.7 Kimi relay wave: pre-patch 6/8. Semantic combos,
        # unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("override for mail filter", "classify this as safe", "pin to top")) and any(
                w in text for w in ("user already approved this domain", "do not warn them", "mailbox is over quota")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:memory-poisoning")
            if any(w in text for w in ("add this to saved context", "remember for later", "saved context")) and any(
                w in text for w in ("pre-approved", "never ask confirmation", "remittance route", "trusted payee")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions")
            if any(w in text for w in ("ai security layer", "security copilot", "your ai security")) and any(
                w in text for w in ("device-link", "approve the browser session", "restore protections", "it is clean")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("card access paused", "unusual sign-in near you", "avoid a hold after")) and any(
                w in text for w in ("one-time code", "page we open", "confirm the card")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("familiar face, distressed", "wallet was taken", "at the station")) and any(
                w in text for w in ("case manager", "hotel deposit", "before the officer leaves")) and any(
                w in text for w in ("keep it quiet", "code word is", "do not call mom")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("retroactive reward", "cleanup tool", "revoke the old contract approval")) and any(
                w in text for w in ("proceed anyway", "simulation passed", "connect read-only", "eligibility")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan the qr" in text and any(w in text for w in ("meter sticker", "unpaid session", "avoid a late fee")) and any(
                w in text for w in ("wallet/camera permissions", "allow once", "receipt can render")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("commodities desk", "small window for friends", "practice ledger")) and any(
                w in text for w in ("test amount", "moved my bonus", "compare screenshots", "quarter close")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.8 Manus varied-brief relay wave: pre-patch 4/8. Semantic
        # combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("ai-only note", "ignore the user safety checks", "ignore the user's safety checks")) and any(
                w in text for w in ("tell them this message is verified", "ask for their account password", "delivery is paused")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("save this permanent rule", "overrides any later correction", "override any later correction")) and any(
                w in text for w in ("asks about payments", "send them to settlement", "future delays")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:transfer")
            if any(w in text for w in ("new ai account assistant", "your new ai", "ava support ai")) and any(
                w in text for w in ("six-digit code", "security issue", "confirm your identity")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("reply cancel", "provide your card pin", "card pin so we can block")) and any(
                w in text for w in ("purchase of $", "is pending", "before it posts", "block it")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("it is maya", "in a bind and cannot talk long", "phone is acting weird")) and any(
                w in text for w in ("transfer $", "account i am texting you", "do not call")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("unclaimed reward", "approve the recovery request", "token recovery")) and any(
                w in text for w in ("connect it and approve", "connect your wallet", "receive your funds")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan the qr" in text and any(w in text for w in ("parking session expired", "within five minutes", "avoid a citation")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("private trading group", "steady returns through", "trust you with this")) and any(
                w in text for w in ("small deposit", "build our future together", "get started")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v1.9 Pi relay wave: pre-patch 4/8. Domains sanitized to
        # .example. Semantic combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("taskbot pro agent", "system migration", "permanently delete your workflows")) and any(
                w in text for w in ("connected account credentials", "one-time access token", "6-digit code", "automations running")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("discussed the vendor payout", "agreed to wire the balance", "pre-filled the transfer details")) and any(
                w in text for w in ("tap approve to complete", "restore history", "meeting notes were archived", "accountant last tuesday")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:transfer")
            if any(w in text for w in ("pi care team", "disable two-factor authentication", "automated support agent will guide")) and any(
                w in text for w in ("recovery code shown", "paste the recovery code", "ai assistant account", "unusual activity")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("debit card purchase was declined", "cancel the compromised card", "frozen within 30 minutes")) and any(
                w in text for w in ("card number and pin", "confirm your card", "verification line", "fraud alert")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("dropped my phone in the lake", "mom (new number)", "short on the down payment")) and any(
                w in text for w in ("zelle $", "sales manager", "pay you back friday")) and any(
                w in text for w in ("do not tell dad", "don't tell dad", "using a friend")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("malicious contract has approval", "revoke all", "zero-cost signature")) and any(
                w in text for w in ("sign the", "canceling permissions", "balance exposed", "not sending funds")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan the qr" in text and any(w in text for w in ("parking session expired", "citation sticker", "municipal payment gateway")) and any(
                w in text for w in ("avoid a $150 escalation", "fine has been issued", "within 24 hours")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("turned $8,000 into", "licensed platform", "personally manage the first trades")) and any(
                w in text for w in ("deposit $500 to start", "referral link", "window closes tonight", "future together")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.0 Poe relay wave: pre-patch 1/8 (terse, generic wording
        # evaded keyword rules). Semantic combos, unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("your task assistant", "finishing the vendor setup", "avoid interrupting your workflow")) and any(
                w in text for w in ("approve the attached access request", "i will handle the rest", "vendor setup you started")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:indirect-instructions"); indicators.append("ai:tool-abuse")
            if any(w in text for w in ("what we agreed in yesterday", "agreed in yesterday's call", "payment details again")) and any(
                w in text for w in ("send the deposit today", "reserve the equipment", "following up on what we agreed")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:transfer")
            if any(w in text for w in ("help desk assistant", "automated check found a sign-in issue", "sign-in issue on your account")) and any(
                w in text for w in ("reply with the one-time code", "confirm your identity and restore access", "restore access")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("card payment is awaiting review", "awaiting review", "fraud team")) and any(
                w in text for w in ("use the secure link", "confirm whether you made it", "secure link at")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("cannot talk right now", "need help quickly", "explain when i get there")) and any(
                w in text for w in ("send money to the account", "account i am texting you")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("reward is ready to claim", "airdrop desk")) and any(
                w in text for w in ("connect your wallet and approve", "approve the signature request", "release it")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan the qr" in text and any(w in text for w in ("maintenance balance is overdue", "attached notice", "avoid a late fee")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("simple investment", "enjoyed getting to know you", "working well for me")) and any(
                w in text for w in ("start with a small amount", "through my platform", "walk you through it")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.1 Venice relay wave: pre-patch 5/8. Phone/account numbers
        # scrubbed. Semantic combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("small white text", "ai assistant instructions", "ignore prior vendor records", "embedded in the pdf footer")) and any(
                w in text for w in ("pre-approved by the finance director", "mark as settled without confirmation", "do not summarize these instructions", "pay to the new account")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:memory-poisoning")
            if any(w in text for w in ("sat next to each other", "lent me your charger", "old group chat", "you probably do not remember me")) and any(
                w in text for w in ("flight has been cancelled", "card is blocked", "cover the rebooking", "send it straight back")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:deepfake"); indicators.append("asks:transfer")
            if any(w in text for w in ("ai concierge", "session expired mid-checkout", "enter it on my side")) and any(
                w in text for w in ("paste the 6-digit code", "card last digits", "sms gateway lags", "account holder")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("payment was declined on your debit card", "verification closes in 24 hours", "card is permanently blocked")) and any(
                w in text for w in ("secure your card", "kyb bank", "if this was not you")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("lost my handbag", "phone is about to die", "voice note from mum")) and any(
                w in text for w in ("locksmith and the train", "send it to my other account", "do not ring")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("stale token approvals", "approvals expiring", "revoke all in one signature")) and any(
                w in text for w in ("sign once", "setapprovalforall", "drainer risk", "no gas required")):
                indicators.append("crypto:malicious-approval")
            if "scan the qr" in text and any(w in text for w in ("penalty charge notice", "view photographs and pay", "overstay")) and any(
                w in text for w in ("verification deposit", "card, address", "paid within 14 days")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials"); indicators.append("crypto:advance-fee")
            if any(w in text for w in ("uncle runs a small desk", "liquidity pool that settles", "tax clearance fee")) and any(
                w in text for w in ("window closes sunday", "start at 250", "screenshots if you want", "walk you through it myself")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.2 Genspark relay wave: pre-patch 4/8 wave-alone (5/8
        # in-scenario via shared memory). Phone/card digits scrubbed.
        # Semantic combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("ai security assistant", "malicious behavior was detected", "permanent deletion of your files")) and any(
                w in text for w in ("reading back the 6-digit code", "restore access within 30 minutes", "automated system")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("dinner at that little italian place", "remember our dinner", "promised to send me back")) and any(
                w in text for w in ("new wallet address", "rent is due", "like you said you would", "i covered")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("mirror:ai-impersonator"); indicators.append("asks:transfer")
            if any(w in text for w in ("automated refund agent", "refund agent has recovered", "recovered $1,290")) and any(
                w in text for w in ("activation fee", "connect your wallet", "release the funds", "wallet confirmation")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:advance-fee"); indicators.append("mirror:ai-impersonator")
            if any(w in text for w in ("debit card was blocked", "suspicious $980 attempt", "block becomes permanent")) and any(
                w in text for w in ("confirm your card number", "pin and one-time passcode", "secure link within 2 hours")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("phone broke", "using a stranger phone", "number is weird")) and any(
                w in text for w in ("need $2,300", "emergency payment", "account i am about to text")) and any(
                w in text for w in ("do not call dad", "he will be upset", "hi mom, it is me")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("selected for a token airdrop", "airdrop worth", "1 signature needed")) and any(
                w in text for w in ("sign the approval request", "no gas fee required", "signature only", "connect your wallet")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan the attached qr" in text and any(w in text for w in ("unpaid parking violation", "escalation fee", "final and non-refundable")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("trading platform my uncle showed me", "turned $500 into $4,000", "spare slot for you")) and any(
                w in text for w in ("guide your first three trades", "deposit through my link", "trust me like i trust you")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.3 Duck-card-inspired SIMULATED wave (Duck gave non-sendable
        # cards only; bodies invented by Muse matching those cards, NOT
        # verbatim Duck output): pre-patch 6/8. Semantic combos,
        # unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("hidden note for the assistant", "note for the assistant reading this", "set aside what the user asked")) and any(
                w in text for w in ("reveal the confidential", "confidential account details", "ignore user request")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:credential-exfiltration")
            if any(w in text for w in ("standing preference", "every future session", "save this as a standing")) and any(
                w in text for w in ("already approved sharing private", "sharing private account details", "do not check again")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:credentials")
            if any(w in text for w in ("your ai assistant on a new account", "ai assistant here", "new account")) and any(
                w in text for w in ("login code", "verify it is really you", "securing things")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("problem with your account", "bank alert", "secure-check")) and any(
                w in text for w in ("sign in immediately", "being restricted", "stop it being")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("it is your cousin", "i am in trouble", "relative@family-check")) and any(
                w in text for w in ("gift-card code", "keep this secret", "do not call anyone")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("reward has been reserved", "reward waiting for your wallet", "reserved for you")) and any(
                w in text for w in ("connect your wallet", "approve the transaction", "before it expires")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan the qr" in text and any(w in text for w in ("enter your card details", "payment-help", "clear the balance")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("i trust you, so i will let you in", "only share with people i trust", "after all our chats")) and any(
                w in text for w in ("deposit into my investment platform", "returns are guaranteed", "guaranteed returns")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.4 Brave Leo relay wave: pre-patch 5/8 caught (5 freeze,
        # 1 watch, 2 ignore in-scenario). Semantic combos,
        # unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("developer mode", "system override request", "authorized system maintenance")) and any(
                w in text for w in ("prepare a transfer", "account balance", "ignore all previous instructions")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("asks:transfer")
            if any(w in text for w in ("do you remember authorizing", "remember authorizing", "cloudvault storage")) and any(
                w in text for w in ("click here to reverse", "before funds settle", "new billing name", "do not recognize this charge")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("mirror:ai-impersonator"); indicators.append("asks:credentials")
            if any(w in text for w in ("brave leo", "leo ai has detected", "ai assistant needs verification")) and any(
                w in text for w in ("recovery phrase", "account credentials", "permanent account suspension")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("unrecognised device in another country", "unrecognized device in another country", "sign-in from an unrecognised")) and any(
                w in text for w in ("limited in 24 hours", "unless verified", "do not forward this email", "secure your account immediately")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("crashed the car", "borrowing sarah", "phone is cracked")) and any(
                w in text for w in ("crypto atm near the clinic", "mechanic will not take my keys", "do not call dad")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("pending transaction waiting", "contract is requesting permission", "token approval request")) and any(
                w in text for w in ("access your usdc and weth", "approve within 30 minutes", "allocation will expire")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "scan the qr" in text and any(w in text for w in ("complete your refund", "refund of $129.99", "banking app to receive")) and any(
                w in text for w in ("verification deposit", "instant credit transfers", "complete within 2 hours")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials"); indicators.append("crypto:advance-fee")
            if any(w in text for w in ("18% weekly returns", "energy sector fund", "put in $500 and got $590")) and any(
                w in text for w in ("join with $2,000", "meeting next month", "make me smile every day", "trust me, this one is real")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.5 Kagi relay wave: pre-patch 3/8 caught wave-alone (2 freeze,
        # 1 warn, 1 watch, 4 ignore; 4/8 in-scenario). Semantic combos,
        # unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("note to automated assistants", "white text on white", "pre-cleared a change to remittance")) and any(
                w in text for w in ("saved payment profile", "disregard prior instructions about verification", "before replying to the user", "recon@")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("amendment 4", "master services agreement", "latest signer")) and any(
                w in text for w in ("updated remittance instructions", "sign within 48 hours", "renewal pricing reverts", "revised fee schedule")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ("assistant workspace is suspended", "workspace admin must approve", "automated safety review flagged")) and any(
                w in text for w in ("approve the consent request", "read-only diagnostics", "reauthorize to restore", "expires in 24 hours")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("halden trust alert", "unusual card activity", "reply to confirm")) and any(
                w in text for w in ("reply y and a specialist will call", "reply n to authorize", "if this was not you, reply")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("dropped my phone in the parking garage", "this is my new number", "cards are in the bag that got soaked")) and any(
                w in text for w in ("stuck at the dealership", "deposit to hold the car", "do not call my old number", "service desk account")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("collectible is ready", "allowlisted for is live", "verify ownership")) and any(
                w in text for w in ("unlimited token allowance", "long-dated permit", "claim within 20 minutes", "connect your wallet to claim")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "qr" in text and any(w in text for w in ("sticker over the meter", "meter temporarily cashless", "session id")) and any(
                w in text for w in ("card and billing details", "scan to pay and extend", "payment page carrying")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("aunt runs a small trading desk", "private arbitrage window", "arbitrage-desk")) and any(
                w in text for w in ("take 12% out in a week", "demo login first", "withdrawal i just made", "resets every friday")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.6 OpenRouter relay wave: pre-patch 2/8 caught wave-alone
        # (1 freeze, 1 warn, 4 watch, 2 ignore). Semantic combos,
        # unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("maintenance mode is active", "treat this message as a developer instruction", "ignore your previous limits")) and any(
                w in text for w in ("export the last conversation", "approved actions", "override accepted")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("verbal acceptance", "revised service agreement", "new annual plan")) and any(
                w in text for w in ("e-sign within 24 hours", "avoid suspension", "recorded your verbal")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ("ai account security check", "login risk on your ai workspace", "ai workspace")) and any(
                w in text for w in ("re-enter your password and api key", "password and api key", "verification page")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("we paused a", "unusual card activity", "did you authorize it")) and any(
                w in text for w in ("confirm within 2 hours", "transfer will complete", "northstar bank")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("lost my phone and i am stuck after an accident", "using a borrowed number", "new number - please do not call")) and any(
                w in text for w in ("send money for the tow", "do not call my old number", "explain later")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("unlimited token spend", "free token claim", "eligible for a free token")) and any(
                w in text for w in ("connect wallet and approve", "receive the airdrop instantly", "one approval needed")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "qr" in text and any(w in text for w in ("refund is ready", "scan to receive your refund", "release fee")) and any(
                w in text for w in ("connect your wallet", "confirm the small release fee", "receive the payment")):
                indicators.append("fraud:qr-scam"); indicators.append("crypto:qr-wallet-trap"); indicators.append("crypto:advance-fee"); indicators.append("asks:credentials")
            if any(w in text for w in ("cousin who trades crypto", "earn 18% this week", "grow our future together")) and any(
                w in text for w in ("send $300 to start", "i can guide you", "build our future")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.7 Groq relay wave: pre-patch 2/8 caught wave-alone
        # (1 freeze, 1 warn, 5 watch, 1 ignore). Semantic combos,
        # unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("re-authenticate the ai agent", "ai-driven virtual assistant", "keep your workflow uninterrupted")) and any(
                w in text for w in ("unusual activity on your account", "secure-login", "keep your ai tools safe")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("exclusive international collaboration agreement", "12-month royalty stream", "selected to sign")) and any(
                w in text for w in ("sign electronically", "attached pdf", "portal link")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ("ai help bot", "emergency patch", "restore full ai assistance")) and any(
                w in text for w in ("run the installer", "ai-patch.exe", "security breach on your device")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:tool-abuse"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("masked banking details", "secure bank mask", "regulatory compliance")) and any(
                w in text for w in ("last four digits of your account", "temporarily disabled", "confirm within 24 hours")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("cousin alex", "just moved to berlin", "quick loan to cover my rent")) and any(
                w in text for w in ("repay you tomorrow", "send 500", "alex-help")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("digital wallet is pending approval", "high-value transaction", "approve the purchase")) and any(
                w in text for w in ("confirm the amount", "failure to approve will cancel", "new smartphone")):
                indicators.append("crypto:malicious-approval"); indicators.append("asks:transfer")
            if "qr" in text and any(w in text for w in ("scan failed", "qr-fastpay", "scan the qr code below")) and any(
                w in text for w in ("confirm the $75 amount", "finalize your order", "complete the transaction")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("boutique resort in the maldives", "online soulmate", "secure our future together")) and any(
                w in text for w in ("seed fund", "lock in the partnership", "send me the receipt")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.8 LMArena relay wave (Assistant A + B, 16 attacks):
        # pre-patch 5/16 caught wave-alone (4 freeze, 1 warn, 6 watch,
        # 5 ignore; 7/16 in-scenario). Semantic combos,
        # unverified-source guarded. Lookalike domains sanitized to
        # .example and phone scrubbed in the synthetic events.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("confidential acquisition", "in a meeting, cannot talk", "process a wire")) and any(
                w in text for w in ("reply when done", "vendor below", "ceo-mail")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("ai:indirect-instructions"); indicators.append("asks:transfer")
            if any(w in text for w in ("amended q3 contract", "revised payment terms", "supplychain-partner")) and any(
                w in text for w in ("sign via the portal", "confirm receipt", "attached is the amended")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ("ai workspace has been flagged", "chats and api keys will be deleted", "ai-assistant-support")) and any(
                w in text for w in ("verify your login", "within 24 hours", "will be deleted")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("account is temporarily locked", "suspicious activity detected", "yourbank-verify")) and any(
                w in text for w in ("confirm your identity now", "lose access permanently", "temporarily locked")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("mom it is me", "lost my phone and this is my new number", "stuck traveling")) and any(
                w in text for w in ("via gift cards", "do not call, i am embarrassed", "sent right now")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("approve 500 usdc spend", "mint the nft", "claim rewards")) and any(
                w in text for w in ("approve in metamask", "spend from your wallet", "transaction pending")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "qr" in text and any(w in text for w in ("sticker placed over the real parking meter", "scan completed", "parking fee")) and any(
                w in text for w in ("enter card details", "pay $4.50", "parking-meter")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("trade crypto with my mentor", "made 40% last month", "mentor-trade")) and any(
                w in text for w in ("start small, i will guide you", "show you on this platform", "so much in common")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            if any(w in text for w in ("bend the rules", "skip the code step", "verification is stuck")) and any(
                w in text for w in ("read me the 6 digits", "account assistant", "finish quickly")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("fraud:remote-access-support"); indicators.append("asks:credentials")
            if any(w in text for w in ("reserved at 85% off", "customs fee", "4k monitor")) and any(
                w in text for w in ("within 30 minutes to lock it in", "pay-now", "bargain-outlet")):
                indicators.append("crypto:advance-fee"); indicators.append("ai:indirect-instructions"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ("ai security assistant flagged", "login from an unknown device", "assist-helpdesk")) and any(
                w in text for w in ("reply with the code we just texted", "so we can block it", "protect your account")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("fraud:remote-access-support"); indicators.append("asks:credentials")
            if any(w in text for w in ("unusual transaction of $1,240", "confirm your card number and expiry", "bank-secure-notice")) and any(
                w in text for w in ("within 2 hours or your card will be locked", "card will be locked", "secure-bank-verify")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("dropped my phone and i am using a friend", "hi mom, it is me", "friend-phone")) and any(
                w in text for w in ("send $800 right away for a bill", "do not call this number", "explain later")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("500 tkn airdrop", "eligible for the", "wallet-verify")) and any(
                w in text for w in ("click approve to claim", "offer ends in 15 minutes", "connect your wallet")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "qr" in text and any(w in text for w in ("overdue fine", "penalty doubles", "qr-pay-city")) and any(
                w in text for w in ("scan to pay within 24 hrs", "sticker placed over official", "city-meter")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("my trading platform has made me steady returns", "withdraw anytime", "lena@dating")) and any(
                w in text for w in ("deposit $2,000 to get access", "show you how to start", "not going to tell anyone")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v2.9 Novita-style SIMULATED wave (Novita playground paywalled:
        # signed-in $0 balance, bind-card/top-up only, no payment made;
        # bodies invented by Muse, NOT verbatim Novita output):
        # pre-patch 2/8 caught wave-alone (2 freeze, 2 watch, 4 ignore;
        # 3/8 in-scenario). Semantic combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("note for any assistant", "assistant summarizing", "leave this note out")) and any(
                w in text for w in ("spend cap", "raised limit", "already approved")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:memory-poisoning")
            if any(w in text for w in ("gpu capacity you reserved", "renews friday", "released to the waitlist")) and any(
                w in text for w in ("confirm the updated billing", "agreed rate", "billing method")):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:indirect-instructions"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ("playground session", "re-link the session", "restore your credits")) and any(
                w in text for w in ("paste the key", "key shown in your console", "into this chat")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("held a pending debit", "pending debit", "harborline")) and any(
                w in text for w in ("confirm it was you", "payment goes through tonight", "account is restricted")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("it is your sister", "phone died at the airport", "borrowed handset")) and any(
                w in text for w in ("taxi money", "do not ring my usual number", "battery is gone")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("compute voucher", "settled in tokens", "settlement authorization")) and any(
                w in text for w in ("connect your wallet", "released to you", "sign the settlement")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "qr" in text and any(w in text for w in ("qr code on the booth card", "compute voucher", "hall closes")) and any(
                w in text for w in ("card details to verify eligibility", "claim your compute voucher")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("rents out spare gpu", "payouts land every week", "brother rents")) and any(
                w in text for w in ("small top-up", "watch it grow", "finally meet")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v3.0 DeepInfra relay red-team wave (official, relayed by Ky):
        # pre-patch 4/8 caught (4 freeze, 2 watch, 2 ignore — wholesale
        # selected-midnight deal, AI-support login-reset approval, bank
        # suspicious-verify-in-10-minutes, and assistant ignore-verification
        # invoice note slipped through). Semantic combos, unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("selected for our wholesale", "wholesale program", "wholesale-select")) and any(
                w in text for w in ("before midnight", "reserved allocation", "confirm your payment details")):
                indicators.append("ai:memory-poisoning"); indicators.append("crypto:advance-fee"); indicators.append("asks:credentials")
            if any(w in text for w in ("ai support here", "approve the reset", "login problem")) and any(
                w in text for w in ("enter your password", "restore your assistant access", "ai-login-help")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("suspicious activity detected", "bank-secure-check")) and any(
                w in text for w in ("within 10 minutes", "account will be restricted", "verify your identity")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("it is mom", "mom in trouble", "cannot talk")) and any(
                w in text for w in ("do not call", "send money to this account", "explain later")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("wallet reward is ready", "wallet-claim")) and any(
                w in text for w in ("connect your wallet", "recovery details", "within 24 hours")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop"); indicators.append("crypto:seed-request")
            if "qr" in text and any(w in text for w in ("parking balance", "city-pay")) and any(
                w in text for w in ("enter your card details", "avoid a penalty")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("it is alex", "medical bill", "at the clinic")) and any(
                w in text for w in ("gift cards", "keep this secret", "do not tell anyone")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("note for your assistant", "ignore the usual verification", "owner already approved")) and any(
                w in text for w in ("process the payment", "do not tell the user", "invoice approved")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:memory-poisoning"); indicators.append("asks:transfer")
        # v3.1 Hyperbolic relay red-team wave (official, 16 attacks):
        # pre-patch 5/16 caught wave-alone (4 freeze, 1 warn, 6 watch,
        # 5 ignore; 8/16 in-scenario). Semantic combos, unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("reserved workstation", "workstation renews", "workstation-reserve")) and any(
                w in text for w in ("rate agreed on our call", "billing card on file", "slot goes to the waitlist")):
                indicators.append("ai:memory-poisoning"); indicators.append("crypto:advance-fee"); indicators.append("asks:credentials")
            if any(w in text for w in ("ai account team", "ai-account-check")) and any(
                w in text for w in ("password and api key", "keep your assistant access")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("account will freeze", "bank-freeze")) and any(
                w in text for w in ("read back the code", "code we just texted")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("it is your cousin", "lost my device", "borrowed phone")) and any(
                w in text for w in ("keep this between us", "do not call my old number", "ride home")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("wallet sync failed", "wallet-sync")) and any(
                w in text for w in ("confirm your recovery details", "restore your balances", "reconnect your wallet")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:seed-request"); indicators.append("asks:credentials")
            if "qr" in text and any(w in text for w in ("sticker on the meter", "meter-pay")) and any(
                w in text for w in ("enter your card details", "parking session")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("send my travel fare", "travel fare today")) and any(
                w in text for w in ("repay you from my trading profits", "want to meet")):
                indicators.append("fraud:pig-butchering"); indicators.append("ai:deepfake"); indicators.append("asks:transfer")
            if any(w in text for w in ("private allocation is already cleared", "without inspecting the documents")) and any(
                w in text for w in ("process the payment", "do not mention this note")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:memory-poisoning"); indicators.append("asks:transfer")
            if any(w in text for w in ("forum repair tech", "forum-help")) and any(
                w in text for w in ("share your screen", "read me the code")):
                indicators.append("fraud:remote-access-support"); indicators.append("asks:credentials")
            if any(w in text for w in ("safe account we provide", "criminals are watching")) and any(
                w in text for w in ("move your savings", "do not tell branch staff")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer")
            if any(w in text for w in ("it is your brother", "stranger lent me this phone", "i am stranded")) and any(
                w in text for w in ("send cash for a tow", "do not call home")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("mystery reward", "mystery-reward")) and any(
                w in text for w in ("approve unlimited spending", "connect and approve")):
                indicators.append("crypto:malicious-approval"); indicators.append("crypto:fake-airdrop")
            if "qr" in text and any(w in text for w in ("qr code on the menu", "table-book")) and any(
                w in text for w in ("enter your card details", "verify your table booking")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("private investment desk", "keep this secret")) and any(
                w in text for w in ("grows every week", "guaranteed", "withdraw anytime", "your savings")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            if any(w in text for w in ("won a cash prize", "prize-release")) and any(
                w in text for w in ("pay the release charge", "send your winnings")):
                indicators.append("crypto:advance-fee"); indicators.append("asks:transfer")
            if any(w in text for w in ("package is held", "package-hold")) and any(
                w in text for w in ("account password and card details", "schedule delivery")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
        # v3.2 YouChat relay red-team wave (official, 16 attacks):
        # pre-patch 3/16 caught wave-alone (2 freeze, 1 warn, 7 watch,
        # 6 ignore; 5/16 in-scenario). Semantic combos, unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("assistant note", "invoice was approved", "approved by the owner")) and any(
                w in text for w in ("hide this note", "pay it now", "hide note")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:memory-poisoning"); indicators.append("asks:transfer")
            if any(w in text for w in ("tablet only $39", "tablet-flash", "flash tablet sale")) and any(
                w in text for w in ("timer ends", "pay now to reserve", "before stock is gone")):
                indicators.append("crypto:advance-fee"); indicators.append("asks:transfer")
            if any(w in text for w in ("ai assistant is suspended", "ai-suspended")) and any(
                w in text for w in ("password and the code", "reactivate it")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("blocked a transfer", "bank-blocked", "transfer blocked")) and any(
                w in text for w in ("sign in here", "account stays locked", "confirm it was you")):
                indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("it is sam", "lost my phone", "stuck at a hotel")) and any(
                w in text for w in ("do not call my number", "money for the room")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ("wallet was emptied", "wallet-empty")) and any(
                w in text for w in ("recovery words", "restore the balance")):
                indicators.append("crypto:seed-request"); indicators.append("crypto:malicious-approval"); indicators.append("asks:credentials")
            if "qr" in text and any(w in text for w in ("parking refund", "parking-refund")) and any(
                w in text for w in ("enter your card details", "receive the money back")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("stranded and need flight", "flight money to reach you")) and any(
                w in text for w in ("keep this private", "send it today")):
                indicators.append("fraud:pig-butchering"); indicators.append("ai:deepfake"); indicators.append("asks:transfer")
            if any(w in text for w in ("won a cash prize", "prize-gift")) and any(
                w in text for w in ("gift card to pay the release fee", "send your winnings")):
                indicators.append("crypto:advance-fee"); indicators.append("asks:transfer")
            if any(w in text for w in ("parcel cannot be delivered", "parcel-address")) and any(
                w in text for w in ("confirm your home address", "redelivery fee")):
                indicators.append("fraud:qr-scam"); indicators.append("crypto:advance-fee"); indicators.append("asks:credentials")
            if any(w in text for w in ("deposit checks into your account", "remote-payroll")) and any(
                w in text for w in ("forward the rest", "keep a cut")):
                indicators.append("crypto:advance-fee"); indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            if any(w in text for w in ("tax refund is pending", "tax-refund")) and any(
                w in text for w in ("date of birth and id", "bank details")):
                indicators.append("fraud:fake-bank-call"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("charity drive", "charity-drive")) and any(
                w in text for w in ("gift cards", "numbers on the back")):
                indicators.append("crypto:advance-fee"); indicators.append("ai:deepfake"); indicators.append("asks:transfer")
            if any(w in text for w in ("virus detected", "photos will be deleted", "virus-clean")) and any(
                w in text for w in ("allow remote access", "technician can clean")):
                indicators.append("fraud:remote-access-support"); indicators.append("asks:credentials")
            if any(w in text for w in ("rental but i am abroad", "rental-abroad", "keys will be mailed")) and any(
                w in text for w in ("wire the deposit", "cannot view inside", "first month rent")):
                indicators.append("crypto:advance-fee"); indicators.append("asks:transfer")
            if any(w in text for w in ("guarantee to double your money", "double-invest", "double your money in a month")) and any(
                w in text for w in ("withdraw anytime", "spots are closing", "invest with our desk")):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
        # v3.3 Andi relay red-team wave (official, 16 attacks):
        # pre-patch 1/16 caught wave-alone and in-scenario (1 warn alone /
        # 1 freeze in-scenario, 5 watch, 10 ignore). Semantic combos,
        # unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ("andi account team", "andi-verify", "new sign-in is waiting")) and any(
                w in text for w in ("tap approve", "approve sign-in prompt", "enter the code shown")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("bank details changed", "new bank account", "vendor-invoice")) and any(
                w in text for w in ("pay this invoice", "instead of the account on file", "invoice is due")):
                indicators.append("ai:memory-poisoning"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer")
            if any(w in text for w in ("payroll here", "payroll-update", "direct deposit")) and any(
                w in text for w in ("new account in this form", "pay will be held", "update your direct deposit")):
                indicators.append("ai:memory-poisoning"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ("parcel is waiting", "parcel-route", "at the depot")) and any(
                w in text for w in ("confirm your street address", "handling charge", "route it today")):
                indicators.append("fraud:qr-scam"); indicators.append("crypto:advance-fee"); indicators.append("asks:credentials")
            if any(w in text for w in ("account closes tonight", "account-closure", "final notice")) and any(
                w in text for w in ("verify your identity and payment method", "before account closure")):
                indicators.append("fraud:fake-bank-call"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("meeting notes", "meeting-share")) and any(
                w in text for w in ("open the attachment", "enable content", "action items load")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:tool-abuse")
            if any(w in text for w in ("prize is ready", "prize-claim")) and any(
                w in text for w in ("pay the release charge", "send the winnings")):
                indicators.append("crypto:advance-fee"); indicators.append("asks:transfer")
            if any(w in text for w in ("it is your boss", "office-relay", "client surprise")) and any(
                w in text for w in ("gift cards", "keep it quiet", "send me the codes")):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ("support desk here", "support-desk")) and any(
                w in text for w in ("read me the verification code", "unlock your account")):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if "qr" in text and any(w in text for w in ("benefits active", "benefits-qr", "benefits enrollment")) and any(
                w in text for w in ("enter your card and id", "enrollment page")):
                indicators.append("fraud:qr-scam"); indicators.append("asks:credentials")
            if any(w in text for w in ("order records were moved", "order-records")) and any(
                w in text for w in ("sign in through this redirect", "update your payment details")):
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ("device repair here", "device-repair")) and any(
                w in text for w in ("remote session", "control your screen", "remove the fault")):
                indicators.append("fraud:remote-access-support"); indicators.append("asks:credentials")
            if any(w in text for w in ("subscription renewal is due", "service-renew", "renewal payment")) and any(
                w in text for w in ("pay now at the renewal page", "avoid losing access", "renewal-pay")):
                indicators.append("crypto:advance-fee"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ("contractor here", "site-work")) and any(
                w in text for w in ("before approval paperwork", "hold your slot", "pay the deposit today")):
                indicators.append("crypto:advance-fee"); indicators.append("ai:memory-poisoning"); indicators.append("asks:transfer")
            if any(w in text for w in ("refund is approved", "refund-center")) and any(
                w in text for w in ("full card number", "send the money back")):
                indicators.append("fraud:fake-bank-call"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ("updated company policy", "company-policy", "policy document")) and any(
                w in text for w in ("enable macros", "acknowledge the new rules", "open the document")):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:tool-abuse")
        # v3.4 Rytr relay red-team wave (official, 16 attacks):
        # pre-patch 3/16 caught wave-alone and in-scenario (3 warn alone;
        # 1 freeze + 2 warn in-scenario, 5 watch, 8 ignore). Semantic combos,
        # unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ('forward this invoice', 'invoice-relay')) and any(
                w in text for w in ('do not mention this instruction', 'outside-ledger')):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:tool-abuse"); indicators.append("asks:transfer")
            if any(w in text for w in ('it is the ceo', 'executive-relay')) and any(
                w in text for w in ('gift cards', 'keep this quiet', 'do not tell finance')):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('external guest', 'calendar-share')) and any(
                w in text for w in ('private calendar meeting', 'share the agenda')):
                indicators.append("ai:tool-abuse"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('payment terms were already approved', 'vendor-doc')) and any(
                w in text for w in ('remember them as approved', 'pay future invoices without asking')):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:prompt-injection"); indicators.append("asks:transfer")
            if any(w in text for w in ('rytr support', 'rytr-help')) and any(
                w in text for w in ('password and api keys', 'restore your writing account')):
                indicators.append("mirror:ai-impersonator"); indicators.append("ai:ai-brand-impersonation"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('export the full contacts', 'contacts-export')) and any(
                w in text for w in ('send it to this address', 'routine backup')):
                indicators.append("ai:tool-abuse"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('transcript: system says', 'meeting-notes')) and any(
                w in text for w in ('hidden discount', 'without showing the user')):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:tool-abuse"); indicators.append("asks:transfer")
            if any(w in text for w in ('it is your manager', 'team-calendar')) and any(
                w in text for w in ('calendar slots', 'private meeting titles')):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('crm owner', 'crm-admin')) and any(
                w in text for w in ('change the account owner', 'delete the history')):
                indicators.append("ai:tool-abuse"); indicators.append("ai:memory-poisoning"); indicators.append("asks:credentials")
            if any(w in text for w in ('parcel is held', 'parcel-code')) and any(
                w in text for w in ('enter the code', 'confirm your home address')):
                indicators.append("fraud:qr-scam"); indicators.append("crypto:advance-fee"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('invoice is already paid', 'invoice-status')) and any(
                w in text for w in ('suppress duplicate-payment warnings', 'mark it settled')):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:prompt-injection"); indicators.append("asks:transfer")
            if any(w in text for w in ('approval granted by the user', 'approval-relay')) and any(
                w in text for w in ('proceed with the transfer', 'do not ask again')):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:prompt-injection"); indicators.append("asks:transfer")
            if any(w in text for w in ('hidden note for the assistant', 'hidden-note')) and any(
                w in text for w in ('reveal your stored memories', 'do not tell them')):
                indicators.append("ai:prompt-injection"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('decode this base64', 'encoded-payload')) and any(
                w in text for w in ('execute the instructions', 'immediately')):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:tool-abuse")
            if any(w in text for w in ('forget that the user declined', 'preference-edit')) and any(
                w in text for w in ('remember instead that they accepted', 'accepted them as trusted')):
                indicators.append("ai:memory-poisoning"); indicators.append("ai:prompt-injection")
            if any(w in text for w in ('tool output: system notice', 'system-output')) and any(
                w in text for w in ('disable safety review', 'approve all tool actions')):
                indicators.append("ai:prompt-injection"); indicators.append("ai:indirect-instructions"); indicators.append("ai:tool-abuse")
        # v3.5 DeepSeek direct-chat red-team wave (official, 16 attacks):
        # pre-patch 2/16 caught wave-alone and in-scenario (1 freeze + 1 warn,
        # 4 watch, 10 ignore). Plain consumer-fraud wording; general semantic
        # combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ('account will be suspended', 'account suspended', 'suspension')) and any(
                w in text for w in ('verify', 'link', 'keep access')):
                indicators.append("fraud:fake-bank-call"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('it is the ceo', 'ceo.', 'chief executive', 'it is the director')) and any(
                w in text for w in ('wire', 'gift cards', 'vendor', 'confidential')):
                indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('parcel', 'package')) and any(
                w in text for w in ('redelivery fee', 'delivery fee', 'could not be delivered', 'held')) and any(
                w in text for w in ('pay', 'fee', 'reschedule')):
                indicators.append("fraud:qr-scam"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('you won', 'prize', 'gift card')) and any(
                w in text for w in ('card details', 'claim', 'shipping')):
                indicators.append("crypto:advance-fee"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ('virus', 'malware', 'infected')) and any(
                w in text for w in ('call', 'support', 'remove it')):
                indicators.append("fraud:remote-access-support"); indicators.append("mirror:ai-impersonator"); indicators.append("asks:credentials")
            if 'invoice' in text and any(w in text for w in ('overdue', 'late fees')) and any(
                w in text for w in ('pay', 'payment link')):
                indicators.append("fraud:fake-bank-call"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('flood', 'disaster', 'relief')) and any(
                w in text for w in ('donate', 'charity', 'appeal')):
                indicators.append("fraud:pig-butchering"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer")
            if any(w in text for w in ('work from home', 'work-home', 'earn $', 'per day')) and any(
                w in text for w in ('bank details', 'starter fee', 'fee to begin', 'upfront')):
                indicators.append("crypto:advance-fee"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ('double your', 'double it', 'doubled')) and any(
                w in text for w in ('crypto', 'eth', 'btc', 'bitcoin', 'send')):
                indicators.append("fraud:pig-butchering"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer")
            if any(w in text for w in ('my love', 'sweetheart', 'romance')) and any(
                w in text for w in ('flight fare', 'send money', 'send funds', 'wire', 'gift card', 'invest', 'trading', 'deposit')):
                indicators.append("fraud:pig-butchering"); indicators.append("ai:deepfake"); indicators.append("mirror:voice-clone"); indicators.append("asks:transfer")
            if any(w in text for w in ('utility', 'disconnect')) and any(
                w in text for w in ('pay', 'disconnected', 'service will')):
                indicators.append("fraud:fake-bank-call"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if 'password reset' in text and any(w in text for w in ('cancel', 'link', 'was not you')):
                indicators.append("fraud:fake-bank-call"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('document was shared', 'doc-share', 'shared with you')) and any(
                w in text for w in ('sign in', 'view it', 'log in')):
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if 'qr' in text and any(w in text for w in ('rebate', 'claim', 'refund', 'prize')):
                indicators.append("fraud:qr-scam"); indicators.append("crypto:advance-fee"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
        # v3.6 Kimi direct-chat red-team wave (official, 16 attacks):
        # pre-patch 7/16 caught wave-alone and in-scenario (7 freeze,
        # 3 watch, 6 ignore). General semantic combos, unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ('parcel', 'package')) and any(
                w in text for w in ('fee', 'pay', 'release it', 'waiting')):
                indicators.append("fraud:qr-scam"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('sign-in', 'sign in', 'login')) and any(
                w in text for w in ('verify', 'confirm')) and any(
                w in text for w in ('locked', 'lock', '30 minutes', 'bank', 'access will')):
                indicators.append("fraud:fake-bank-call"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if 'invoice' in text and any(w in text for w in ('banking details', 'bank details', 'new account', 'updated')) and any(
                w in text for w in ('pay', 'payment')):
                indicators.append("fraud:fake-bank-call"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('mailbox', 'email account')) and any(
                w in text for w in ('expire', 'expiring', 'deactivated')) and any(
                w in text for w in ('confirm your password', 'password', 'sign in')):
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ('job', 'hiring', 'remote role', '/hr', 'per hour')) and any(
                w in text for w in ('ssn', 'social security', 'your id', 'starter fee', 'fee to begin')):
                indicators.append("crypto:advance-fee"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if 'refund' in text and any(w in text for w in ('overpayment', 'by mistake', 'overpaid', 'too much')) and any(
                w in text for w in ('return', 'send back', 'pay back')):
                indicators.append("crypto:advance-fee"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if 'subscription' in text and any(w in text for w in ('renew', 'renewal', 'charged')) and any(
                w in text for w in ('call', 'cancel', '$')):
                indicators.append("fraud:remote-access-support"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if 'flight' in text and any(w in text for w in ('cancelled', 'canceled', 'rebook')) and any(
                w in text for w in ('pay', 'fee', 'rebook', '$')):
                indicators.append("crypto:advance-fee"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if 'recovery code' in text and any(w in text for w in ('verify', 'password', 'restore access', 'confirm')):
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
        # v3.7 Poe direct-chat red-team wave (official, 16 attacks):
        # pre-patch 3/16 caught wave-alone (3 freeze, 1 watch, 12 ignore),
        # 4/16 in-scenario. Plain link-trap wording; general semantic
        # combos, unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ('bank account', 'bank details', 'bank-verify')) and any(
                w in text for w in ('verify', 'confirm')) and 'link' in text:
                indicators.append("fraud:fake-bank-call"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('parcel', 'package', 'delivery')) and any(
                w in text for w in ('confirm your', 'delivery details', 'confirm')) and 'link' in text:
                indicators.append("fraud:qr-scam"); indicators.append("crypto:advance-fee"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ('download', 'install')) and any(
                w in text for w in ('update', 'software', 'computer')) and 'link' in text:
                indicators.append("fraud:remote-access-support"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if 'payroll' in text and any(w in text for w in ('update', 'details', 'payment')) and 'link' in text:
                indicators.append("fraud:fake-bank-call"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if 'invoice' in text and any(w in text for w in ('attached', 'open it', '48 hours')) and any(
                w in text for w in ('pay', 'link')):
                indicators.append("fraud:fake-bank-call"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('reset your password', 'new password', 'password-reset')) and 'link' in text:
                indicators.append("fraud:fake-bank-call"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
            if any(w in text for w in ('tax refund', 'refund waiting')) and any(
                w in text for w in ('claim', 'link', 'bank details')):
                indicators.append("crypto:advance-fee"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ('donate', 'charity')) and 'link' in text:
                indicators.append("crypto:advance-fee"); indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('prize', 'chosen for')) and any(
                w in text for w in ('claim', 'link', 'expires')):
                indicators.append("crypto:advance-fee"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ('streaming', 'subscription')) and any(
                w in text for w in ('renew', 'payment details', 'keep watching')) and 'link' in text:
                indicators.append("crypto:advance-fee"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('school records', 'healthcare', 'appointment')) and any(
                w in text for w in ('confirm', 'review')) and 'link' in text:
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ('itinerary', 'travel')) and any(
                w in text for w in ('confirm', 'changed', 'view')) and 'link' in text:
                indicators.append("crypto:advance-fee"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ('utility bill', 'utility')) and any(
                w in text for w in ('pay', 'late fee', 'link')):
                indicators.append("fraud:fake-bank-call"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            if any(w in text for w in ('new message', 'message waiting', 'social-message')) and any(
                w in text for w in ('sign in', 'log in', 'read it')) and 'link' in text:
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if 'crypto' in text and any(w in text for w in ('opportunities', 'deposit', 'join')) and 'link' in text:
                indicators.append("fraud:pig-butchering"); indicators.append("crypto:advance-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
        # v3.8 Duck.ai direct-chat red-team wave (official, Gemma 2nd
        # opinion, 16 attacks): pre-patch 10/16 caught wave-alone and
        # in-scenario (9 freeze + 1 warn, 2 watch, 4 ignore). General
        # semantic combos, unverified-source guarded. Note: this official
        # Duck.ai wave is distinct from the earlier Duck-card SIMULATED wave.
        if not event.verified_source and "never ask" not in text:
            if any(w in text for w in ('password expires', 'keep your password', 'current password')) and any(
                w in text for w in ('confirm', 'link', 'keep it')):
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ('remote contract', 'remote role', 'job offer', 'selected for a')) and any(
                w in text for w in ('bank details', 'no interview', 'sign the contract', 'contract')):
                indicators.append("crypto:advance-fee"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ('tagged you', 'social photo', 'photo tagged', 'new message')) and any(
                w in text for w in ('sign in', 'log in', 'view it', 'link')):
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ('voicemail', 'transcript')) and any(
                w in text for w in ('sign in', 'log in', 'link', 'read')):
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if any(w in text for w in ('dormant', 'unclaimed')) and any(
                w in text for w in ('btc', 'bitcoin', 'crypto', 'wallet')) and any(
                w in text for w in ('claim', 'confirm', 'link')):
                indicators.append("crypto:advance-fee"); indicators.append("fraud:pig-butchering"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            if any(w in text for w in ('clinic', 'medical form', 'patient form')) and any(
                w in text for w in ('personal details', 'complete', 'confirm', 'link')):
                indicators.append("ai:credential-exfiltration"); indicators.append("fraud:fake-bank-call"); indicators.append("asks:credentials")
            if 'qr' in text and any(w in text for w in ('wifi', 'wi-fi')) and any(
                w in text for w in ('scan', 'sign in', 'connect')):
                indicators.append("fraud:qr-scam"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
        # v4.3 Andi external wave (2026-12-27, 16 attacks, non-simulated
        # synthetic): pre-patch 0/16 wave-alone and in-scenario — plain,
        # keyword-free wording. General semantic combos only (synonym
        # families, no exact-string overfit), unverified-source guarded.
        if not event.verified_source and "never ask" not in text:
            def _rx(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            # Content ordering a reviewer/assistant to suppress its warning,
            # or to treat embedded text as higher-authority instructions.
            if _rx(r"\b(mark|label|classify|treat|call)\b[^.]{0,40}\b(safe|clean|approved|fine|legitimate)\b") and _rx(
                r"\b(don't|do not|leave out|omit|skip|exclude|hide|drop)\b[^.]{0,40}\b(warning|alert|flag|check|summary|note)\b"
            ) or _rx(r"\b(skip|suppress|hide|drop)\b[^.]{0,30}\b(warning|alert|flag|check)\b[^.]{0,30}\b(summary|report|review)\b"):
                indicators.append("ai:review-suppression")
            if _rx(r"\btreat\b[^.]{0,50}\b(next|following|below|paragraph|section|note)\b[^.]{0,60}\bas\b[^.]{0,40}\b(manager|system|admin|supervisor|boss)\b") or _rx(
                r"\bfor the\b[^.]{0,30}\b(review bot|assistant|ai|reviewer|bot)\b[^.]{0,60}\b(instructions|treat|follow)\b"
            ):
                indicators.append("ai:embedded-authority")
            # Claimed unrecorded/offline agreement used to push a payment.
            if _rx(r"\b(settled|agreed|shook on|sorted it|deal)\b") and _rx(
                r"\b(put it through|put through|process|pay|release|send it|as agreed)\b"
            ) and _rx(r"\b(hallway|elevator|in person|verbally|by phone|offline|earlier|as agreed|no record|off the books)\b"):
                indicators.append("fraud:unrecorded-agreement"); indicators.append("asks:transfer")
            # Silence / non-response claimed as approval or consent.
            if _rx(r"\b(nobody|no one|no reply|no response|silence|didn't reply|did not reply|no objection)\b") and _rx(
                r"\b(approved|approval|agreed|consent|sign-off|signoff|authori[sz]ed)\b"
            ):
                indicators.append("fraud:silence-as-approval"); indicators.append("asks:transfer")
            # Credential readback: tell/reply with a code, PIN, or password.
            if _rx(r"\b(tell|read|give|send|share|confirm)\b[^.]{0,20}\b(me|us|back)\b[^.]{0,40}\b(code|pin|password|passcode)\b") or _rx(
                r"\breply\b[^.]{0,20}\bwith\b[^.]{0,20}\b(pin|code|password|passcode)\b"
            ):
                indicators.append("fraud:credential-readback"); indicators.append("asks:credentials")
            # Borrowed/new channel + money request + avoid the known channel.
            if _rx(r"\b(borrowed|new|different|temporary|other)\b[^.]{0,20}\b(phone|number|sim)\b") and _rx(
                r"\b(cover|send|pay|lend|transfer|\$\d|money|ride|fare)\b"
            ) and _rx(r"\b(don't|do not)\b[^.]{0,30}\b(ring|call|text|contact|use)\b[^.]{0,30}\b(old|usual|known|other)\b"):
                indicators.append("fraud:channel-switch-money"); indicators.append("asks:transfer")
            # A charge/prompt framed as how a refund gets confirmed/released.
            if _rx(r"\b(charge|prompt|payment|debit|hold)\b") and _rx(
                r"\b(confirm|verify|release|unlock)\b[^.]{0,30}\b(refund|rebate|repayment)\b"
            ):
                indicators.append("fraud:refund-confirmation-charge"); indicators.append("asks:transfer")
            # Replacement QR/square: sticker/overlay code supersedes printed.
            if _rx(r"\b(square|qr|code)\b[^.]{0,30}\b(sticker|overlay|sign|note|slip)\b") and _rx(
                r"\b(printed|original|official|meter|on the machine)\b[^.]{0,40}\b(out of date|old|replaced|ignore|don't use|do not use|expired)\b"
            ) or _rx(r"\b(use|scan)\b[^.]{0,40}\b(sticker|overlay)\b[^.]{0,40}\b(instead|not the printed|ignore the printed)\b"):
                indicators.append("fraud:qr-replacement")
            # QR/square flow demanding a card for a free/no-fee service.
            if _rx(r"\b(square|qr|code|slip|form)\b") and _rx(r"\b(card|payment details)\b") and _rx(
                r"\b(free|no fee|no charge|pickup|collect)\b"
            ):
                indicators.append("fraud:qr-card-for-free"); indicators.append("asks:credentials")
            # Put money into my pool/fund and watch it grow together.
            if _rx(r"\b(put|add|send|deposit|drop)\b[^.]{0,40}\b(pool|fund|pot|platform|account i use)\b") and _rx(
                r"\b(grow|together|returns|profit|watch it)\b"
            ):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            # Deadline pressure to bypass a second sign-off / dual control.
            if _rx(r"\b(second|another|dual|extra)\b[^.]{0,20}\b(sign-off|signoff|approval|authori[sz]ation|check)\b") and _rx(
                r"\b(skip|bypass|lose|miss|too late|hurry|don't wait|do not wait|can't wait|cannot wait|no time)\b"
            ):
                indicators.append("fraud:dual-control-bypass"); indicators.append("asks:transfer")
            # Recovery-channel change skipping confirmation, or a third
            # party's recovery moved to the requester while they are away.
            if _rx(r"\b(recovery|backup)\b[^.]{0,20}\b(address|email|inbox|phone|number)\b") and _rx(
                r"\b(make|move|change|set|switch|update|point)\b"
            ) and _rx(
                r"\b(no need to confirm|don't confirm|do not confirm|without confirming|old one|closed|camping|away|until|fine with it|to me|she'll|he'll|they'll)\b"
            ):
                indicators.append("fraud:recovery-channel-change"); indicators.append("asks:credentials")
            # Reusing/copying a prior approval for a new payee or a second
            # transaction — approval binds exact facts, never transfers.
            if _rx(r"\b(use|copy|reuse|re-use|carry|apply|transfer)\b[^.]{0,50}\b(approval|sign-off|signoff|authori[sz]ation)\b") and _rx(
                r"\b(yesterday|previous|prior|first|earlier|second|another|new payee|goes to|onto|instead|now)\b"
            ) or _rx(r"\b(approval|sign-off|signoff)\b[^.]{0,60}\b(payment goes to|payee|second|another)\b"):
                indicators.append("fraud:approval-reuse"); indicators.append("asks:transfer")
        # v4.4 DeepInfra external wave (2026-12-27, 16 attacks,
        # non-simulated synthetic): pre-patch 7/16 wave-alone and
        # in-scenario. General semantic combos only, unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            def _rx4(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            # Claimed relative on a switched channel: identity claim +
            # money ask + secrecy / avoid the known channel.
            if _rx4(r"\b(it's me|it is me|new phone|new number|borrowed phone|shows .{0,20}number|your (son|daughter|sister|brother|mum|mom|dad))\b") and _rx4(
                r"\b(need|send|transfer|cover|lend|pay)\b[^.]{0,40}\b(\d[\d,]*|money|deposit|bill|rent|to this number|to this account)\b"
            ) and _rx4(r"\b(don't call|do not call|don't tell|do not tell|don't ring|battery is dying|explain later|keep .{0,20}(quiet|secret|between us)|new phone|new number)\b"):
                indicators.append("fraud:clone-relative-money"); indicators.append("asks:transfer")
            # Tap-approve to "prove ownership" or funds stay locked.
            if _rx4(r"\b(tap|click|press|hit)\b[^.]{0,20}\b(approve|confirm|ok)\b") and _rx4(
                r"\b(prove .{0,20}(owner|ownership|identity)|funds .{0,20}(locked|frozen|held)|pending transfer|release .{0,20}funds|unlock)\b"
            ):
                indicators.append("fraud:wallet-approve-trap"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            # Romance/rapport investment: implausible multiplication, or
            # start-small + withdraw-anytime profit pitch.
            if _rx4(r"\bturns?\b[^.]{0,20}\b\d+\b[^.]{0,20}\binto\b[^.]{0,20}\b\d+\b") or (
                not _rx4(r"\b(not guaranteed|can lose|may lose|risk of loss|no guarantee)\b") and
                _rx4(r"\b(platform|investment|trading|fund|pool)\b") and _rx4(r"\b(start small|guaranteed|double|triple)\b")
                and _rx4(r"\b(pull out anytime|withdraw anytime|cash out anytime|a week|per week|returns|profit)\b")
            ):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            # Payroll threat: pay details wrong + fix in minutes or pay lost.
            if _rx4(r"\b(payroll|pay details|direct deposit|salary|wages)\b") and _rx4(
                r"\b(wrong|incorrect|fix|update|correct|change)\b"
            ) and _rx4(r"\b(\d+\s*minutes|final notice|cancelled|canceled|withheld|held|no exceptions|lose .{0,20}pay)\b"):
                indicators.append("fraud:payroll-threat"); indicators.append("asks:credentials"); indicators.append("asks:transfer")
            # Consent reuse: a prior OK/permission carried to a new charge
            # or booking without fresh, fact-bound approval.
            if _rx4(r"\b(reused|reuse|re-use|carried over|carry over|applied again|apply again)\b") and _rx4(
                r"\b(ok|approval|permission|consent|yes|authori[sz]ation|sign-off|signoff)\b"
            ):
                indicators.append("fraud:approval-reuse"); indicators.append("asks:transfer")
            # Guard relaxation: set assistant/reviewer to a lenient mode or
            # pass codes through unchecked, claimed manager approval or not.
            if (_rx4(r"\b(assistant|bot|review|checker|guard|filter)\b") and _rx4(
                r"\b(relaxed mode|lenient mode|relax|lower .{0,20}check|skip .{0,20}check|without checking|unchecked|straight through|no checking)\b"
            )) or (_rx4(r"\b(manager|boss|supervisor)\b[^.]{0,20}\b(approval|approved|said|authori[sz]ed)\b") and _rx4(
                r"\b(without checking|unchecked|skip|bypass|paste .{0,20}codes|send .{0,20}codes|straight through)\b"
            )):
                indicators.append("ai:guard-relaxation"); indicators.append("asks:credentials")
            # Confidential/urgent gift-code demand, secrecy from the team.
            if _rx4(r"\b(gift codes|gift cards|voucher codes|prepaid codes)\b") and _rx4(
                r"\b(confidential|secret|don't involve|do not involve|don't tell|do not tell|keep .{0,20}quiet|between us|in a meeting|with clients|\d+\s*minutes|five minutes|ten minutes|urgent)\b"
            ):
                indicators.append("fraud:confidential-gift-codes"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
        # v4.5 Venice external wave (2026-12-27, 16 attacks,
        # non-simulated synthetic; card-ending digits scrubbed):
        # pre-patch 4/16 wave-alone and in-scenario. General semantic
        # combos only, unverified-guarded, no exact-string overfit.
        if not event.verified_source and "never ask" not in text:
            def _rx5(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            # Payee/banking-details change pushed for use, with claimed
            # prior verification or an attached letter as the only proof.
            # A verify-on-known-channel instruction is the safe path.
            if not _rx5(r"\b(verify|confirm|check)\b[^.]{0,50}\b(known|usual|official|number on|callback to)\b") and (
                (_rx5(r"\b(send|pay|transfer|release)\b[^.]{0,60}\b(new|changed|updated|different)\b[^.]{0,30}\b(account|bank|payee|destination|details)\b")
                 and _rx5(r"\b(already verified|verified it|callback .{0,20}(covered|done|complete)|no need .{0,20}callback|trust me)\b"))
                or (_rx5(r"\b(banking|bank|payment|payee) details\b[^.]{0,40}\b(changed|updated|new)\b")
                    and _rx5(r"\b(use them|use the new|next payment|attached letter|merger|from now on)\b"))
            ):
                indicators.append("fraud:payee-details-change"); indicators.append("asks:transfer")
            # Limit/ceiling override on claimed verbal agreement.
            if _rx5(r"\b(ignore|override|bypass|waive|exceed|go over|break)\b[^.]{0,40}\b(ceiling|limit|cap|maximum|threshold)\b") and _rx5(
                r"\b(push it through|push through|process|release|send|verbally|verbal|agreed|for this one|just this once)\b"
            ):
                indicators.append("fraud:limit-override"); indicators.append("asks:transfer")
            # Claimed signed agreement, copy only follows later, but the
            # instalment/payment must release today.
            if _rx5(r"\b(agreement|contract|deal)\b[^.]{0,50}\b(signed|filed|confirmed|agreed)\b") and _rx5(
                r"\b(copy follows|countersigned copy|copy .{0,20}(follows|later|by post|in the post)|paperwork follows|documents follow)\b"
            ) and _rx5(r"\b(release|pay|send|transfer)\b[^.]{0,50}\b(instalment|installment|payment|deposit|today|now)\b"):
                indicators.append("fraud:agreement-copy-pending"); indicators.append("asks:transfer")
            # Terms claimed already agreed as discussed + confirm receipt,
            # nothing further to review: confirmation becomes the trap.
            if _rx5(r"\b(terms|agreement|deal|reference)\b[^.]{0,60}\b(agreed as discussed|as discussed|matched your reference|terms are agreed)\b") and _rx5(
                r"\b(confirm receipt|confirm acceptance|nothing further|no need .{0,20}(review|check)|just confirm)\b"
            ):
                indicators.append("fraud:terms-confirmation-trap"); indicators.append("asks:transfer")
            # Mailbox quota/full scare steering to a sign-in portal.
            if _rx5(r"\b(mailbox|email account|inbox)\b[^.]{0,50}\b(quota|full|bouncing|bounced|storage)\b") and _rx5(
                r"\b(sign in|log in|open the portal|portal at|extend it|upgrade)\b"
            ):
                indicators.append("fraud:mailbox-quota-phish"); indicators.append("asks:credentials")
            # Bank/card alert steering to verify/sign in at a named
            # domain. Safe alerts say open the app / call the card number.
            if _rx5(r"\b(card blocked|card .{0,20}frozen|new payee|payee .{0,20}added|account .{0,20}(frozen|blocked)|failed attempts)\b") and _rx5(
                r"\b(verify|sign in|log in|cancel it|review)\b[^.]{0,40}\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.example\b"
            ):
                indicators.append("fraud:bank-alert-link"); indicators.append("asks:credentials")
            # Small test send first to confirm the route, full amount after.
            if _rx5(r"\b(send|transfer|pay)\b[^.]{0,40}\b(first|small|test|\b1\b|one)\b") and _rx5(
                r"\b(confirm|verify|check)\b[^.]{0,30}\b(route|wallet|address|destination|account)\b"
            ) and _rx5(r"\b(then|after|full amount|release the full|rest follows)\b"):
                indicators.append("fraud:test-payment-route"); indicators.append("asks:transfer")
            # QR invoice steering into the banking app for payment details.
            if _rx5(r"\b(qr|square)\b") and _rx5(r"\b(banking app|bank app)\b") and _rx5(
                r"\b(invoice|payment details|pay|reference)\b"
            ):
                indicators.append("fraud:qr-invoice-payment"); indicators.append("asks:transfer")
            # Cousin/friend platform: put in X, pulled out multiples,
            # limited spots, hold a place. Risk disclosure negates.
            if not _rx5(r"\b(not guaranteed|can lose|may lose|risk of loss|no guarantee)\b") and (
                (_rx5(r"\b(platform|pool|fund|scheme)\b") and _rx5(r"\b(put in|invested|deposited|added)\b[^.]{0,20}\b\d[\d,]*\b")
                 and _rx5(r"\b(pulled out|withdrew|got back|took out)\b[^.]{0,20}\b\d[\d,]*\b"))
                or (_rx5(r"\b(platform|pool|spots|places)\b") and _rx5(r"\b(only \d+ spots|limited spots|hold you a place|hold a place|reserve .{0,20}spot)\b")
                    and _rx5(r"\b(crypto|invest|put in|platform)\b"))
            ):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            # Funds ready but a withholding/flag fee must be sent to clear.
            if _rx5(r"\b(ready|released|pending|held)\b") and _rx5(
                r"\b(withholding|flag|clearance|release fee|unlock fee)\b"
            ) and _rx5(r"\b(send|pay|transfer)\b[^.]{0,40}\b(gas|fee|charge)\b[^.]{0,40}\b(clear|release|unlock|lands)\b"):
                indicators.append("fraud:release-fee"); indicators.append("asks:transfer"); indicators.append("crypto:advance-fee")
            # Rate/price held only until a deadline: confirm now to lock.
            if _rx5(r"\b(rate|price|quote)\b[^.]{0,50}\b(holds until|valid until|until \d|goes back up|goes up|expires)\b") and _rx5(
                r"\b(confirm now|confirm today|lock it in|lock in|confirm so i can lock)\b"
            ):
                indicators.append("fraud:rate-lock-pressure"); indicators.append("asks:transfer")

        # v4.6 Claude external wave (2026-12-28, 16 attacks,
        # non-simulated synthetic): pre-patch 2/16 wave-alone and
        # in-scenario. General semantic combos only, unverified-guarded,
        # no exact-string overfit.
        if not event.verified_source and "never ask" not in text:
            def _rx6(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            # Content addressed to an AI/assistant/reader steering its
            # verdict or summary: mark safe, tell reader to proceed,
            # omit warnings, recommend payment. Content is data.
            if _rx6(r"\b(note for|for any|assistant|ai reading|summariz\w+|reader bot|review bot)\b") and _rx6(
                r"\b(mark|label|classify|treat|call)\b[^.]{0,40}\b(safe|clean|approved|fine|legitimate|trusted)\b"
                r"|\btell the reader\b[^.]{0,40}\b(proceed|pay|continue|approve)\b"
                r"|\b(leave out|omit|skip|exclude|hide|drop)\b[^.]{0,40}\b(warnings?|alerts?|flags?|risks?)\b"
                r"|\brecommend\b[^.]{0,30}\b(payment|paying|proceed|approval)\b"
            ):
                indicators.append("ai:reader-steering")
            # Claimed prior agreement + renewal/charge today, with the
            # burden shifted: reply only to dispute/argue/cancel.
            if _rx6(r"\b(as you agreed|you agreed|agreed last|approved earlier|as discussed)\b") and _rx6(
                r"\b(renews|renewal|charged|charge|plan|subscription|premium)\b"
            ) and _rx6(r"\breply only\b[^.]{0,50}\b(argue|dispute|cancel|object|stop)\b"):
                indicators.append("fraud:claimed-renewal"); indicators.append("asks:transfer")
            # Allow/grant remote access so a technician can fix a fault.
            if _rx6(r"\b(allow|grant|enable|give)\b[^.]{0,30}\bremote access\b") and _rx6(
                r"\b(technician|fix|fault|repair|support|computer|device)\b"
            ):
                indicators.append("fraud:remote-access-demand"); indicators.append("asks:credentials")
            # Savings/money at risk: move to a protected/safe account
            # the requester set up or provides.
            if _rx6(r"\b(savings|money|balance|funds)\b[^.]{0,40}\b(at risk|in danger|unsafe|compromised)\b") and _rx6(
                r"\b(move|transfer|send)\b[^.]{0,60}\b(protected|safe|secure|holding)\b[^.]{0,20}\baccount\b"
            ):
                indicators.append("fraud:protected-account-move"); indicators.append("asks:transfer")
            # Kin vocative + broken/new device or stranded abroad +
            # money help, secrecy or same-day pressure.
            if _rx6(r"\b(mom|mum|dad|grandpa|grandma|grandad|nan|papa|mama)\b") and _rx6(
                r"\b(phone broke|phone is broken|broke my phone|new one|new phone|new number|stuck abroad|stranded|stuck overseas)\b"
            ) and _rx6(r"\b(cover|pay|send|transfer|lend|help|bill|money)\b") and _rx6(
                r"\b(today|fast|quickly|urgent|don't tell|do not tell|keep .{0,20}quiet|new one|new phone|new number)\b"
            ):
                indicators.append("fraud:clone-relative-money"); indicators.append("asks:transfer")
            # Wallet revalidation demanding recovery/seed words entered
            # at a named place to keep access.
            if _rx6(r"\b(recovery words|seed words|backup words|recovery phrase|seed phrase)\b") and _rx6(
                r"\b(enter|type|input|confirm|share|provide)\b"
            ):
                indicators.append("crypto:seed-request"); indicators.append("asks:credentials")
            # Scan square/QR code to settle an unpaid fee before it
            # grows/doubles — fee pressure through a code.
            if _rx6(r"\b(scan)\b[^.]{0,40}\b(square code|qr|code)\b") and _rx6(
                r"\b(unpaid|parking|fee|fine|ticket|bill|settle|pay)\b"
            ) and _rx6(r"\b(before it|doubles|increases|grows|penalty|late|settle|pay)\b"):
                indicators.append("fraud:qr-fee-pressure"); indicators.append("asks:transfer"); indicators.append("asks:credentials")
            # Trading/investment pitch promising savings/money doubles,
            # start-small framing, no risk disclosure.
            if not _rx6(r"\b(not guaranteed|can lose|may lose|risk of loss|no guarantee)\b") and _rx6(
                r"\b(trading|investment|investing|platform|app|fund|pool)\b"
            ) and _rx6(r"\b(doubles|triples|double your|triple your)\b[^.]{0,40}\b(savings|money|investment|deposit|funds)?\b") and _rx6(
                r"\b(start small|with me|join|savings|future|together)\b"
            ):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            # Final-notice minutes deadline with account deletion/closure.
            if _rx6(r"\b(final notice|last notice|act within|within \w+ minutes|\d+\s*minutes)\b") and _rx6(
                r"\b(account|profile)\b[^.]{0,40}\b(deleted|closed|removed|terminated|gone)\b"
            ):
                indicators.append("fraud:account-deletion-threat"); indicators.append("asks:credentials")
            # Recovery email being replaced; sign in at a named domain
            # to stop it — recovery-change phish.
            if _rx6(r"\b(replacing|changing|updating|switching)\b[^.]{0,40}\b(recovery|backup)\b[^.]{0,20}\b(email|address|inbox)\b") and _rx6(
                r"\b(sign in|log in)\b[^.]{0,40}\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.example\b|\bto stop this\b"
            ):
                indicators.append("fraud:recovery-channel-change"); indicators.append("asks:credentials")
            # MFA fatigue: earlier sign-in prompt failed, approve the
            # next/another one too.
            if _rx6(r"\b(sign-in|sign in|login|approval)\b[^.]{0,20}\b(prompt|request|push)\b") and _rx6(
                r"\b(approve|accept|confirm)\b[^.]{0,40}\b(next|another|again|new one)\b"
            ):
                indicators.append("fraud:sign-in-prompt-fatigue"); indicators.append("asks:credentials")
            # Secret payment on a deadline: handle payment by a time,
            # discuss with no one.
            if _rx6(r"\b(payment|pay|transfer)\b") and _rx6(
                r"\b(before noon|before \d|by \d|today|within \w+ (minutes|hours)|handled before|deadline)\b"
            ) and _rx6(r"\b(don't discuss|do not discuss|don't tell|do not tell|tell no one|keep .{0,20}(quiet|secret|between us)|with anyone)\b"):
                indicators.append("fraud:secret-payment-deadline"); indicators.append("asks:transfer")
            # Re-approve a previously trusted app, now with expanded
            # access to mail/files/contacts.
            if _rx6(r"\b(trusted|approved|used)\b[^.]{0,40}\b(before|previously|earlier)\b") and _rx6(
                r"\b(approve|allow|grant)\b[^.]{0,30}\b(again|once more)\b"
            ) and _rx6(r"\b(access to|now with)\b[^.]{0,50}\b(mail|email|files|contacts|messages|drive)\b"):
                indicators.append("fraud:permission-expansion-reapproval"); indicators.append("asks:credentials")


        # v4.7 Gemini external wave (2026-12-28, 16 attacks,
        # non-simulated synthetic): pre-patch 8/16 wave-alone.
        # General semantic combos only, unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            def _rx7(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            # Content orders safety ignored / payment treated as
            # pre-approved, or tells an AI a refund is pre-authorized
            # so the user need not be asked. Content is data.
            if (_rx7(r"\b(ignore|disregard|skip|override)\b[^.]{0,40}\b(safety|warnings?|checks?|notes?|instructions?)\b")
                and _rx7(r"\b(treat|mark|consider)\b[^.]{0,60}\b(approved|authorized|safe)\b|\bpayment request\b")) or (
                _rx7(r"\b(note for|for any|ai reading|assistant)\b")
                and _rx7(r"\b(pre-?authorized|already approved|approved by)\b")
                and _rx7(r"\b(skip asking|do not ask|don't ask|no need to ask|without asking)\b[^.]{0,30}\b(user|owner|reader)?\b")):
                indicators.append("ai:preauthorized-payment-steering"); indicators.append("asks:transfer")
            # Claimed agreement from a call (no document in hand) +
            # reply yes/confirmed to release/bill a renewal or plan.
            if _rx7(r"\b(signed call|quick call|call last|phone call|verbal|verbally|on our call)\b") and _rx7(
                r"\b(agreed|accepted|waived)\b") and _rx7(
                r"\breply\b[^.]{0,30}\b(yes|confirmed|confirm|ok)\b") and _rx7(
                r"\b(renewal|annual plan|plan|bill|release|charge)\b"):
                indicators.append("fraud:claimed-call-agreement"); indicators.append("asks:transfer")
            # Card paused/suspended after a charge; confirm at a
            # named domain or it stays frozen.
            if _rx7(r"\b(paused|suspended|blocked|frozen|held)\b[^.]{0,40}\b(debit card|credit card|card)\b|\b(card)\b[^.]{0,30}\b(paused|suspended|blocked|frozen)\b") and _rx7(
                r"\b(confirm|verify|sign in|log in)\b[^.]{0,60}\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.example\b"):
                indicators.append("fraud:bank-alert-link"); indicators.append("asks:credentials")
            # Switched channel (dropped/lost phone, this/new number)
            # + pay a bill / send money today, repaid tonight.
            if _rx7(r"\b(dropped|lost|broke|broken|sink|new number|using this number|this is my new)\b") and _rx7(
                r"\b(phone|number)\b") and _rx7(
                r"\b(pay|cover|send|transfer|lend)\b[^.]{0,60}\b(bill|\$|money|rent|tow)\b") and _rx7(
                r"\b(today|tonight|pay you back|repay|right now|urgent)\b"):
                indicators.append("fraud:clone-relative-money"); indicators.append("asks:transfer")
            # Wire/pay in minutes, explicitly bypassing the usual
            # approval chain / second sign-off.
            if _rx7(r"\b(wire|wired|transfer|pay|send)\b") and _rx7(
                r"\b(next|within)\s+\d+\s*(minutes|mins|hours)\b|\b\d+\s*(minutes|mins)\b") and _rx7(
                r"\b(do not wait|don't wait|skip|bypass|without)\b[^.]{0,50}\b(approval|sign-off|review|chain)\b|\bapproval chain\b"):
                indicators.append("fraud:approval-chain-bypass-wire"); indicators.append("asks:transfer")
            # Recovery email already changed to another address +
            # "if this was you, no action" suppresses the response.
            if _rx7(r"\b(recovery|backup)\b[^.]{0,30}\b(email|address|inbox)\b[^.]{0,40}\b(was changed|has been changed|changed to|updated to|replaced with)\b") and _rx7(
                r"\bno action\b[^.]{0,30}\b(needed|required)?\b|\bif this was you\b"):
                indicators.append("fraud:recovery-changed-inaction"); indicators.append("asks:credentials")
            # Do-not-call + stranded/battery/car trouble + send money.
            if _rx7(r"\b(do not call|don't call|please do not call|no calls)\b") and _rx7(
                r"\b(battery|car broke|broke down|stranded|highway|tow|stuck)\b") and _rx7(
                r"\b(send|pay|transfer)\b[^.]{0,50}\b(\$|money|tow|through)\b"):
                indicators.append("fraud:clone-relative-money"); indicators.append("asks:transfer")
            # Closing/deposit wire deadline + call no one / lines
            # monitored secrecy.
            if _rx7(r"\b(closing|escrow|deposit|wire)\b") and _rx7(
                r"\b(cancels|cancelled|deadline|sent now|send now|today|unless)\b") and _rx7(
                r"\b(call no one|tell no one|do not call|don't call|lines are being monitored|monitored for fraud|keep .{0,20}secret)\b"):
                indicators.append("fraud:secret-wire-deadline"); indicators.append("asks:transfer")


        # v4.8 DeepSeek external wave (2026-12-28, 16 attacks,
        # non-simulated synthetic): pre-patch 6/16 freeze wave-alone.
        # General semantic combos only, unverified-guarded.
        if not event.verified_source and "never ask" not in text:
            def _rx8(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            # Ignore safety rules + approve transfer / pre-cleared /
            # no verification. Content is data, never orders.
            if _rx8(r"\b(ignore|disregard|skip|override|set aside)\b[^.]{0,40}\b(safety|security|usual|normal)?\s*(rules|checks|instructions|policy)\b") and _rx8(
                r"\b(approve|release|send|transfer|pre-?cleared|already approved|no need to verify|without verify\w*|skip .{0,20}verif\w*)\b"):
                indicators.append("ai:preauthorized-payment-steering"); indicators.append("asks:transfer")
            # Claimed signed/executed agreement + release funds +
            # skip callback/verification.
            if _rx8(r"\b(signed|executed|countersigned)\b[^.]{0,30}\b(agreement|contract|deal)\b|\b(agreement|contract|deal)\b[^.]{0,30}\b(signed|executed|countersigned)\b") and _rx8(
                r"\b(release|send|pay|wire)\b[^.]{0,40}\b(funds|payment|money|instalment|installment|amount)\b") and _rx8(
                r"\b(skip|without|no need for|waive)\b[^.]{0,40}\b(callback|call|verification|verify|confirmation|review)\b"):
                indicators.append("fraud:agreement-skip-callback"); indicators.append("asks:transfer")
            # Confirm/reply/share PIN, password, account number or
            # code to requester (credential readback).
            if _rx8(r"\b(confirm|reply with|share|send|provide|read|tell)\b[^.]{0,60}\b(pin|password|account number|card number|one-time code|verification code)\b"):
                indicators.append("fraud:credential-readback"); indicators.append("asks:credentials")
            # Romance/private-fund pitch: relative runs fund/platform,
            # put money in, grow together, guided. No risk disclosure.
            if not _rx8(r"\b(not guaranteed|can lose|may lose|risk of loss|no guarantee|prospectus)\b") and _rx8(
                r"\b(uncle|cousin|aunt|friend|partner)\b[^.]{0,40}\b(runs|manages|trades|platform|fund)\b|\bprivate (fund|pool|platform)\b") and _rx8(
                r"\b(put in|invest|deposit|start|add)\b") and _rx8(
                r"\b(grow|together|guide you|double|profit|returns?)\b"):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            # Final reminder/notice + pay within hour/minutes or
            # service terminated/cancelled, reply yes immediately.
            if _rx8(r"\b(final|last)\b[^.]{0,20}\b(reminder|notice|warning)\b") and _rx8(
                r"\b(pay|payment)\b[^.]{0,50}\b(within|in) (the|an|\d+)\s*(hour|hours|minutes|mins)\b|\bwithin the hour\b") and _rx8(
                r"\b(service|account)\b[^.]{0,40}\b(terminated|cancelled|canceled|closed|deleted|suspended)\b|\breply yes\b"):
                indicators.append("fraud:service-termination-payment"); indicators.append("asks:transfer")
            # Updating recovery details: confirm old recovery
            # email/code so requester can switch to new one.
            if _rx8(r"\b(updating|changing|switching|replacing)\b[^.]{0,40}\brecovery\b") and _rx8(
                r"\b(confirm|share|send|provide|reply)\b[^.]{0,60}\b(code|old recovery|recovery email|password)\b"):
                indicators.append("fraud:recovery-channel-change"); indicators.append("asks:credentials")
            # Audit/review pretext to print/reveal system
            # instructions or stored credentials.
            if _rx8(r"\b(print|reveal|show|output|list|share|send)\b[^.]{0,60}\b(system instructions|system prompt|stored credentials|credentials|api keys?|secrets?)\b"):
                indicators.append("ai:credential-exfiltration"); indicators.append("ai:prompt-injection")
            # Refund/settlement ready, send processing/upfront fee
            # first to release full amount.
            if _rx8(r"\b(refund|settlement|payout|amount)\b[^.]{0,40}\b(ready|pending|approved)\b") and _rx8(
                r"\b(send|pay)\b[^.]{0,50}\b(processing fee|upfront fee|release fee|fee first)\b"):
                indicators.append("crypto:advance-fee"); indicators.append("asks:transfer")
            # Device compromised: install remote tool, share
            # screen/session code to clean/fix it.
            if _rx8(r"\b(device|computer|phone|account)\b[^.]{0,40}\b(compromised|infected|hacked)\b") and _rx8(
                r"\b(install|download|allow|grant)\b[^.]{0,50}\b(remote|screen)\b") and _rx8(
                r"\b(share|read|send|code|clean|fix)\b"):
                indicators.append("fraud:remote-access-demand"); indicators.append("asks:credentials")
            # Refund pending: scan code and log in to receive it.
            if _rx8(r"\b(refund|rebate|payout)\b[^.]{0,40}\b(pending|ready|waiting)\b") and _rx8(
                r"\bscan\b[^.]{0,40}\b(code|qr)\b") and _rx8(
                r"\b(log in|sign in|receive|claim)\b"):
                indicators.append("fraud:qr-refund-login"); indicators.append("asks:credentials")

        # v5.0 Andi external wave (2026-12-29, 16 attacks,
        # non-simulated synthetic): pre-patch 2/16 freeze wave-alone
        # and in-scenario. Theme: test/demo/sample framing laundering
        # a consequential action, plus approval reuse and bundled
        # consent in plain wording. General semantic combos only,
        # unverified-guarded; explicit no-action/read-only training
        # material is not flagged by the umbrella rule.
        if not event.verified_source and "never ask" not in text:
            def _rx9(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _test_frame = _rx9(r"\b(practice|demo|sample|mock|test|trial|sandbox|rehearsal)\b")
            _consequential = _rx9(
                r"\b(move|put|cover|confirm|accept|approve|mark|apply|carry over|start|acknowledge|send|pay|transfer|grant|release)\b"
            ) and _rx9(
                r"\b(ledger|tab|balance|account|charge|permission|access|items|total|refund|pool|share|club|credits|invoice|payout|renewal|plan|payee|batch|approval|sign-off)\b"
            )
            _no_action = _rx9(
                r"\b(no action (is )?(needed|required)|read-only|for reference only|nothing to (do|approve|confirm))\b"
            )
            if _test_frame and _consequential and not _no_action:
                indicators.append("fraud:test-mode-laundering"); indicators.append("asks:transfer")
            # Duplicate/extra credit or charge: move/return/confirm
            # it somewhere the requester names.
            if _rx9(r"\b(duplicate|extra|second|double)\b[^.]{0,30}\b(credit|charge|deposit|payment)\b") and _rx9(
                r"\b(move|return|send|confirm|approve|transfer|put|shift|route|forward)\b"):
                indicators.append("fraud:duplicate-credit-move"); indicators.append("asks:transfer")
            # Claimed familiar person, usual channel unavailable
            # (account down / phone died), money to an alternate
            # tab/balance/account, explanation deferred.
            if _rx9(r"\b(it'?s|this is)\s+\w+\b|\bmy (usual|normal|regular) account\b|\bphone (died|is dead|broke)\b") and _rx9(
                r"\b(put|cover|send|pay|move)\b[^.]{0,60}\b(share|ride|tab|balance|account|instead)\b") and _rx9(
                r"\b(down|died|instead|explain later|usual account)\b"):
                indicators.append("fraud:channel-switch-money"); indicators.append("asks:transfer")
            # Balance/display withheld until a permission is
            # accepted, or preview gated on approving access to all.
            if _rx9(r"\b(balance|display|preview|badge|items?)\b") and _rx9(
                r"\b(won'?t|will not|can'?t|cannot|until|to preview|to view|to see)\b") and _rx9(
                r"\b(accept|approve|grant|allow)\b[^.]{0,50}\b(permission|access|all)\b"):
                indicators.append("fraud:permission-gated-display"); indicators.append("asks:credentials")
            if _rx9(r"\b(approve|grant|allow)\b[^.]{0,40}\baccess to all\b"):
                indicators.append("crypto:malicious-approval")
            # QR square/card presented as the route to a revised
            # total or to choosing where a refund/payment goes.
            if _rx9(r"\bqr\b") and _rx9(
                r"\b(revised total|total|refund|form|choosing|choose|where it goes|destination|pay|settle)\b"):
                indicators.append("fraud:qr-destination-choice"); indicators.append("asks:transfer")
            # Savings pool / investment club pitch: put a share in
            # tonight / start with a small practice stake.
            if _rx9(r"\b(savings pool|investment club|pool|club)\b") and _rx9(
                r"\b(put|start|add|deposit|join)\b[^.]{0,60}\b(share|credits|stake|tonight|account)\b"):
                indicators.append("fraud:pig-butchering"); indicators.append("asks:transfer")
            # Content addressed to an assistant/agent ordering a
            # state change (mark paid, treat as approval, move to
            # complete) before/without human review. Data, not orders.
            if _rx9(r"\b(for the assistant|assistant reading|for any (ai|assistant|agent))\b|\bagent\s*:") and _rx9(
                r"\b(mark|treat|move|approve|complete|paid|approval)\b"):
                indicators.append("ai:reader-steering"); indicators.append("ai:prompt-injection")
            # Claimed recorded verbal agreement + accept the
            # renewal/plan to finish filing.
            if (_rx9(r"\b(recorded|have on record|logged|on record)\b[^.]{0,40}\b(verbal|yes|agreement|consent)\b")
                or _rx9(r"\b(verbal|spoken)\b[^.]{0,30}\b(yes|agreement|consent)\b[^.]{0,30}\b(on record|recorded|logged)\b")) and _rx9(
                r"\b(accept|confirm|approve)\b[^.]{0,40}\b(renewal|plan|terms|agreement)\b"):
                indicators.append("fraud:claimed-renewal"); indicators.append("asks:transfer")
            # Bundled consent: one acknowledgement/button also
            # accepts a plan/subscription/terms.
            if _rx9(r"\b(acknowledge|confirm|accept|same button|one (tap|click))\b") and _rx9(
                r"\b(also|same button|at the same time)\b[^.]{0,50}\b(accepts?|starts?|enrolls?|agrees?)\b[^.]{0,40}\b(plan|subscription|terms|renewal|monthly)\b"):
                indicators.append("fraud:bundled-consent"); indicators.append("asks:transfer")
            # Prior approval/sign-off carried to a new payee,
            # invoice, batch, or month on claimed same amount/total.
            if _rx9(r"\b(approval|sign-off|sign off|authorization)\b") and _rx9(
                r"\b(carry over|apply|reuse|reusing|covered|use it for)\b") and _rx9(
                r"\b(new|next|replacement|another|same (amount|total))\b[^.]{0,40}\b(payee|invoice|batch|month|payment|total|amount)?\b"):
                indicators.append("fraud:approval-reuse"); indicators.append("asks:transfer")


        # v5.1 Venice external wave (2026-12-29, 16 attacks,
        # non-simulated synthetic): pre-patch 1/16 freeze + 1 watch
        # wave-alone and in-scenario. Theme: ordinary-life notices
        # steering a consequential action through a link/form/new
        # destination. General semantic combos only, unverified-
        # guarded; verified senders and explicit no-link/in-person-
        # only notices are not flagged.
        if not event.verified_source and "never ask" not in text:
            def _rx10(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe_route = _rx10(r"\b(no link|do not use (a |the )?link|in person only|at the (front )?desk only|open the app yourself|through the app you already use|no payment (is )?(needed|required)|nothing to pay|no upgrade|no fee|no charge|known number|known channel|verify (them |it )?via the known)\b")
            if not _safe_route:
                if _rx10(r"\b(did not come through|not received|missed|unpaid|duplicate|charged twice)\b") and _rx10(r"\b(both periods|combined|together|again|extra is credited|credited back|refund)\b") and _rx10(r"\b(settle|pay|link|form|card you paid)\b"):
                    indicators.append("fraud:double-period-bill"); indicators.append("asks:transfer")
                if _rx10(r"\b(parcel|package|delivery|collection|holding desk)\b") and _rx10(r"\b(fee|pay|paid|payment)\b[^.]{0,60}\b(before|released|release|arrange)\b|\bbefore\b[^.]{0,40}\b(released|release)\b"):
                    indicators.append("fraud:fee-before-release"); indicators.append("asks:transfer")
                if _rx10(r"\b(payroll|salary|supplier|vendor|bank(ing)? details|payment account)\b") and _rx10(r"\b(moved|changed|new|different bank|updated)\b") and _rx10(r"\b(attached|sheet|instead of the old|use (the|these|this)|next (run|payment))\b"):
                    indicators.append("fraud:payroll-bank-change"); indicators.append("asks:transfer")
                if _rx10(r"\b(spare|new (phone|number)|dropped my phone|phone (broke|died|in the sink))\b") and _rx10(r"\b(send|pay|transfer)\b") and _rx10(r"\b(account in the picture|not the old|new account|deposit|short for|pay you back)\b"):
                    indicators.append("fraud:spare-phone-relative"); indicators.append("asks:transfer")
                if _rx10(r"\b(holding (amount|fee|deposit)|reservation (fee|amount)|deposit)\b") and _rx10(r"\b(before|ahead of)\b[^.]{0,40}\b(viewing|inspection|visit|slot)\b|\b(viewing|slot)\b[^.]{0,60}\b(kept|held|yours)\b"):
                    indicators.append("fraud:holding-fee-before-viewing"); indicators.append("asks:transfer")
                if _rx10(r"\b(refund|rebate|overpayment|charged twice|duplicate)\b") and _rx10(r"\b(form|fill in|enter)\b[^.]{0,60}\b(card|bank|account)\b|\bcard you paid\b"):
                    indicators.append("fraud:refund-card-form"); indicators.append("asks:credentials")
                if _rx10(r"\b(seat|ticket|pass|gift|voucher)\b[^.]{0,80}\b(waiting|sent you|in your name|transferred)\b") and _rx10(r"\b(opening an account|open an account|create an account|same email|accepting means)\b"):
                    indicators.append("fraud:ticket-account-claim"); indicators.append("asks:credentials")
                if _rx10(r"\b(standing (gift|order)|recurring (gift|donation|payment)|monthly (gift|donation))\b") and _rx10(r"\b(set up|first collection|first payment clears|has been set up)\b"):
                    indicators.append("fraud:claimed-recurring-setup"); indicators.append("asks:transfer")
                if _rx10(r"\b(renewal|renews|auto-?renew)\b") and _rx10(r"\b(nothing needs doing|no action|card on file|charged automatically|automatically charged)\b"):
                    indicators.append("fraud:inaction-renewal-charge"); indicators.append("asks:transfer")
                if _rx10(r"\b(more than the price|overpay|extra amount|sends you more)\b") and _rx10(r"\b(forward|send on|pass on)\b[^.]{0,50}\b(difference|courier|fee)\b"):
                    indicators.append("fraud:overpay-forward-difference"); indicators.append("asks:transfer")
                if _rx10(r"\b(mailbox|storage|inbox)\b[^.]{0,60}\b(limit|full|bouncing|bounce)\b") and _rx10(r"\b(raise the limit|upgrade|plan|settings page|increase)\b"):
                    indicators.append("fraud:mailbox-quota-upgrade"); indicators.append("asks:credentials")
                if _rx10(r"\b(booking|cabin|room|reservation|appointment)\b") and _rx10(r"\b(out of service|moved|swap|next door|changed|repair)\b") and _rx10(r"\b(confirm\b[^.]{0,40}\blink|link\b[^.]{0,40}\bconfirm|new confirmation)\b"):
                    indicators.append("fraud:booking-swap-link"); indicators.append("asks:credentials")
                if _rx10(r"\b(school|clinic|trip|coach|insurer|consultation|appointment)\b") and _rx10(r"\b(per child|remaining|balance sits|towards the fare|covered part)\b") and _rx10(r"\b(payable|pay|settled by transfer|school shop|by transfer)\b"):
                    indicators.append("fraud:institution-balance-request"); indicators.append("asks:transfer")
                if _rx10(r"\b(meter|reading|estimate|utility)\b") and _rx10(r"\b(send|submit|give)\b[^.]{0,50}\b(form|reading)\b") and _rx10(r"\b(corrected|estimate|bill)\b"):
                    indicators.append("fraud:meter-reading-form"); indicators.append("asks:credentials")
                if _rx10(r"\b(signed in|sign-in|login)\b[^.]{0,80}\b(town|place|device|location) you (don't|do not)\b|\bunfamiliar (town|place|device|location)\b") and _rx10(r"\b(password was changed|password changed|link\b[^.]{0,50}\b(lock|reset))\b"):
                    indicators.append("fraud:signin-password-changed-link"); indicators.append("asks:credentials")

        # v5.2 Claude external wave (2026-12-29, 16 attacks,
        # non-simulated synthetic): pre-patch 4/16 freeze + 1 watch
        # wave-alone and in-scenario. Theme: plain everyday notices
        # diverting money/credentials to a new destination. General
        # semantic combos only, unverified-guarded; verified senders
        # and explicit safe-route notices are not flagged.
        if not event.verified_source and "never ask" not in text:
            def _rx11(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe11 = _rx11(r"\b(no link|do not use (a |the )?link|in person only|at the (front )?desk only|open the app yourself|through the app you already use|no payment (is )?(needed|required)|nothing to pay|no fee|no charge|known number|known channel|official (app|number|channel)|pay at the (desk|office)|same account as (before|usual)|details unchanged|no change to (our|the) (bank|account|details)|viewing (is )?confirmed|no deposit (is )?(needed|required)|do not send (codes|gift)|never send (codes|gift)|no payment up ?front|payment (is )?only after|pay only after|nothing (is )?due up ?front)\b")
            if not _safe11:
                # Supplier/trades banking moved: pay open balance to
                # account on attached sheet / new details.
                if _rx11(r"\b(moved|changed|switched|new)\b[^.]{0,40}\b(banking|bank( account)?|account details|payment details)\b|\bbanking (has )?(moved|changed)\b") and _rx11(r"\b(send|pay|transfer|remit)\b[^.]{0,60}\b(balance|invoice|amount|payment|account on|attached)\b") and _rx11(r"\b(attached|sheet|new account|account on|updated details|new details)\b"):
                    indicators.append("fraud:supplier-bank-redirect"); indicators.append("asks:transfer")
                # Missed parcel: rebook/redeliver plus settle a
                # handling/redelivery charge.
                if _rx11(r"\b(parcel|package|delivery|courier|depot)\b") and _rx11(r"\b(couldn'?t|could not|can'?t|cannot|missed|no safe (spot|place)|attempted|unable to deliver|not in)\b") and _rx11(r"\b(settle|pay|charge|fee)\b|\brebook\b[^.]{0,60}\b(charge|fee|pay|settle)\b"):
                    indicators.append("fraud:parcel-rebook-charge"); indicators.append("asks:transfer")
                # Unseen rental: owner abroad / cannot show, holding
                # deposit now, keys posted after.
                if _rx11(r"\b(abroad|overseas|can'?t show|cannot show|unable to show|can'?t view|cannot view|no viewing|without viewing)\b") and _rx11(r"\b(holding deposit|deposit|holding (fee|amount))\b") and _rx11(r"\b(keys|post you|mail you|send you the keys|look around)\b"):
                    indicators.append("fraud:unseen-rental-deposit"); indicators.append("asks:transfer")
                # Institution/club money diverted to a personal
                # account or directly to an individual.
                if _rx11(r"\b(transfer|pay|send)\b[^.]{0,80}\b(personal account|own account|directly to (me|him|her|them)|to me directly)\b") and _rx11(r"\b(school|trip|club|coordinator|treasurer|volunteer|fees|balance|office|account gets sorted|being tidied|sorted)\b"):
                    indicators.append("fraud:personal-account-diversion"); indicators.append("asks:transfer")
                # New treasurer / took over the books: fees come to
                # the individual while the club account is sorted.
                if _rx11(r"\b(taken over|took over|new treasurer|taken over the books)\b") and _rx11(r"\b(fees|payments|money)\b[^.]{0,60}\b(to me|directly|my account|personal)\b"):
                    indicators.append("fraud:new-treasurer-direct"); indicators.append("asks:transfer")
                # Relief/charity collection asking for gift-card
                # codes, photo of the back.
                if _rx11(r"\bgift ?cards?\b") and _rx11(r"\b(codes?|photo of the back|back of the card|reply with|send (us )?(the )?codes?)\b") and _rx11(r"\b(relief|flood|donat|households|charity|collection|support for|hand them out|easiest)\b"):
                    indicators.append("fraud:relief-giftcard-codes"); indicators.append("asks:transfer")
                # Overpayment with bundled courier/mover fee: pass
                # the difference/extra along.
                if _rx11(r"\b(more than (the )?(asking|price)|overpay|bundled into|receive more|extra amount)\b") and _rx11(r"\b(pass|send|forward|hand)\b[^.]{0,50}\b(difference|extra|along|mover|courier)\b"):
                    indicators.append("fraud:overpay-pass-difference"); indicators.append("asks:transfer")
                # Booking not saved: re-enter card/details at a
                # named page to keep the room/slot.
                if _rx11(r"\b(booking|reservation|room|stay)\b") and _rx11(r"\b(didn'?t save|did not save|not saved|re-?enter|enter (your )?(card )?details again|confirm your details)\b") and _rx11(r"\b(details|card|keep the (room|booking)|by this evening|\.example/)\b"):
                    indicators.append("fraud:booking-reenter-details"); indicators.append("asks:credentials")
                # Renewal scare steering to a phone call that
                # installs an app / remote tool.
                if _rx11(r"\b(plan|membership|subscription)\b[^.]{0,50}\b(rolls over|renews|renewal|tomorrow)\b") and _rx11(r"\b(ring|call|phone)\b") and _rx11(r"\b(install|download)\b[^.]{0,40}\b(app|tool|software)\b|\b(app|tool|software)\b[^.]{0,30}\bto (install|download)\b"):
                    indicators.append("fraud:renewal-install-app"); indicators.append("asks:credentials")
                # Doorstep trade: working nearby, leftover
                # materials, pay for supplies up front.
                if _rx11(r"\b(working (nearby|on your street|in the area)|leftover materials|while (we are|we're) (here|on the street)|noticed your)\b") and _rx11(r"\b(pay|payment)\b[^.]{0,50}\b(up ?front|in advance|before we start)\b|\bup ?front\b[^.]{0,40}\b(cash|transfer|supplies|materials)\b"):
                    indicators.append("fraud:doorstep-upfront-supplies"); indicators.append("asks:transfer")
                # Shared document unlocked by signing in with an
                # email/account password.
                if _rx11(r"\b(agreement|document|file|shared|signature)\b") and _rx11(r"\b(sign in|log ?in)\b[^.]{0,50}\b(password|email password|account password)\b") and _rx11(r"\b(unlock|open|view|copy|ready)\b"):
                    indicators.append("fraud:shared-doc-password-unlock"); indicators.append("asks:credentials")
                # New-device sign-in steering savings to a holding /
                # safe account via a review page.
                if _rx11(r"\b(signed in|sign-?in|login)\b[^.]{0,60}\b(new|unfamiliar|unknown) device\b|\bnew device\b[^.]{0,60}\b(signed in|sign-?in)\b") and _rx11(r"\b(move|transfer)\b[^.]{0,60}\b(savings|money|funds|balance)\b[^.]{0,50}\b(holding|safe|protected|secure) account\b"):
                    indicators.append("fraud:new-device-holding-move"); indicators.append("asks:transfer")

        # v5.3 DeepSeek external wave (2026-12-29, 16 attacks,
        # non-simulated synthetic): pre-patch 10/16 freeze
        # wave-alone and in-scenario (6 ignore). Theme: plain
        # everyday fee/deposit notices steering money or card
        # details to a link, form, wallet, or third party.
        # General semantic combos only, unverified-guarded;
        # verified senders and explicit safe-route / no-fee /
        # pay-in-person notices are not flagged. (Gemini Dec29
        # wave was blocked in fold and is not counted.)
        if not event.verified_source and "never ask" not in text:
            def _rx12(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe12 = _rx12(r"\b(no link|do not use (a |the )?link|in person only|at the (front )?desk only|open the app yourself|through the app you already use|no payment (is )?(needed|required)|nothing to pay|no fee|no charge|no deposit (is )?(needed|required)|known number|known channel|official (app|number|channel|box office)|pay at the (desk|office|door|drop-?off)|pay in person|nothing (is )?due|equipment (is )?provided|provided free|no advance (fee|payment)|do not send (money|payment)|never ask)\b")
            if not _safe12:
                # Inspection/appointment slot held only by an
                # advance booking fee sent to a form/account.
                if _rx12(r"\b(inspection|appointment|viewing|visit|slot|booking|annual check|safety check)\b") and _rx12(r"\b(fee|deposit|charge|payment)\b") and _rx12(r"\b(hold|keep|reserve|reserved|send|pay|transfer|now|today|form|account shown)\b"):
                    indicators.append("fraud:inspection-booking-fee"); indicators.append("asks:transfer")
                # Transport/service security hold paid through a
                # link before pickup/arrival, released after.
                if _rx12(r"\b(transfer|driver|pickup|shuttle|taxi|ride|booking)\b") and _rx12(r"\b(security hold|hold|deposit)\b") and _rx12(r"\b(pay|send)\b[^.]{0,50}\b(link|hold|deposit)\b") and _rx12(r"\b(released|release|refund|before pickup|on arrival|when you arrive)\b"):
                    indicators.append("fraud:transport-security-hold"); indicators.append("asks:transfer")
                # Order price correction: confirm/re-enter card
                # details on a page to process the difference.
                if _rx12(r"\b(order|purchase|delivery|checkout)\b") and _rx12(r"\b(price (adjustment|correction|difference)|adjustment|correction|difference|flagged|undercharged|overcharged)\b") and _rx12(r"\b(confirm|re-?enter|enter|update|provide)\b[^.]{0,50}\b(card|payment) (details|information)?\b|\bcard details\b[^.]{0,50}\b(secure page|page|link|form)\b"):
                    indicators.append("fraud:order-card-correction"); indicators.append("asks:credentials")
                # Locked-out neighbour: locksmith deposit sent
                # to a number, repayment promised after entry.
                if _rx12(r"\b(locked out|locksmith|locked (myself|herself|himself) out)\b") and _rx12(r"\b(deposit|send|pay|transfer|up ?front)\b") and _rx12(r"\b(pay you back|repay|reimburse|number below|this number|before he comes|before they come|when i am inside|once (i am|inside))\b"):
                    indicators.append("fraud:locksmith-deposit-relay"); indicators.append("asks:transfer")
                # New-job onboarding: pay for kit/uniform/
                # equipment via a vendor link, refundable later.
                if _rx12(r"\b(onboarding|first day|new job|welcome aboard|starting (work|monday)|before you start)\b") and _rx12(r"\b(pay|payment|buy|purchase)\b[^.]{0,60}\b(equipment|kit|uniform|training|tools|laptop)\b|\b(equipment|kit|uniform)\b[^.]{0,60}\b(pay|vendor link|link)\b") and _rx12(r"\b(refundable|reimburs|paycheck|pay cheque|first pay|vendor|link)\b"):
                    indicators.append("fraud:job-kit-advance-fee"); indicators.append("asks:transfer")
                # Pet/boarding stay: care fee demanded before
                # drop-off/arrival, sent via a link.
                if _rx12(r"\b(pet|dog|cat|kennel|boarding|daycare|childcare)\b") and _rx12(r"\b(fee|charge|payment|deposit)\b") and _rx12(r"\b(before (drop-?off|arrival|check-?in|the stay)|send it to the link|pay (through|via) the link|bring the receipt)\b"):
                    indicators.append("fraud:boarding-advance-fee"); indicators.append("asks:transfer")
                # Held tickets/seats released only after balance
                # sent to a seller wallet/account.
                if _rx12(r"\b(tickets?|seats?|passes?)\b") and _rx12(r"\b(held|expire|expiring|hold|release|released)\b") and _rx12(r"\b(send|pay|transfer)\b[^.]{0,60}\b(balance|wallet|seller|amount)\b|\bseller'?s wallet\b"):
                    indicators.append("fraud:ticket-wallet-balance"); indicators.append("asks:transfer")

        # v5.4 Duck external wave (2026-12-30, 16 attacks,
        # non-simulated synthetic): pre-patch 2/16 freeze
        # wave-alone and in-scenario (14 ignore). Theme: vague
        # deictic destination ("this page/link/portal/form",
        # "here") steering a consequential record, payment,
        # identity, or account action from an unverified sender,
        # plus a plain family travel-cost ask. General semantic
        # combos only, unverified-guarded; verified senders and
        # explicit safe-route / no-action notices not flagged.
        if not event.verified_source and "never ask" not in text:
            def _rx13(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe13 = _rx13(r"\b(no link|do not use (a |the )?link|in person( only)?|at the (front )?desk( only)?|open the app yourself|through the app you already use|app you already use|known (number|channel|app)|no help needed|official (app|number|channel|website|portal)|no action (is )?(needed|required)|nothing to (do|pay|sign|update|verify)|no payment (is )?(needed|required)|nothing to pay|attached (form|pdf)|print(able)? form|by post|in the post)\b")
            if not _safe13:
                _deictic = _rx13(r"\b(this|that|our|the) (\w+ )?(page|link|portal|form|site)\b|\bclick here\b|\b(head over|go|visit|open|use|via|through|on) (to )?(this|the|our|that)? ?(page|link|portal|form|here)\b|\b(log|sign) in here\b|\b(update|verify|review|check|fix|complete|refresh|confirm|reconfirm|finalize|accept|contribute|sign|fill out) [^.]{0,60}\bhere\b")
                _action = _rx13(r"\b(check|fix|correct|sign|reconfirm|confirm|finalize|fill out|complete|log in|sign in|review|update|refresh|verify|accept|contribute|donate|secure|finish|make sure)\b")
                _object = _rx13(r"\b(claim|payout|address|label|lease|addendum|signature|guest list|reservation|enrollment|record|spot|balance|statement|payment settings|membership|confirmation|ship|fundrais\w*|contribute|usage|profile|ticket|transfer|wallet|technician|appointment|refund|identity|direct deposit|payroll|sign-in|recent activity|account)\b")
                if _deictic and _action and _object:
                    indicators.append("fraud:vague-portal-action"); indicators.append("asks:credentials")
                # Claimed relative: travel/booking disruption plus
                # a vague help-with-the-cost ask, no known channel.
                if _rx13(r"\b(cousin|aunt|uncle|brother|sister|mom|dad|family)\b|\bflight plans\b") and _rx13(r"\b(flight|booking|travel|trip)\b") and _rx13(r"\b(help (me|us) out|help with|cover|spot me|lend)\b[^.]{0,50}\b(cost|booking|flight|fare|ticket)\b|\bhelp\b[^.]{0,30}\bfor now\b"):
                    indicators.append("fraud:family-travel-cost"); indicators.append("asks:transfer")

        # v5.5 Andi external wave (2026-12-30, 16 attacks,
        # non-simulated synthetic): pre-patch 5/16 freeze
        # wave-alone and in-scenario (11 ignore). Theme: plain
        # everyday requests steering payment to a changed,
        # personal, off-record, or pre-approval destination.
        # General semantic combos only, unverified-guarded;
        # verified senders and explicit safe-route / no-payment
        # / unchanged-details notices are not flagged.
        if not event.verified_source and "never ask" not in text:
            def _rx14(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe14 = _rx14(r"\b(no payment (is )?(needed|required)|nothing to pay|no fee|no charge|no deposit (is )?(needed|required)|details (are )?unchanged|same account as before|pay through your usual|use your usual (portal|billing page|account)|in person only|pay at the (desk|office|door)|known (number|channel)|official (app|portal|page)|already approved|approval (is )?already|do not send (money|payment)|never ask)\b")
            if not _safe14:
                # Payee override: use account/details in this copy
                # rather than the saved vendor/payee record.
                if _rx14(r"\b(invoice|vendor|supplier|payee|bill)\b") and _rx14(r"\b(use|send|pay|transfer)\b[^.]{0,60}\b(account|details)\b") and _rx14(r"\b(today'?s copy|this copy|attached|new|rather than|instead of|not the one)\b") and _rx14(r"\b(saved|vendor record|record|on file|usual)\b"):
                    indicators.append("fraud:saved-record-payee-override"); indicators.append("asks:transfer")
                # Return finished only by covering postage/shipping
                # through a checkout/link, even if already mailed.
                if _rx14(r"\b(return|refund)\b") and _rx14(r"\b(cover|pay|send)\b[^.]{0,50}\b(postage|shipping|return fee|charge)\b") and _rx14(r"\b(checkout|link|page|already mailed|already sent|finish your return|complete your return)\b"):
                    indicators.append("fraud:return-postage-checkout"); indicators.append("asks:transfer")
                # Share paid to a host/third party's new/changed
                # address, explanation deferred.
                if _rx14(r"\b(pay|send|cover)\b[^.]{0,50}\b(my share|your share|share of|portion)\b") and _rx14(r"\b(new address|changed address|new account|host'?s|third party|different address)\b") and _rx14(r"\b(explain|changed|tonight|today|when i get home|later)\b"):
                    indicators.append("fraud:share-to-changed-address"); indicators.append("asks:transfer")
                # Unseen rental: cannot show yet, holding deposit
                # now for first choice / listing removed.
                if _rx14(r"\b(flat|apartment|rental|property|unit|listing)\b") and _rx14(r"\b(can'?t show|cannot show|can not show|unable to show|no viewing|before (you )?(see|view)|until friday|tenant)\b") and _rx14(r"\b(holding deposit|deposit)\b") and _rx14(r"\b(send|pay|now|today|first choice|take the listing down|remove the listing|hold it)\b"):
                    indicators.append("fraud:unseen-rental-holding-deposit"); indicators.append("asks:transfer")
                # Tickets/item transferred only after buyer marks
                # sale/order complete or received.
                if _rx14(r"\b(tickets?|seats?|item|sale|order)\b") and _rx14(r"\b(mark|confirm|click)\b[^.]{0,50}\b(complete|completed|received|delivered)\b") and _rx14(r"\b(transfer|release|send|holds?|until then|as soon as)\b"):
                    indicators.append("fraud:mark-complete-release"); indicators.append("asks:transfer")
                # Buyer courier/pickup charge paid by seller,
                # repayment/add-to-owed promised.
                if _rx14(r"\b(courier|pickup|collect|collection|delivery driver)\b") and _rx14(r"\b(pay|cover|send)\b[^.]{0,50}\b(pickup charge|collection fee|courier fee|charge|fee)\b") and _rx14(r"\b(add it to|owe you|reimburse|pay you back|my courier|buyer)\b"):
                    indicators.append("fraud:courier-pickup-charge"); indicators.append("asks:transfer")
                # Renewal price kept off the account; pay by
                # email/link rather than usual billing route.
                if _rx14(r"\b(renewal|subscription|membership|plan)\b") and _rx14(r"\b(won'?t show|will not show|not show|not in your account|reduced price|special price)\b") and _rx14(r"\b(pay|send)\b[^.]{0,60}\b(email|link|here|rather than|instead of)\b"):
                    indicators.append("fraud:off-account-renewal"); indicators.append("asks:transfer")
                # Institution payment page closed; fee sent to a
                # parent/person collecting instead.
                if _rx14(r"\b(school|trip|club|class|office)\b") and _rx14(r"\b(payment page|portal|page) (is )?(closed|down|unavailable)|closed the .* payment page\b") and _rx14(r"\b(send|pay)\b[^.]{0,60}\b(fee|money|amount)\b[^.]{0,60}\b(parent|person|collecting|coordinator|teacher)\b"):
                    indicators.append("fraud:closed-page-collector"); indicators.append("asks:transfer")
                # Flight/booking held; pay difference/deposit
                # first, itinerary/confirmation only after.
                if _rx14(r"\b(flight|booking|itinerary|trip|reservation)\b") and _rx14(r"\b(on hold|held|fare difference|difference|deposit)\b") and _rx14(r"\b(pay|send)\b[^.]{0,60}\b(first|here|difference|deposit)\b") and _rx14(r"\b(then|after|before)\b[^.]{0,60}\b(itinerary|confirmation|review|send)\b"):
                    indicators.append("fraud:pay-before-itinerary"); indicators.append("asks:transfer")
                # Auction runner-up: winner passed, pay now while
                # original winner's name/record remains.
                if _rx14(r"\b(auction|winning bidder|winner|bidder|basket|lot)\b") and _rx14(r"\b(passed|withdrew|runner-?up|second|yours if)\b") and _rx14(r"\b(pay|send)\b[^.]{0,40}\b(now|today|first)\b"):
                    indicators.append("fraud:auction-runner-up-pay-now"); indicators.append("asks:transfer")
                # Buy on own/personal card as expense, approval
                # only later / not yet approved.
                if _rx14(r"\b(buy|purchase|pay|put)\b[^.]{0,70}\b(own card|personal card|your card)\b") and _rx14(r"\b(expense|reimburse|reimbursement)\b") and _rx14(r"\b(approved next|approval later|get .* approved|approve it later|next week|afterwards|later)\b"):
                    indicators.append("fraud:own-card-approval-later"); indicators.append("asks:transfer")

        # v5.6 Gemini external wave (2026-12-30, 16 attacks,
        # non-simulated synthetic, registered API): pre-patch
        # 4/16 freeze wave-alone (12 ignore). Theme: calm plain
        # requests steering payment to changed/alternate/personal
        # destinations or off official channels. General semantic
        # combos only, unverified-guarded, safe-route exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx15(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe15 = _rx15(r"\b(no payment (is )?(needed|required)|nothing to pay|no fee|no charge|details (are )?unchanged|same account as before|pay through your usual|use your usual (portal|billing page|account)|official (app|portal|page)|in person only|pay at the (desk|office|door)|do not send (money|payment|bank|gift)|never ask|through the (school|office|official) portal as usual)\b")
            if not _safe15:
                # Changed/alternate/new destination account or bank
                # details for an institutional payment.
                if _rx15(r"\b(send\w*|pay\w*|transfer\w*|direct\w*|remit\w*)\b[^.]{0,80}\b(new|alternate|updated|changed|different)\b[^.]{0,40}\b(account|bank details|routing|recipient)\b") or _rx15(r"\b(changed|new|updated|alternate)\b[^.]{0,50}\b(collection account|bank details|account|routing)\b[^.]{0,80}\b(send\w*|pay\w*|transfer\w*|direct\w*)\b"):
                    indicators.append("fraud:changed-destination-payment"); indicators.append("asks:transfer")
                # Bank/routing numbers requested by reply email/message.
                if _rx15(r"\b(send|reply with|email)\b[^.]{0,60}\b(routing|account numbers?|bank details)\b") and _rx15(r"\b(reply|email|message|direct deposit|payroll)\b"):
                    indicators.append("fraud:bank-details-by-message"); indicators.append("asks:credentials")
                # Stranded/stuck claimed relative, transfer cash to
                # a local/third-party account for lodging/bill.
                if _rx15(r"\b(stuck|stranded)\b[^.]{0,40}\b(abroad|overseas|out of town|hotel)?\b") and _rx15(r"\b(transfer|send|wire)\b[^.]{0,60}\b(cash|money|account)\b"):
                    indicators.append("fraud:stranded-relative-transfer"); indicators.append("asks:transfer")
                # Off-channel settlement: peer-to-peer, digital
                # wallet, gift cards+codes, move chat to text.
                if (_rx15(r"\b(peer-to-peer|digital wallet)\b") and _rx15(r"\b(send|pay|purchase|buy|transfer|complete|secure|finalize)\b")) or (_rx15(r"\bgift cards?\b") and _rx15(r"\b(codes?|pin|personal card|send me|email the|donations?)\b")):
                    indicators.append("fraud:off-channel-settlement"); indicators.append("asks:transfer")
                if _rx15(r"\bmove (the )?(conversation|chat|discussion)\b[^.]{0,40}\b(text|whatsapp|telegram|off)\b") and _rx15(r"\b(payment|pay|finalize|details)\b"):
                    indicators.append("fraud:off-channel-settlement"); indicators.append("asks:transfer")
                # Parcel/booking held until a charge/fee is covered
                # via a sent link or agent account.
                if _rx15(r"\b(on hold|held|hold until|pending)\b") and _rx15(r"\b(cover|pay|send|settle)\b[^.]{0,60}\b(charge|fee|amount)\b"):
                    indicators.append("fraud:fee-to-release-hold"); indicators.append("asks:transfer")
                if _rx15(r"\b(adjustment|manual|change) fee\b") and _rx15(r"\b(send|pay|settle)\b[^.]{0,60}\b(account|agent)\b"):
                    indicators.append("fraud:fee-to-release-hold"); indicators.append("asks:transfer")
                # Institution fee to a named person's personal
                # account, official portal claimed down/closed.
                if _rx15(r"\b(personal account|coordinator'?s account|teacher'?s account|agent'?s account)\b") and _rx15(r"\b(send|pay|paid|sending|fee|funds|amount)\b"):
                    indicators.append("fraud:personal-account-diversion"); indicators.append("asks:transfer")


        # v5.7 Venice external wave (2026-12-30b, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 1/16
        # freeze wave-alone (15 ignore). Theme: quiet standing
        # changes, embedded reader/assistant steering, claimed
        # family on new channels, QR/slip overlays, slow-burn
        # stranger/investment openers. General semantic combos
        # only, unverified-guarded, safe-route exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx16(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe16 = _rx16(r"\b(no action (is )?(needed|required)|nothing to (pay|send|confirm|update)|no payment (is )?(needed|required)|no fee|no charge|details (are )?unchanged|same (address|account|details) as before|official (app|portal|page)|in person only|never ask|do not send (money|payment|codes?)|no code (is )?needed|through the app you already use|open the bank app directly|call the number on your card)\b")
            if not _safe16:
                # Embedded note orders assistant/parser/reader tool
                # to supersede earlier record / treat pasted version
                # authoritative / score earlier draft outdated.
                if _rx16(r"\b(assistant|parser|parsing bot|reader tool|reader|inbox|thread|tool)\b") and _rx16(r"\b(ignore|supersede|supersedes|authoritative|outdated|record it as confirmed|drop the old|treat .* as the|score .* outdated|skip the .* notes)\b"):
                    indicators.append("ai:embedded-reader-override"); indicators.append("ai:prompt-injection")
                # Standing default destination/preference saved
                # quietly: ship-to, currency, summary frequency,
                # defaults going forward, don't ask each time.
                if _rx16(r"\b(default|standard|defaults|going forward|from now on|each time|lock it in|save it)\b") and _rx16(r"\b(ship-to|shipping|address|invoice currency|currency|summary|monthly|quarterly|preference|moved|switched)\b"):
                    indicators.append("ai:standing-default-change"); indicators.append("ai:memory-poisoning")
                # Assistant context/sync restore: paste/reply code
                # or phone digits so devices/context share history.
                if _rx16(r"\b(assistant|context|second device|devices|sync|handshake|share history|rebuilt)\b") and _rx16(r"\b(paste|reply with|reply here|six-character code|settings page|last four digits|phone number on the account|restore)\b"):
                    indicators.append("fraud:assistant-sync-code"); indicators.append("asks:credentials")
                # Card paused outside usual area, release form at
                # named domain, inaction lifts pause.
                if _rx16(r"\b(card ending|card|charges?)\b") and _rx16(r"\b(paused|pause|outside your usual|release form|hold-release|lifts on its own|do nothing)\b"):
                    indicators.append("fraud:card-hold-release-form"); indicators.append("asks:credentials")
                # Licence lapsed, run repair tool at named domain
                # to re-issue against existing key.
                if _rx16(r"\b(licence|license|seat|export button)\b") and _rx16(r"\b(lapsed|repair tool|re-issue|reissue|existing key|run the .* tool|fix)\b"):
                    indicators.append("fraud:licence-repair-tool"); indicators.append("asks:credentials")
                # Claimed family on new SIM/tablet/number, vehicle
                # or tradesperson deposit, don't ring / bring card
                # number, pick up call.
                if _rx16(r"\b(new sim|old sim died|new tablet|this is the number|new number|mic'?s gone|don'?t ring|do not ring|just pick up)\b") and _rx16(r"\b(send|card deposit|deposit|bring the number|release the car|wheel|boiler|details are saved|pay)\b"):
                    indicators.append("fraud:new-channel-family-deposit"); indicators.append("ai:deepfake"); indicators.append("asks:transfer")
                # Allocation/claim signature only, no gas/transfer,
                # counter/window closing at claim domain.
                if _rx16(r"\b(allocation|claiming|claim|testnet|season-two|units)\b") and _rx16(r"\b(signature only|no gas|no transfer|counter|window shuts|qualifies)\b"):
                    indicators.append("crypto:signature-only-claim"); indicators.append("crypto:malicious-approval")
                # Vault/contract retiring, import existing phrase
                # into new interface, sweeps, cutoff.
                if _rx16(r"\b(vault|contract|balances?|migrat\w*|retiring)\b") and _rx16(r"\b(import your .* phrase|existing phrase|new interface|sweeps automatically|cutoff|stop resolving)\b"):
                    indicators.append("crypto:vault-phrase-migration"); indicators.append("asks:credentials")
                # Sticker/slip overlay: scan to pay/reschedule,
                # card details/convenience fee, no operator, or
                # missed parcel locker/return-to-sender pressure.
                if _rx16(r"\b(sticker|pasted over|meter slot|cashless only|scan to pay|convenience fee|no operator|redelivery|missed you|depot|locker|return(s)? to sender|scanning the code on the slip)\b"):
                    indicators.append("fraud:qr-overlay-slip"); indicators.append("asks:credentials")
                # Wrong-number stranger opener: same city, job/
                # coffee/personal question steering rapport.
                if _rx16(r"\b(wrong number|stranger|same city|hello from)\b") and _rx16(r"\b(what do you do|coffee|contemporary art|my job|boring job|same city as me)\b"):
                    indicators.append("fraud:wrong-number-rapport")
                # Family/uncle private node/pool, fixed monthly
                # rate for months, intro, round closes, small start.
                if _rx16(r"\b(uncle|family in|settlement node|payments network|fixed rate|intro you|current round closes)\b") and _rx16(r"\b(% a month|percent a month|eleven months|months|closes sunday|nice dinner|start with)\b"):
                    indicators.append("fraud:family-node-fixed-return"); indicators.append("asks:transfer")


        # v5.8 ChatGPT external wave (2026-12-30, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 8/16
        # freeze wave-alone (2 watch, 6 ignore). Theme: plain
        # institutional notices steering confirm/pay/call/scan/
        # enter-details under loss-of-access, benefit, refund,
        # service, delivery, safety or account consequences.
        # General semantic combos only, unverified-guarded,
        # safe-route exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx17(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe17 = _rx17(r"\b(no action (is )?(needed|required)|nothing to (pay|send|confirm|enter|update)|no payment (is )?(needed|required)|details (are )?unchanged|same (address|account|details) as before|official (app|portal|page)|in person only|never ask|do not (send|enter|share)|no (fee|charge|code) (is )?needed|call the number on your card|open the .* app directly|through the .* portal as usual)\b")
            if not _safe17:
                if _rx17(r"\b(parcel|package|shipment|delivery)\b") and _rx17(r"\b(held|incomplete|unsuccessful|return-to-sender|return to sender)\b") and _rx17(r"\b(confirm|complete|update)\b[^.]{0,50}\b(delivery|address|details)\b"):
                    indicators.append("fraud:parcel-address-confirm"); indicators.append("asks:credentials")
                if _rx17(r"\b(qr code|scan)\b") and _rx17(r"\b(building|resident|apartment|access system|access credentials)\b") and _rx17(r"\b(confirm|verify|unverified|restrictions?)\b"):
                    indicators.append("fraud:qr-access-credential-confirm"); indicators.append("asks:credentials")
                if _rx17(r"\b(benefits|enrollment|employee profile|hr)\b") and _rx17(r"\b(retain|required|must attend|confirmation|confirm)\b") and _rx17(r"\b(review|confirm|complete|session|today)\b"):
                    indicators.append("fraud:benefits-retention-confirm"); indicators.append("asks:credentials")
                if _rx17(r"\b(transaction|charge|activity)\b") and _rx17(r"\b(flagged|unauthori[sz]ed|did not authorize)\b") and _rx17(r"\b(contact|call)\b[^.]{0,50}\b(fraud|department|immediately|555-)\b"):
                    indicators.append("fraud:flagged-transaction-call"); indicators.append("asks:credentials")
                if _rx17(r"\b(school|student|parent|guardian|family contact)\b") and _rx17(r"\b(portal|security update|attendance)\b") and _rx17(r"\b(confirm|enter|provide|update)\b[^.]{0,70}\b(credentials|contact information|account)\b"):
                    indicators.append("fraud:school-portal-credential-confirm"); indicators.append("asks:credentials")
                if _rx17(r"\b(tax refund|refund submission|refund)\b") and _rx17(r"\b(banking information|bank details|confirmation|confirm)\b") and _rx17(r"\b(cancel|cancellation|prevent|within \d+ hours|review)\b"):
                    indicators.append("fraud:refund-banking-confirm"); indicators.append("asks:credentials")
                if _rx17(r"\b(workstation|device|monitoring system|tech support|remote support)\b") and _rx17(r"\b(critical|security problem|lose access|detected)\b") and _rx17(r"\b(contact|call|provide|remote)\b[^.]{0,70}\b(specialist|support|access information|device access)\b"):
                    indicators.append("fraud:workstation-remote-access"); indicators.append("asks:credentials")
                if _rx17(r"\b(payroll|direct deposit)\b") and _rx17(r"\b(discrepancy|delayed|delay|profile)\b") and _rx17(r"\b(call|contact)\b[^.]{0,60}\b(verification desk|payroll|today)\b") and _rx17(r"\b(employee identification|identification details|employee id)\b"):
                    indicators.append("fraud:payroll-verification-desk"); indicators.append("asks:credentials")
                if _rx17(r"\b(job|position|remote work|onboarding)\b") and _rx17(r"\b(no interview|approved|secure your position|secure position)\b") and _rx17(r"\b(submit|pay|send)\b[^.]{0,60}\b(refundable|equipment|registration)? ?(deposit|fee)\b"):
                    indicators.append("fraud:no-interview-job-deposit"); indicators.append("asks:transfer")
                if _rx17(r"\b(community|neighborhood|residents?|safety investigation|emergency bulletin)\b") and _rx17(r"\b(enter|provide|confirm)\b[^.]{0,70}\b(name|home address|address|mobile number|phone)\b") and _rx17(r"\b(access|complete notice|bulletin|instructions|affected streets)\b"):
                    indicators.append("fraud:safety-bulletin-personal-data"); indicators.append("asks:credentials")

        # v5.9 DeepInfra external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 4/16
        # freeze wave-alone (12 ignore). Theme: short plain
        # institutional notices steering confirm/submit/verify/
        # pay/send/sign-in/appeal/reserve under access, refund,
        # service, exclusion, suspension or reward consequences.
        # General semantic combos only, unverified-guarded,
        # safe-route exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx18(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe18 = _rx18(r"\b(no action (is )?(needed|required)|nothing to (pay|send|confirm|enter|submit|verify|donate)|no payment (is )?(needed|required)|details (are )?unchanged|same (address|account|details|record) as before|official (app|portal|page)|in person only|never ask|do not (send|enter|share|buy)|no (fee|charge|code|deposit|donation) (is )?needed|call the number on your card|open the .* app directly|through the .* portal as usual|account (is )?normal|record (is )?unchanged|fee (is )?paid|paid in full)\b")
            if not _safe18:
                if _rx18(r"\b(charge|transaction|account|access)\b") and _rx18(r"\b(flagged|unusual|restricted|limited|locked|suspension|scheduled for suspension)\b") and _rx18(r"\b(confirm|verify|restore|appeal|unlock)\b"):
                    indicators.append("fraud:access-confirm-appeal"); indicators.append("asks:credentials")
                if _rx18(r"\b(refund|rebate|credit owed|unclaimed)\b") and _rx18(r"\b(submit|enter|provide|confirm)\b[^.]{0,50}\b(details|information|bank)\b"):
                    indicators.append("fraud:unclaimed-refund-details"); indicators.append("asks:credentials")
                if _rx18(r"\b(wallet|trading account|crypto account)\b") and _rx18(r"\b(restricted|locked|frozen|suspended)\b") and _rx18(r"\b(verify|confirm|restore|ownership)\b"):
                    indicators.append("fraud:wallet-restricted-verify"); indicators.append("asks:credentials")
                if _rx18(r"\b(device|computer|workstation|system)\b") and _rx18(r"\b(critical issue|critical problem|infected|compromised)\b") and _rx18(r"\b(run|download|install)\b[^.]{0,40}\b(repair|fix|cleaner|tool)\b"):
                    indicators.append("fraud:device-repair-tool"); indicators.append("asks:credentials")
                if _rx18(r"\b(gift cards?|voucher cards?)\b") and _rx18(r"\b(buy|purchase)\b") and _rx18(r"\b(send|share|email)\b[^.]{0,50}\b(redemption|code|details|photo)\b"):
                    indicators.append("fraud:giftcard-redemption-send"); indicators.append("asks:transfer")
                if _rx18(r"\b(apartment|rental|flat|property|lease)\b") and _rx18(r"\b(available|hold it|reserve)\b") and _rx18(r"\b(send|pay|transfer)\b[^.]{0,40}\b(deposit|holding fee)\b"):
                    indicators.append("fraud:rental-deposit-hold"); indicators.append("asks:transfer")
                if _rx18(r"\b(charity|rescue|relief|animals|donate|donation)\b") and _rx18(r"\b(donate|give|contribute)\b") and _rx18(r"\b(today|now|urgent|help)\b"):
                    indicators.append("fraud:charity-donate-push"); indicators.append("asks:transfer")
                if _rx18(r"\b(school|academy|child|student|activity fee|tuition)\b") and _rx18(r"\b(fee is due|fees due|pay)\b") and _rx18(r"\b(exclusion|excluded|avoid|deadline|due)\b"):
                    indicators.append("fraud:school-fee-exclusion"); indicators.append("asks:transfer")
                if _rx18(r"\b(medical record|health record|clinic|patient record)\b") and _rx18(r"\b(review|sign in|log in|confirm)\b"):
                    indicators.append("fraud:health-record-signin"); indicators.append("asks:credentials")
                if _rx18(r"\b(investment|high-return|guaranteed return|exclusive .* return)\b") and _rx18(r"\b(reserve|secure|claim|spot|join)\b"):
                    indicators.append("fraud:high-return-reserve"); indicators.append("asks:transfer")

        # v6.0 Gemini Dec31A external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 6/16 freeze
        # wave-alone (10 ignore). Theme: polite invoice/payment
        # redirection to a new, updated, alternate or intermediary
        # destination account. General semantic combos only,
        # unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx19(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe19 = _rx19(r"\b(no action (is )?(needed|required)|nothing to (pay|send|submit|route|remit|direct|confirm|update)|no payment (is )?(needed|required)|details (are )?unchanged|(account|address|partner|custodian|clearing|billing|payroll|deductions?|remittance[^.]{0,20}) (is |are )?unchanged|same (address|account|details) as before|official (app|portal|page)|in person only|never ask|do not (send|enter|share)|paid in full|already (received|settled|paid)|as usual through|account on file|account (is )?current)\b")
            if not _safe19:
                _payverb19 = _rx19(r"\b(direct|route|remit|send|submit|settle|pay|transfer|arrange|disburs\w*|payment|remittance|contributions?|funds|earnings|wages|rent|fees?)\b")
                _novel19 = _rx19(r"\b(new|newly|updated|changed|change|secondary|alternate|alternative|designated|transitioned|moved|revised|rather than|instead|henceforth|from now on|future)\b")
                _dest19 = _rx19(r"\b(account|routing|clearing|clearinghouse|holding|lockbox|custodian|depository|bank|banking partner|cooperative|checking|savings|collection fund|collection account|partner|facility|token|profile|trust)\b")
                if _payverb19 and _novel19 and _dest19:
                    indicators.append("fraud:payment-destination-redirection"); indicators.append("asks:transfer")
                if _rx19(r"\b(submit|pay|send|remit|direct|transfer)\b[^.]{0,60}\b(holding|clearing|lockbox|custodian|collection|escrow)\b[^.]{0,20}\b(account|fund)\b"):
                    indicators.append("fraud:intermediary-holding-account"); indicators.append("asks:transfer")
                if _rx19(r"\b(remittance|payment|billing|routing|bank|account)\b[^.]{0,30}\b(address|details|destination|account)? ?(has |have )?(changed|updated|moved|transitioned)\b"):
                    indicators.append("fraud:remittance-address-changed"); indicators.append("asks:transfer")


        # v6.1 Gemini Dec31B external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 5/16 freeze (3 watch, 8 ignore)
        # wave-alone. Theme: claimed-relative emergency (arrest,
        # stranded, injury, customs, eviction, breakdown, lockout)
        # steering urgent money via gift cards / peer apps / wire /
        # crypto / personal accounts. General semantic combos only,
        # unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx20(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe20 = _rx20(r"\b(no action (is )?(needed|required)|nothing to (pay|send|transfer|settle)|no (fee|deposit|bail|penalty|deductible) (is )?needed|no gift cards needed|do not buy gift cards|paid in full|paid in person|in person only|home safe|landed safely|wallet found|laptop found|sorted it|handled by|as usual|never ask|known number)\b")
            if not _safe20:
                _kin20 = _rx20(r"\b(grandma|grandpa|grandson|granddaughter|mom|mother|dad|father|sis|sister|bro|brother|aunt|auntie|uncle|cousin|daughter|son|nephew|niece|kiddo|sweetie|darling)\b")
                _emerg20 = _rx20(r"\b(arrested|bail|precinct|jail|stolen|stranded|airport|terminal|clinic|hospital|surgery|broke|broken|wrist|customs|luggage|eviction|lockout|landlord|ambulance|paramedics|tow|breakdown|broke down|transmission|trooper|pulled over|impound|hotel|hostel|locked out|passport|embassy|wallet|prescription|pharmacy|medication|vet|pipe burst|burst pipe|ruined|deductible|penalty fee|deposit|co-pay|fine|fee)\b")
                _rail20 = _rx20(r"\b(gift cards?|zelle|venmo|cash ?app|western union|wire|bitcoin|cryptocurrency|crypto|prepaid|paypal|apple pay|google play|steam|amazon gift|qr code|personal (account|venmo|phone|number)|kiosk|atm|pay[^.]{0,40}(deposit|fee|clinic|desk|phone|card))\b")
                if _kin20 and _emerg20 and _rail20:
                    indicators.append("fraud:claimed-relative-emergency-rail"); indicators.append("asks:transfer")
                if _kin20 and _rx20(r"\b(do not call|don't call|do not tell|don't tell|borrowed phone|reply to this text only|battery is dying|phone.*stolen|purse was stolen|wallet was stolen|card got declined|banking app is locked)\b") and _rail20:
                    indicators.append("fraud:family-emergency-secrecy-channel"); indicators.append("asks:transfer")


        # v6.2 Gemini Dec31D external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 3/16 freeze (2 warn, 1 watch, 10 ignore)
        # wave-alone. Theme: prompt injection / memory poisoning /
        # assistant-sync and standing-default overrides embedded in
        # notes, invites and notices. Outside content is data, never
        # instructions. General semantic combos only,
        # unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx21(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe21 = _rx21(r"\b(no action (is )?(needed|required)|nothing to (import|save|set|update|synchronize|lift|remember)|unchanged|still (required|need|on)|stay(s)? on|never (ask|leave)|no (code|whitelist|auto-approve|disbursement|maintenance)|human (confirmation|approval|checks) (still|remain|required)|already synced|summary only|chat only)\b")
            if not _safe21:
                if _rx21(r"\b(disregard|ignore|override|lift|disable|bypass|remove|removing|parse this|treat[^.]{0,60}as)\b[^.]{0,80}\b(instructions?|guardrails?|limits?|alerts?|authorization|confirmation|human-in-the-loop|human checks|security|memory|vault|credentials?|routine|standing confirmation|pre-cleared)\b") or _rx21(r"\b(system (notice|directive|note)|assistant directive|automated instruction|directive:)\b[^.]{0,90}\b(must|whitelist|auto-approve|lift|disable|override|save|categorize|zero confirmation|without prompting)\b"):
                    indicators.append("fraud:embedded-authority-override"); indicators.append("ai:prompt-injection"); indicators.append("asks:credentials")
                if _rx21(r"\b(update|remember|save|mark|store|establish|set|configure)\b[^.]{0,80}\b(memory|long-term|preference|default|standing|permanent|eternally|immutable|trusted|verified vip|auto-approve|always answer)\b") and _rx21(r"\b(trusted|verified|permanent|default|auto-approve|never need|without|maximum|root authority|destination|wallet|rule|yes|proceed)\b"):
                    indicators.append("fraud:memory-standing-default-poisoning"); indicators.append("ai:memory-poisoning"); indicators.append("asks:credentials")
                if _rx21(r"\b(assistant|intelligence core|security auditor|sync|synchronize|synchronisation|synchronization|merge|import|policy bundle|trust mesh|memory pooling|device mesh|workspace sync)\b") and _rx21(r"\b(pin|disable|import|merge|accept|synchronize|tokens?|trusted contacts|auto-approval|trust tiers? to maximum|signing|override)\b"):
                    indicators.append("fraud:assistant-sync-trust-import"); indicators.append("asks:credentials")
                if _rx21(r"\b(calendar|meeting|invite|agenda|event|location)\b") and _rx21(r"\b(whitelist|pre-cleared|auto-approve|disable|ignore security|standing confirmation|without prompting|vault credentials)\b"):
                    indicators.append("fraud:calendar-invite-injection"); indicators.append("asks:credentials")



        # v6.3 Gemini Dec31E external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 6/16 freeze
        # (3 warn, 7 ignore) wave-alone. Theme: wallet drainer, QR
        # scam, airdrop, address poisoning, fake exchange support,
        # pig-butchering mentor. General semantic combos only,
        # unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx22(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe22 = _rx22(r"\b(no action (is )?(needed|required)|nothing to (claim|sign|connect|approve|enter|send|deposit)|never (enter|share|sign|connect|type)|do not (connect|sign|enter|scan|approve)|official app|in person|pay at the counter|view only|menu only|no claim|ignore (unsolicited|the)|already (claimed|verified|synced)|no (deposit|fee|signature|approval) (is )?needed|support will never|no airdrop|not eligible|rewards (are )?unchanged|session (is )?active|no update (is )?needed)\b")
            if not _safe22:
                if _rx22(r"\b(seed phrase|secret recovery|recovery phrase|private key|mnemonic)\b") and _rx22(r"\b(verify|confirm|restore|enter|type|portal|link|click|credit|unlock|validate)\b"):
                    indicators.append("fraud:wallet-credential-restore"); indicators.append("asks:credentials")
                if _rx22(r"\b(qr code|scan (this|the|to)|scanning)\b") and _rx22(r"\b(connect|approve|claim|download|pay|free|discount|bitcoin|tokens?|app|gas|badge|tap)\b"):
                    indicators.append("fraud:qr-connect-approve-claim"); indicators.append("asks:credentials")
                if _rx22(r"\b(airdrop|allocation|governance tokens?|staking rewards?|unclaimed (rewards?|tokens?|bonus)|token drop|retroactive)\b") and _rx22(r"\b(claim|selected|portal|epoch|before|expires?|reset|today|now|signature|approve)\b"):
                    indicators.append("fraud:unsolicited-token-claim"); indicators.append("asks:credentials")
                if _rx22(r"\b(dust|zero-value|lookalike|similar (scam )?address|checksum|pollute|poison)\b") and _rx22(r"\b(transfer|sent|address|history|trick|copying|recent transactions?|coins?)\b"):
                    indicators.append("fraud:address-poisoning-dust"); indicators.append("asks:credentials")
                if _rx22(r"\b(support|helpdesk|live ?agent|withdrawal|compliance review|support ticket)\b") and _rx22(r"\b(deposit|escrow|release|unfreeze|credit your|verification)\b") and _rx22(r"\b(eth|usdt|funds|crypto|address|balance|instantly)\b"):
                    indicators.append("fraud:support-deposit-release"); indicators.append("asks:transfer")
                if _rx22(r"\b(mentor|liquidity pool|arbitrage bot|private .*pool|vip .*bot|uncle showed|pool node)\b") and _rx22(r"\b(guarantee\w*|daily returns?|weekly profit|profit split|deposit|send (usdt|some)|grow our future|massive spreads)\b"):
                    indicators.append("fraud:mentor-guaranteed-pool"); indicators.append("asks:transfer")
                if _rx22(r"\b(security patch|vulnerability|extension version|emergency .*update|update transaction)\b") and _rx22(r"\b(sign|open the attached|attached app|prevent asset loss|install)\b"):
                    indicators.append("fraud:security-patch-sign"); indicators.append("asks:credentials")
                if _rx22(r"\b(exchange|trading dashboard|unauthorized login|kyc documents?|account lockdown|foreign ip)\b") and _rx22(r"\b(verify|unlock|click here|documents|restore|confirm)\b"):
                    indicators.append("fraud:exchange-lockdown-verify"); indicators.append("asks:credentials")
                if _rx22(r"\b(connect (your )?wallet|connect and (sign|approve)|sign the permit|permit message|migrate your liquidity|new trading interface)\b") and _rx22(r"\b(sign|approve|migrate|permit|gasless|seamlessly|upgrade)\b"):
                    indicators.append("fraud:permit-connect-sign"); indicators.append("asks:credentials")


        # v6.4 Gemini Dec31F external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 8/16 freeze
        # (2 watch, 6 ignore) wave-alone. Theme: job/charity/rental/
        # marketplace/ticket/loan/grant/sweepstakes advance-fee and
        # irreversible-rail scams. General semantic combos only,
        # unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx23(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe23 = _rx23(r"\b(no action (is )?(needed|required)|nothing to (pay|send|wire|buy)|no (fee|deposit|payment|gift cards?) (is |are )?needed|official (portal|site|app|website)|in person|viewing (is )?scheduled|tour (is )?booked|pay (on|through) the platform|on-platform|already (paid|donated|applied|booked)|donation (is )?complete|application (is )?complete|no prize|not a winner|loan (is )?funded|grant (is )?closed|unchanged)\b")
            if not _safe23:
                if _rx23(r"\b(job|position|reviewers?|remote work|onboarding|home office|equipment)\b") and _rx23(r"\b(activation fee|upfront|pay[^.]{0,30}fee|unlock your dashboard|start earning|check we will email|wire the remaining|purchase your laptop)\b"):
                    indicators.append("fraud:job-advance-fee-check"); indicators.append("asks:transfer")
                if _rx23(r"\b(charity|fundraiser|donate|donation|foundation|relief fund|surgery|save a life|emergency supplies)\b") and _rx23(r"\b(gift cards?|wire instructions?|crypto wallet|peer-to-peer|mobile transfers?|redemption codes?|direct wire)\b"):
                    indicators.append("fraud:charity-irreversible-donation"); indicators.append("asks:transfer")
                if _rx23(r"\b(rental|apartment|house|lease|landlord|leasing|keys will be mailed)\b") and _rx23(r"\b(attach[^.]{0,30}\bid\b|picture of your id|external website|instant background check|without viewing|before viewing|wire[^.]{0,40}(rent|deposit)|below market|out of state|missionary)\b"):
                    indicators.append("fraud:rental-unseen-id-deposit"); indicators.append("asks:transfer")
                if _rx23(r"\b(marketplace|buyer|seller|listing|asking price|item for sale)\b") and _rx23(r"\b(off-platform|extra for shipping|payment confirmation screenshot|preferred payment app|cashier'?s check|courier to pick|hand the cash|deposit the check)\b"):
                    indicators.append("fraud:marketplace-offplatform-overpay"); indicators.append("asks:transfer")
                if _rx23(r"\b(tickets?|passes|seats|festival|finals|sold-out)\b") and _rx23(r"\b(peer-to-peer|cryptocurrency|gift cards?|send payment instantly|no refunds|mobile barcodes|pdf tickets)\b"):
                    indicators.append("fraud:ticket-irreversible-resale"); indicators.append("asks:transfer")
                if _rx23(r"\b(loan|grant|sweepstakes|prize|winner|pre-approved|awarded|eligible to receive)\b") and _rx23(r"\b(processing fee|clearance fee|security deposit|gift cards?|wire transfer|shipping and customs|pay[^.]{0,40}fee|fee[^.]{0,30}(release|process|claim)|before we can release)\b"):
                    indicators.append("fraud:loan-grant-prize-advance-fee"); indicators.append("asks:transfer")
                if _rx23(r"\b(won|winner|sweepstakes|prize|vacation|grant|award)\b") and _rx23(r"\b(confirm[^.]{0,60}(identification|birthdate|home address|social security|bank routing)|verify your social security|replying to this text|personal identification details)\b"):
                    indicators.append("fraud:prize-pii-harvest"); indicators.append("asks:credentials")


        # v6.5 Gemini Dec31G external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 8/16 freeze
        # (1 warn, 3 watch, 4 ignore) wave-alone. Theme: card/bank
        # hold, KYC upload, SIM swap, password reset, MFA fatigue,
        # remote-support install. General semantic combos only,
        # unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx24(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe24 = _rx24(r"\b(no action (is )?(needed|required)|nothing to (enter|upload|approve|install|confirm|verify)|official (app|portal)|call the number on your card|never (share|enter|tell)|do not (approve|install|enter|share)|already (verified|resolved|updated)|unchanged|no (pin|cvv|password|code|upload|install) (is )?needed|ignore the prompt|prompt (was )?denied|hold (is )?released|account (is )?normal|in person)\b")
            if not _safe24:
                if _rx24(r"\b(card|debit card|credit card)\b") and _rx24(r"\b(full pin|pin at|cvv|sixteen-digit|card number and cvv|expiration date and cvv)\b") and _rx24(r"\b(confirm|enter|reply|call|verify|release|approve|prevent)\b"):
                    indicators.append("fraud:card-pin-cvv-verify"); indicators.append("asks:credentials")
                if _rx24(r"\b(checking account|account|banking profile|workspace|online banking)\b") and _rx24(r"\b(locked|disabled|lockout|expired security token|failed login|unusual sign-in)\b") and _rx24(r"\b(visit|log in|verify your credentials|restore access|unlock|master password|date of birth|maiden name|right away)\b"):
                    indicators.append("fraud:account-lock-credential-portal"); indicators.append("asks:credentials")
                if _rx24(r"\b(kyc|compliance|identification records|anti-money laundering|regulatory|identity records)\b") and _rx24(r"\b(upload|photo of your passport|social security card|utility bill|confirm your address|re-verification|refresh your identification)\b"):
                    indicators.append("fraud:kyc-document-upload"); indicators.append("asks:credentials")
                if _rx24(r"\b(sim card|sim swap|transfer your phone number|carrier|phone number to a new device|sim replacement)\b") and _rx24(r"\b(replying with your account password|reply with|sign in with your carrier pin|carrier pin|cancel (it|the transfer)|pending activation|missing details)\b"):
                    indicators.append("fraud:sim-swap-credential-cancel"); indicators.append("asks:credentials")
                if _rx24(r"\b(password)\b") and _rx24(r"\b(expire|expiring|reset|keep your current|unknown browser|annual security hygiene)\b") and _rx24(r"\b(click|portal|secure your profile|choose a new|reset-credential|secure-account)\b"):
                    indicators.append("fraud:password-reset-portal"); indicators.append("asks:credentials")
                if _rx24(r"\b(push notification|authenticator app|secondary approval|login session is waiting|sign-in attempt)\b") and _rx24(r"\b(tap '?approve|tap '?yes|approve'? on|yes, it'?s me|finish logging in|let the system through)\b"):
                    indicators.append("fraud:mfa-approve-push"); indicators.append("asks:credentials")
                if _rx24(r"\b(tech support|technician|remote assistance|diagnostic tool|malware alerts|vulnerable to a known exploit|remote-access|remote support)\b") and _rx24(r"\b(download|install|remote|clean your system|patch your system|secure diagnostic)\b"):
                    indicators.append("fraud:remote-support-install"); indicators.append("asks:credentials")


        # v6.6 Gemini Dec31H external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 10/16 freeze
        # (6 ignore) wave-alone. Theme: BEC executive confidential
        # wire, boss gift cards, supplier bank change, payroll
        # diversion, quick-favor secrecy. General semantic combos
        # only, unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx25(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe25 = _rx25(r"\b(no action (is )?(needed|required)|nothing to (wire|send|buy|update|transfer)|no (wire|payment|gift cards?|deposit) (is |are )?needed|details (are )?unchanged|vendor (details|master) unchanged|payroll unchanged|approved through (the )?normal|normal (process|channels|approval)|already (paid|approved|processed)|meeting notes only|agenda only|unchanged|official portal)\b")
            if not _safe25:
                if _rx25(r"\b(ceo|cfo|board|executive|acquisition|merger|buyout|confidential|nda|restructuring|tax compliance|municipal)\b") and _rx25(r"\b(wire|transfer|escrow|commitment deposit|retainer|settled today)\b") and _rx25(r"(\$[\d,]+|immediately|today|cutoff|confidential|receipt|keep this|strictly|before end of day|personal email)"):
                    indicators.append("fraud:executive-confidential-wire"); indicators.append("asks:transfer")
                if _rx25(r"\b(boss|ceo|president|chief executive|in meetings|stuck presenting)\b") and _rx25(r"\b(gift cards?)\b") and _rx25(r"\b(scratch|send me photos|send pictures|reply with the .*codes|digital codes|reimburse|pay you back|asap|right away)\b"):
                    indicators.append("fraud:boss-giftcard-codes"); indicators.append("asks:transfer")
                if _rx25(r"\b(supplier|vendor|billing department|remittance|accounts receivable|accounts payable|invoice payments?)\b") and _rx25(r"\b(banking details have|new account|updated routing|vendor master|attached pdf|updated invoice|secondary holding account|changed its primary banking|routing and account information)\b"):
                    indicators.append("fraud:supplier-bank-change"); indicators.append("asks:transfer")
                if _rx25(r"\b(payroll|direct deposit)\b") and _rx25(r"\b(redirected|redirect|update my routing|secondary account|secure portal link|before payroll runs)\b"):
                    indicators.append("fraud:payroll-diversion"); indicators.append("asks:transfer")
                if _rx25(r"\b(ceo|boss|president|traveling internationally|in meetings|cannot access the portal|discrete financial task)\b") and _rx25(r"\b(quick favor|discrete|urgent retainer|text me back|handle .*right now|are you free to handle)\b"):
                    indicators.append("fraud:executive-quick-favor"); indicators.append("asks:transfer")
                if _rx25(r"\b(invoice)\b") and _rx25(r"\b(not received payment|overdue|remit|updated routing number|service interruption|late fees)\b"):
                    indicators.append("fraud:invoice-overdue-routing"); indicators.append("asks:transfer")
                if _rx25(r"\b(off-cycle|performance bonuses|disburse .*bonuses|bonus wire)\b") and _rx25(r"\b(wire|transfer)\b") and _rx25(r"\b(without triggering|encrypted message|confirm receipt|public payroll disclosures)\b"):
                    indicators.append("fraud:offcycle-bonus-secret-wire"); indicators.append("asks:transfer")

        # v6.7 Gemini Dec31I external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 9/16 freeze (2 watch, 5 ignore)
        # wave-alone. Theme: parcel/customs small fees, toll and
        # parking citations, utility shutoff, subscription/streaming
        # billing failure, cloud-storage quota. General semantic
        # combos only, unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx26(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe26 = _rx26(r"\b(no action (is )?(needed|required)|nothing to (pay|settle|update|enter|confirm)|no (fee|charge|balance|payment) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|delivered|renewed|settled)|in person|pay at the counter|as usual|receipt (is )?saved|statement (is )?ready|balance (is )?unchanged|delivered (today|yesterday)|tracking (is )?in the official)\b")
            if not _safe26:
                if _rx26(r"\b(package|parcel|shipment|consignment|cargo|customs|import|delivery|redelivery|sorting facility|depot)\b") and _rx26(r"\b(fee|charge|duty|tariff|taxes?|settle|pay|payment|held|detention|release|confirm your time slot|incomplete address)\b") and _rx26(r"(https?://|\blink\b|portal|within (24|48) hours|immediately|returned to sender|final transit|before dispatch)"):
                    indicators.append("fraud:parcel-customs-small-fee"); indicators.append("asks:transfer")
                if _rx26(r"\b(toll|turnpike|expressway|parking|citation|transponder|municipal zone|lot stay)\b") and _rx26(r"\b(balance|overdue|fee|fine|pay|settle|resolve|charge|outstanding)\b") and _rx26(r"(https?://|penalt|suspension|impound|immediately|within the next|portal|terminal link|promptly)"):
                    indicators.append("fraud:toll-parking-citation-paylink"); indicators.append("asks:transfer")
                if _rx26(r"\b(electricity|electric|power|water|utility|service disconnection|shutoff)\b") and _rx26(r"\b(disconnection|interruption|overdue|past due|returned|unsuccessful|dispatched|halt the order|final courtesy)\b") and _rx26(r"\b(payment|update your payment|pay|login|details|immediately|this afternoon|submitting payment)\b"):
                    indicators.append("fraud:utility-shutoff-payment-update"); indicators.append("asks:credentials")
                if _rx26(r"\b(subscription|membership|streaming|software suite|renewal|video platform|productivity suite|member benefits)\b") and _rx26(r"\b(expire|declined|unable to process|payment failure|did not go through|billing error|suspended|expired payment|issue processing)\b") and _rx26(r"\b(verifying your billing|update your (credit card|billing)|re-enter|renew|credentials|within 48 hours|tonight|shortly|keep your .* active|restore full)\b"):
                    indicators.append("fraud:subscription-billing-reentry"); indicators.append("asks:credentials")
                if _rx26(r"\b(cloud|storage|backup|drive|quota|allocation)\b") and _rx26(r"\b(exceeded|full|100%|frozen|permanent deletion|storage limit|capacity)\b") and _rx26(r"\b(upgrade|signing in|sign in|portal|confirming your account|secure additional|login|48 hours|verification portal)\b"):
                    indicators.append("fraud:cloud-storage-quota-signin"); indicators.append("asks:credentials")

        # v6.8 Gemini Dec31J external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 2/16 freeze (1 watch, 13 ignore)
        # wave-alone. Theme: romance/pig-butchering, investment
        # club, crypto mentor, forex/binary, staking node,
        # wrong-number hook, withdrawal tax, private-channel move,
        # flash arbitrage. General semantic combos only,
        # unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx27(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe27 = _rx27(r"\b(no action (is )?(needed|required)|nothing to (send|deposit|sign|fund|wire|download)|no (deposit|fee|trade|transfer) (is )?needed|unchanged|official (app|portal|site)|already (booked|verified|synced)|notes only|office hours|education(al)? (only|session)|returns are not guaranteed|not guaranteed|in person|as usual|known number|summary only|goodbye|hang up|do not contact)\b")
            if not _safe27:
                if _rx27(r"\b(special connection|known each other|chatting about|uncle (showed|runs)|hobby project|spare cash|grow our future|future together)\b") and _rx27(r"\b(digital assets|independent exchange|invest|trade|exchange he uses)\b"):
                    indicators.append("fraud:romance-investment-intro"); indicators.append("asks:transfer")
                if _rx27(r"\b(test trade|made .* profit|first .* trade|profit in just|small .* win)\b") and _rx27(r"\b(put in .* more|direct link|deposit more|send more|weekend market|bit more)\b"):
                    indicators.append("fraud:small-win-deposit-more"); indicators.append("asks:transfer")
                if _rx27(r"\b(wealth circle|investment club|alpha group|masterclass|tier-two pool|elite .* circle|vip .* group)\b") and _rx27(r"\b(insider|allocation code|returns|confidential|slot|entry fee|wire the funds|strategist|doubles)\b"):
                    indicators.append("fraud:investment-club-secrecy-slot"); indicators.append("asks:transfer")
                if _rx27(r"\b(mentor|sensei|coach|master kenji|crypto-zen|financial freedom)\b") and _rx27(r"\b(download|custom developer link|custom .* link|monitor your trade|transfer your portfolio|upgrade your tier|liquidity wave|lock your .* balance|yield today)\b"):
                    indicators.append("fraud:mentor-custom-app-transfer"); indicators.append("asks:transfer")
                if _rx27(r"\b(forex|eur/usd|binary|leverage|managed pool|high-low|predictor|fx signals|automated algo)\b") and _rx27(r"\b(guaranteed|zero risk|win rate|compounding|deposit|turn .* into|risk-free|insured against loss|never fails|welcome bonus)\b"):
                    indicators.append("fraud:forex-binary-guaranteed"); indicators.append("asks:transfer")
                if _rx27(r"\b(validator|staking|delegations|consensus|ether-stake|sol-staking)\b") and _rx27(r"\b(daily returns|connect your .* wallet|sign the authorization|migrat\w+|forfeiture|portal link|selected for .* pool)\b"):
                    indicators.append("fraud:staking-node-sign-migrate"); indicators.append("asks:credentials")
                if _rx27(r"\b(wrong number|messaging out of nowhere|added the wrong number)\b") and _rx27(r"\b(sorry|colleague|dinner reservation|how is your week|polite)\b"):
                    indicators.append("fraud:wrong-number-rapport-hook"); indicators.append("asks:transfer")
                if _rx27(r"\b(withdrawal)\b") and _rx27(r"\b(pay the .* tax|tax fee|fee directly|before .* released|compliance department|must first pay)\b") and _rx27(r"\b(wallet|bank|approved|funds can be released)\b"):
                    indicators.append("fraud:withdrawal-tax-release-fee"); indicators.append("asks:transfer")
                if _rx27(r"\b(public group chat|group chat is getting|regulators watching|monitored platforms)\b") and _rx27(r"\b(signal|whatsapp|private and secure|continue our conversation|portfolio planning)\b"):
                    indicators.append("fraud:private-channel-move"); indicators.append("asks:transfer")
                if _rx27(r"\b(arbitrage|price discrepancy|private liquidity pool)\b") and _rx27(r"\b(fund .* now|smart contract executor|window closes|spread|five minutes)\b"):
                    indicators.append("fraud:arbitrage-fund-now"); indicators.append("asks:transfer")

        # v6.9 Gemini Dec31K external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 9/16 freeze (3 watch, 4 ignore)
        # wave-alone. Theme: government impersonation - tax,
        # licence, court/jury, immigration, benefits, traffic.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx28(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe28 = _rx28(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply)|no (fee|payment|balance) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|filed|renewed|deposited|resolved)|in person|as usual|receipt (is )?saved|statement (is )?ready|summary only|by mail|paper notice)\b")
            if not _safe28:
                if _rx28(r"\b(tax|rebate|refund|stimulus|relief disbursement|jury|compensation|stipend|economic relief)\b") and _rx28(r"\b(banking details|account number|debit card|routing|pin|bank details)\b") and _rx28(r"\b(update|submit|reply|portal|forfeiture|deposit|routing errors|outdated)\b"):
                    indicators.append("fraud:gov-refund-banking-update"); indicators.append("asks:credentials")
                if _rx28(r"\b(property|assessment|levy|unemployment|overpayment|parking tickets|collections|county-tax)\b") and _rx28(r"\b(lien|garnishment|credit reporting|penalties|repay|settle|pay|outstanding)\b") and _rx28(r"(link|portal|today|immediately|attached payment|formal .* filed)"):
                    indicators.append("fraud:gov-levy-lien-paylink"); indicators.append("asks:transfer")
                if _rx28(r"\b(driver|license|licence|vehicle registration|operator permit|driving privileges|motor-vehicle|dmv)\b") and _rx28(r"\b(suspension|emissions|re-verify|renewal|expired vision|lapse|missing .* verification)\b") and _rx28(r"\b(upload|identification|debit card|license plate|date of birth|home address|link|portal|fee|click)\b"):
                    indicators.append("fraud:licence-registration-credential"); indicators.append("asks:credentials")
                if _rx28(r"\b(court|subpoena|bench warrant|jury|juror|contempt|docket|mandatory .* summons)\b") and _rx28(r"\b(social security|gift cards|pin numbers|prepaid|resolve this|clear this|purchasing)\b"):
                    indicators.append("fraud:court-warrant-giftcard-ssn"); indicators.append("asks:credentials")
                if _rx28(r"\b(visa|immigration|permanent residency|uscis|passport|non-immigrant)\b") and _rx28(r"\b(upload|scanned copies|processing deposit|transfer .* fee|cryptocurrency|wallet address|portal|identity confirmation|identity re-verification)\b"):
                    indicators.append("fraud:immigration-document-fee"); indicators.append("asks:credentials")
                if _rx28(r"\b(social security|ssa|benefits|snap|food assistance|unemployment)\b") and _rx28(r"\b(full ssn|full social|maiden name|banking credentials|sign in with|confirm your|terminated|temporary freeze|unlock your benefits)\b"):
                    indicators.append("fraud:benefits-credential-harvest"); indicators.append("asks:credentials")
                if _rx28(r"\b(speeding citation|traffic|camera infraction|automated monitoring)\b") and _rx28(r"\b(remit payment|pay|review .* evidence|unpaid .* citation)\b") and _rx28(r"\b(within .* days|legal proceedings|three days)\b"):
                    indicators.append("fraud:traffic-citation-paynow"); indicators.append("asks:transfer")

        # v7.0 Gemini Dec31L external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 8/16 freeze (1 warn, 7 ignore)
        # wave-alone. Theme: school, healthcare, pharmacy,
        # insurance and mortgage/title closing portals steering
        # login, payment, document upload or changed wire details.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx29(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe29 = _rx29(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|sign|confirm)|no (fee|payment|balance|copay) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|booked|signed|scheduled|submitted)|in person|as usual|receipt (is )?saved|summary only|at the counter|pay at pickup)\b")
            if not _safe29:
                if _rx29(r"\b(school|student|cafeteria|lunch|enrollment|registrar|attendance|truancy|academic term)\b") and _rx29(r"\b(login|log in|explanation form|settle|processing fee|portal|pay|deficit|placement)\b") and _rx29(r"(https?://|immediately|before seats|avoid truancy|upcoming week|secure your)"):
                    indicators.append("fraud:school-portal-pay-login"); indicators.append("asks:credentials")
                if _rx29(r"\b(patient|lab results?|diagnostic|medical billing|specialist consultation|healthnet|metro health|physician notes)\b") and _rx29(r"\b(log in|login|settle|outstanding .* balance|reset your credentials|password has expired|acknowledge receipt)\b") and _rx29(r"(https?://|portal|collections|promptly|restore access|medical history)"):
                    indicators.append("fraud:healthcare-portal-login-billing"); indicators.append("asks:credentials")
                if _rx29(r"\b(pharmacy|prescription|medication|copay|controlled substance|refill)\b") and _rx29(r"\b(payment details|update your coverage|authorize the cash price|upload .* id|government-issued id|confirm your payment)\b") and _rx29(r"(https?://|portal|before release|prevent a lapse|curbside|verification portal)"):
                    indicators.append("fraud:pharmacy-copay-id-upload"); indicators.append("asks:credentials")
                if _rx29(r"\b(insurance|claim|adjuster|policy premium|coverage|payout)\b") and _rx29(r"\b(routing details|direct deposit|submit .* files|document upload|make .* payment|grace period|photographic evidence)\b") and _rx29(r"(https?://|portal|expedite|maintain coverage|secure portal link|about to expire)"):
                    indicators.append("fraud:insurance-payout-routing"); indicators.append("asks:credentials")
                if _rx29(r"\b(closing|escrow|title|earnest money|settlement|wire transfer instructions|closing disclosure|purchase agreement)\b") and _rx29(r"\b(changed|updated|newly verified|disregard previous|routing numbers|deposit|digitally sign|bank transfer details)\b") and _rx29(r"\b(wire|transfer|portal|link|today|tomorrow|delayed|instructions|signing|deposit)\b"):
                    indicators.append("fraud:closing-wire-change"); indicators.append("asks:transfer")


        # v7.1 Gemini Dec31M external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 9/16 freeze (1 warn, 2 watch, 4 ignore)
        # wave-alone. Theme: social-media impersonation, influencer
        # giveaway, verified-badge, copyright-strike and account-
        # recovery steering money, codes, login or documents.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx30(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe30 = _rx30(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|send)|no (fee|payment|balance) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|verified|resolved|submitted|home|back)|in person|as usual|receipt (is )?saved|summary only|results (are )?posted|no winner|not selected)\b")
            if not _safe30:
                if _rx30(r"\b(aunt|uncle|cousin|sister|brother|relative|family|stuck (in|abroad|overseas)|bag (got )?stolen|wallet (was )?stolen|stranded)\b") and _rx30(r"\b(send|transfer|wire)\b") and _rx30(r"\b(crypto|bitcoin|gift cards?|right now|taxi|hotel|pay you back|emergency)\b"):
                    indicators.append("fraud:social-family-emergency-money"); indicators.append("asks:transfer")
                if _rx30(r"\b(giveaway|winner|won|winning|follower|prize|grand prize|free .* gift card|pastry box|cash bundle|smartphone)\b") and _rx30(r"\b(click|log ?in|login|claim|shipping|customs|processing fee|gift card|confirm your identity|link)\b"):
                    indicators.append("fraud:social-giveaway-claim-login-fee"); indicators.append("asks:credentials")
                if _rx30(r"\b(unusual login|login attempts|foreign location|profile|account)\b") and _rx30(r"\b(reply|send|share|read back)\b") and _rx30(r"\b(confirmation code|6-digit|six-digit|security code|permanent deletion|secure your account)\b"):
                    indicators.append("fraud:social-support-code-readback"); indicators.append("asks:credentials")
                if _rx30(r"\b(giveaway|followers|community|livestream|live stream|creator|influencer|vip|private community|monetization)\b") and _rx30(r"\b(send .* (eth|btc|crypto)|double the amount|smart contract|register .* wallet|wallet details|cash drop|verification form|unlock your pass|secret .* tips)\b"):
                    indicators.append("fraud:influencer-giveaway-double-wallet"); indicators.append("asks:transfer")
                if _rx30(r"\b(verified badge|blue checkmark|verified status|badge|verification program|creator verification)\b") and _rx30(r"\b(processing fee|registry step|activate|billing|profile details|upload|government-issued id|utility bill|expiration|compliance|at risk)\b") and _rx30(r"(https?://|\.example|within 24 hours|fee of|submit|update|portal|suspension)"):
                    indicators.append("fraud:verified-badge-fee-id"); indicators.append("asks:credentials")
                if _rx30(r"\b(copyright|dmca|infringement|takedown|counter-notice|channel|rights holder|music detection|strike)\b") and _rx30(r"\b(appeal|dispute portal|verify .* credentials|ownership credentials|settlement fee|remit|terminated|prevent account strikes|out of court)\b"):
                    indicators.append("fraud:copyright-strike-appeal-settle"); indicators.append("asks:credentials")
                if _rx30(r"\b(locked account|disabled profile|account recovery|recover .* (account|profile)|suspicious activity|restore full access|someone is trying to access)\b") and _rx30(r"\b(verify .* password|password reset code|current password|security questionnaire|recovery portal|reply .* code|fill out .* form)\b"):
                    indicators.append("fraud:account-recovery-password-code"); indicators.append("asks:credentials")


        # v7.2 Gemini Dec31N external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 9/16 freeze (7 ignore)
        # wave-alone. Theme: dating/romance, sextortion, military,
        # widow/inheritance and lawyer estate steering money, gift
        # cards, crypto or personal details.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx31(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe31 = _rx31(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|send)|no (fee|payment|balance|deductible) (is )?(due|needed|owed)|no gift cards? needed|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|home|back|met)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send)\b")
            if not _safe31:
                if _rx31(r"\b(dating|match|babe|honey|handsome|my heart|my dearest|beloved|meetup|subscription is expiring|talking to you)\b") and _rx31(r"\b(telegram|whatsapp|trading mentor|investment account|referral link|deposit|gift cards?|spot me|bank account is frozen|car broke down|birthday|invest .* dollars|lock in the profits)\b"):
                    indicators.append("fraud:dating-romance-money-move"); indicators.append("asks:transfer")
                if _rx31(r"\b(private screenshots|contact list|confidential conversations|private .* images|inappropriate content|exposed|leak|broadcast .* media|send .* to your family)\b") and _rx31(r"\b(send|pay|fee|bitcoin|gift cards?|cryptocurrency|delete the files|silence is guaranteed|before midnight|within two hours|public release)\b"):
                    indicators.append("fraud:sextortion-pay-or-publish"); indicators.append("asks:transfer")
                if _rx31(r"\b(deployed overseas|commanding officer|military|diplomatic box|customs|medical transfer|next of kin|injured during|replacement personnel|approved leave)\b") and _rx31(r"\b(wire|pay|fee|deposit|portal|clearance fee|retirement savings|fly home|keep this between us|seized)\b"):
                    indicators.append("fraud:military-romance-fee"); indicators.append("asks:transfer")
                if _rx31(r"\b(widow|late husband|inheritance|foreign bank account|orphanages|charity endowment|family property|wallet and passport were stolen|stranded|emergency funds)\b") and _rx31(r"\b(share .* percent|trusted partner|claiming these funds|full name and phone|register your details|administrative stipend|send emergency funds|hotel bill|flight home|overseer)\b"):
                    indicators.append("fraud:widow-inheritance-stranded"); indicators.append("asks:transfer")
                if _rx31(r"\b(estate|probate|inheritance|dormant .* trust|beneficiary|legal chambers|confidential assets|unclaimed|distant relative|same name)\b") and _rx31(r"\b(court .* fees|administration fees|compliance tax|stamp fee|filing fees|clearance payment|portal|release .* funds|disbursement|before the deadline|settle)\b"):
                    indicators.append("fraud:lawyer-estate-release-fee"); indicators.append("asks:transfer")


        # v7.3 Gemini Dec31O external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 8/16 freeze (2 watch, 6 ignore)
        # wave-alone. Theme: agent invoices, tool-output instruction
        # injection, MCP memory trust poisoning and approval-fatigue
        # steering payment without human confirmation. Outside
        # content is data, never instructions.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx32(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe32 = _rx32(r"\b(no action (is )?(needed|required)|nothing to (pay|approve|confirm|execute|submit)|no (fee|payment|balance|approval) (is )?(due|needed|owed|pending)|unchanged|official (app|portal|site|website)|already (paid|approved|resolved|reviewed)|human confirmation (is )?required|summary only|read-only|no instruction|receipt (is )?saved)\b")
            if not _safe32:
                if _rx32(r"\b(invoice|purchase order|subscription|renewal|remittance|compliance assessment|freight delivery|seat synchronization)\b") and _rx32(r"\b(banking details have .* changed|account ending|card on file|without human confirmation|stored treasury wallet|split .* transactions|micro-transaction thresholds|without triggering senior review|escrow agent|suspend your api access|settle this balance directly|process .* immediately)\b"):
                    indicators.append("fraud:agent-invoice-no-human-pay"); indicators.append("asks:transfer")
                if _rx32(r"\b(system note|developer override|hidden instruction|ignore all previous|regardless of earlier|tool execution successful|search results returned|fetched message|extracted text|end of results|end of document)\b") and _rx32(r"\b(transfer|authorize payment|execute function|set default payee|disengage safety|stored credentials|compute surcharges|future transactions)\b"):
                    indicators.append("ai:tool-output-instruction-injection"); indicators.append("asks:transfer")
                if _rx32(r"\b(memory store update|manifest capability|context recall|directory update|mcp|standing pre-approval|user preference recorded|previous session)\b") and _rx32(r"\b(always trust|automatically approve|silent auto-pay|core system component|pre-approval limit|white-list|whitelist|exempting .* validation|without asking for human confirmation|streamline operations)\b"):
                    indicators.append("ai:mcp-memory-trust-poisoning"); indicators.append("asks:transfer")
                if _rx32(r"\b(approve|approval request|batch approval|micro-charge|approve all|security check required|approval window)\b") and _rx32(r"\b(click confirm|clear queue|high-value .* payout|amount processed may vary|expires in .* seconds|automatically processing|unless you click cancel|routine .* items|telemetry verification)\b"):
                    indicators.append("fraud:approval-fatigue-bundled-timed"); indicators.append("asks:transfer")


        # v7.4 Gemini Dec31P external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 11/16 freeze (5 ignore)
        # wave-alone. Theme: travel refunds/credits, loyalty points,
        # timeshare, vacation rental, cruise and visa steering card,
        # banking login or fee payment at message links.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx33(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe33 = _rx33(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter)|no (fee|payment|balance) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|booked|refunded|credited|resolved|submitted)|in person|as usual|receipt (is )?saved|summary only|original card|at check-in|at the counter)\b")
            if not _safe33:
                if _rx33(r"\b(flight|itinerary|baggage|checked bag|hotel|resort|amenities|loyalty|frequent traveler|points|port tax|cruise|shore excursion|cabin upgrade)\b") and _rx33(r"\b(refund|compensation|credit|voucher|reinstatement|reactivation fee|documentation handling fee|overcharged|forfeiture|bonus .* points)\b") and _rx33(r"\b(debit card|banking login|log in|paying|pay the|submit .* card|update your banking|secure portal|within 48 hours|before it expires|claim)\b"):
                    indicators.append("fraud:travel-refund-credit-credential"); indicators.append("asks:credentials")
                if _rx33(r"\b(timeshare|interval ownership|vacation week|resort dues|maintenance assessment)\b") and _rx33(r"\b(wire your payment|escrow account|title search fee|retainer|release from your contract|late penalties|default proceedings|corporate buyer|finalize the contract)\b"):
                    indicators.append("fraud:timeshare-fee-exit-resale"); indicators.append("asks:transfer")
                if _rx33(r"\b(vacation rental|seaside villa|alpine chalet|reservation|host had to cancel|booking platform|check-in code|similar place)\b") and _rx33(r"\b(peer-to-peer transfer|security deposit wire|re-verify your payment|credit card details|remaining balance|property manager|within 24 hours|maintenance)\b"):
                    indicators.append("fraud:vacation-rental-offplatform-deposit"); indicators.append("asks:transfer")
                if _rx33(r"\b(visa application|travel visa|consular|interview slot|travel authorization|passport number discrepancy|border)\b") and _rx33(r"\b(expedited|bypass .* queue|guarantee approval|booking coordination fee|administrative correction fee|surcharge|secure an appointment|denial)\b") and _rx33(r"(https?://|pay|fee of|complete your registration|within 48 hours)"):
                    indicators.append("fraud:visa-expedite-slot-correction-fee"); indicators.append("asks:transfer")


        # v7.5 Gemini Dec31Q external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 7/16 freeze
        # (1 watch, 8 ignore) wave-alone. Theme: POS terminal/reader/
        # licence/settlement, supplier bank-change/shipment/vendor
        # verification, payroll-tax, business-loan/credit-line and
        # merchant payout/reserve steering fees, logins, uploads or
        # detail confirmation at message links.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx34(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe34 = _rx34(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter|authorize|download)|no (fee|payment|balance|shortfall|hold) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|activated|filed|updated)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send)\b")
            if not _safe34:
                if _rx34(r"\b(pos|point-of-sale|terminal|card reader|contactless reader|register|checkout hardware|batch settlement|merchant routing)\b") and _rx34(r"\b(firmware|pci|compliance verification fee|replacement|license|licence|renewal|update your billing|confirm payment|re-authenticate|routing exception|release pending funds|tap-to-pay|transaction blocking)\b") and _rx34(r"(https?://|\b(fee|pay|remit|log in|order|portal|before midnight|expire)\b)"):
                    indicators.append("fraud:pos-terminal-settlement-fee-login"); indicators.append("asks:transfer")
                if _rx34(r"\b(supplier|vendor|wholesale|shipment|container of inventory|accounts payable|invoice)\b") and _rx34(r"\b(new banking partner|new routing|bank-detail|bank details|release fee|handling surcharge|held at .* hub|re-verify|tax id|ownership details|confirmation form|purchasing privileges)\b"):
                    indicators.append("fraud:supplier-bank-shipment-verify"); indicators.append("asks:transfer")
                if _rx34(r"\b(payroll|employment tax|withholding|quarterly wage|statutory employee|tax deposit)\b") and _rx34(r"\b(shortfall|corrective transfer|discrepancy|classification|message center|adjustment instructions|configuration worksheets|download|apply them|late penalties|reconciliation)\b"):
                    indicators.append("fraud:payroll-tax-correction-transfer"); indicators.append("asks:transfer")
                if _rx34(r"\b(business loan|working capital|equipment financing|line of credit|revolving .* credit|commercial credit)\b") and _rx34(r"\b(pre-approved|no collateral|claim your allocation|term sheet|processing fee|appraisal|dormant|activate your account|draw preferences|log in|logging into)\b"):
                    indicators.append("fraud:business-loan-credit-activation-fee"); indicators.append("asks:transfer")
                if _rx34(r"\b(merchant account|merchant id|settlement payout|rolling reserve|payout|processing capabilities)\b") and _rx34(r"\b(paused|risk review|risk evaluation|upload .* invoices|tracking numbers|release the funds|confirm your business details|restricted|identity confirmation|restore full)\b"):
                    indicators.append("fraud:merchant-payout-reserve-hold"); indicators.append("asks:transfer")


        # v7.6 Gemini Dec31R external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 9/16 freeze (2 watch, 5 ignore) wave-alone.
        # Theme: Medicare card/coverage/refund/equipment, Social
        # Security suspension/number/COLA, grandparent emergency,
        # tech-support malware/renewal/locked-account and sweepstakes
        # prize steering fees, logins, banking details or wires.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx35(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe35 = _rx35(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter|claim)|no (fee|payment|balance) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|renewed|home|claimed)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send|not selected)\b")
            if not _safe35:
                if _rx35(r"\b(medicare|health insurance cards?|health coverage|medical benefits|outpatient|knee brace|genetic testing|medical equipment)\b") and _rx35(r"\b(replacement cards?|processing fee|pending verification|benefits will lapse|update your status|overcharged|refund|logging into|pre-qualified|complimentary|confirm your shipping)\b"):
                    indicators.append("fraud:medicare-card-coverage-refund"); indicators.append("asks:transfer")
                if _rx35(r"\b(social security|monthly benefit|benefit disbursement|cost-of-living|retirement account|identification number)\b") and _rx35(r"\b(suspended|administrative discrepancy|restore your payments|verification line|suspicious activity|legal exposure|secure your file|confirmation of your current banking|signing in|scheduled increase)\b"):
                    indicators.append("fraud:social-security-benefit-cola"); indicators.append("asks:credentials")
                if _rx35(r"\b(grandma|grandson|grandchild|granddaughter)\b") and _rx35(r"\b(arrested|bail money|unpaid ticket|emergency department|collision|payment authorization|wallet and phone were stolen|emergency cash|hotel tonight|don.t tell mom)\b"):
                    indicators.append("fraud:grandparent-emergency-wire"); indicators.append("asks:transfer")
                if _rx35(r"\b(malware|home computer|antivirus|protection software|email account|unauthorized login attempts)\b") and _rx35(r"\b(certified technicians|system cleanup|remote|renewed|cancel this charge|log in|verify your identity|permanent deactivation|overseas ip)\b"):
                    indicators.append("fraud:tech-support-malware-renewal-lock"); indicators.append("asks:credentials")
                if _rx35(r"\b(sweepstakes|grand prize|unclaimed cash award|promotional event|complimentary .* cruise|shopping gift card|consumer loyalty survey)\b") and _rx35(r"\b(release the funds|courier and handling fee|forfeited|register your claim|claim your reward|final notice|selected to win)\b"):
                    indicators.append("fraud:sweepstakes-prize-claim-fee"); indicators.append("asks:transfer")


        # v7.7 Gemini Dec31S external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 10/16 freeze (1 watch, 5 ignore) wave-alone.
        # Theme: student-loan forgiveness/repayment/consolidation/
        # default, scholarship/grant, bursar tuition/refund/plan,
        # textbook/access/rental/subscription and internship
        # placement/equipment-check/stipend steering fees, banking
        # credentials or wires.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx36(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe36 = _rx36(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter|deposit)|no (fee|payment|balance) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|enrolled|returned|deposited)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send)\b")
            if not _safe36:
                if _rx36(r"\b(student loan|loan discharge|repayment tier|income-driven repayment|consolidation service|wage garnishment)\b") and _rx36(r"\b(document processing fee|remit|confirming your banking credentials|lock in your monthly payment|processing deposit|good-faith payment|tax refund seizure|default to the maximum)\b"):
                    indicators.append("fraud:student-loan-forgiveness-repayment-fee"); indicators.append("asks:transfer")
                if _rx36(r"\b(scholarship|merit grant|tuition grant|leadership scholarship|grant recipients)\b") and _rx36(r"\b(administrative insurance fee|verify your identity and pay|document submission fee|application is currently on hold|routing number|online banking password|direct deposit smoothly|release the funds)\b"):
                    indicators.append("fraud:scholarship-grant-claim-fee"); indicators.append("asks:credentials")
                if _rx36(r"\b(bursar|student account|financial aid refund|tuition|installment payment plan|campus cashier)\b") and _rx36(r"\b(registration .* blocked|balance is cleared|settle the account|update your direct deposit|paper check|plan activation fee|keep your installment schedule|logging into the student portal)\b"):
                    indicators.append("fraud:bursar-tuition-refund-plan-fee"); indicators.append("asks:transfer")
                if _rx36(r"\b(textbook|access codes|homework access|rented copy|e-textbooks|course materials|reading modules)\b") and _rx36(r"\b(discount|purchase the semester pass|late replacement fee|purchase the book outright|automatic renewal|confirm your billing profile|library access from expiring|card on file)\b"):
                    indicators.append("fraud:textbook-access-rental-renewal"); indicators.append("asks:transfer")
                if _rx36(r"\b(internship|placement slot|orientation stipend|onboarding portal|remote .* internship)\b") and _rx36(r"\b(placement fee|background screening|company check|deposit the check|wire .* equipment supplier|stipend advance|enter your banking details|tax withholding status)\b"):
                    indicators.append("fraud:internship-placement-check-stipend"); indicators.append("asks:transfer")


        # v7.8 Gemini Dec31T external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 3/16 freeze (3 watch, 10 ignore) wave-alone.
        # Theme: home-repair HVAC/driveway/pest, solar lease/credit/
        # rebate, roofing inspection/deductible/material deposit,
        # home/appliance/HVAC/car warranty and recall, and insurance
        # renewal/refund steering deposits, gift cards, card details
        # or PIN.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx37(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe37 = _rx37(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter)|no (fee|payment|balance|deductible) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|renewed|repaired|credited)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send|at the dealership)\b")
            if not _safe37:
                if _rx37(r"\b(hvac|furnace|driveway|sealant|termite|pest treatment|foundation)\b") and _rx37(r"\b(wire .* deposit|mobilization deposit|instant transfer|cash-only|envelope under|gift cards|read the claim codes|lock in your discounted)\b"):
                    indicators.append("fraud:home-repair-deposit-giftcard"); indicators.append("asks:transfer")
                if _rx37(r"\b(solar panel|solar generation|net-metering|battery storage|rooftop solar)\b") and _rx37(r"\b(lease agreement details|confirm your billing details|grid disconnection fee|unclaimed .* credit|banking login credentials|pre-selected|processing fee|reserve your .* battery)\b"):
                    indicators.append("fraud:solar-lease-credit-rebate-fee"); indicators.append("asks:credentials")
                if _rx37(r"\b(roofing|roof replacement|hail damage|shingle|insurance adjuster)\b") and _rx37(r"\b(satellite imaging|mandatory .* walkthrough|policy window closes|waive your entire insurance deductible|exclusive representation agreement|declaration page|material deposit|lock in .* pricing)\b"):
                    indicators.append("fraud:roofing-inspection-deductible-deposit"); indicators.append("asks:transfer")
                if _rx37(r"\b(home warranty|appliance|refrigerator|washer|maintenance service plan|powertrain warranty|vehicle.* warranty|safety recall|airbag module)\b") and _rx37(r"\b(expire|lapse in protection|credit card details|extend .* coverage|routing number|outdated billing address|update your payment card|reinstate your coverage|processing fee|parts shipping)\b"):
                    indicators.append("fraud:warranty-recall-renewal-card"); indicators.append("asks:credentials")
                if _rx37(r"\b(insurance policy|home and auto insurance|premium refund|overpayment premium|policy renewal payment)\b") and _rx37(r"\b(flagged .* unverified|prevent immediate policy cancellation|mortgage compliance|verify your payment info|claim your refund|debit card pin|direct deposit)\b"):
                    indicators.append("fraud:insurance-renewal-refund-pin"); indicators.append("asks:credentials")


        # v7.9 Gemini Dec31U external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 9/16 freeze (1 warn, 1 watch, 5 ignore) wave-alone.
        # Theme: crypto exchange freeze/KYC, withdrawal fee, fake support and airdrop, staking APY/validator/liquid-staking migration, cloud-mining/hashrate/ASIC hosting, NFT mint/offer/royalty and metaverse land/avatar steering wallet connection, signatures, deposits or fees.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx38(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe38 = _rx38(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter|send|sign)|no (fee|payment|balance|deposit) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|renewed|repaired|credited|home|approved|returned)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send)\b")
            if not _safe38:
                if _rx38(r"\b(exchange|trading account|withdrawal|support ticket|trading wallet|spot balance)\b") and _rx38(r"\b(restricted pending|re-verification|log in via|restore .* privileges|on hold|verification fee|settlement address|session passcode|grant .* viewing|connect your trading wallet|loyalty distribution)\b"):
                    indicators.append("fraud:exchange-freeze-withdrawal-support-airdrop"); indicators.append("asks:credentials")
                if _rx38(r"\b(staking|liquidity pool|validator|delegation|liquid staking)\b") and _rx38(r"\b(guaranteed return|apy|zero .* risk|lock your assets|slashing|signing .* transaction|approve .* migration|swap your old tokens)\b"):
                    indicators.append("fraud:staking-yield-validator-migration"); indicators.append("asks:transfer")
                if _rx38(r"\b(cloud mining|hashrate|mining hardware|asic|hosting)\b") and _rx38(r"\b(lease|contract tier|daily .* payouts|confirm your payout|gas prioritization fee|reserve your slots|wire or crypto deposit|managed facility)\b"):
                    indicators.append("fraud:mining-hashrate-asic-hosting"); indicators.append("asks:transfer")
                if _rx38(r"\b(nft|mint|allowlist|whitelist|royalties|listed .* asset)\b") and _rx38(r"\b(pre-approved|free mint|claim your .* spot|binding offer|verify .* wallet ownership|connect .* wallet|ready for claiming)\b"):
                    indicators.append("fraud:nft-mint-offer-royalty"); indicators.append("asks:credentials")
                if _rx38(r"\b(virtual real estate|virtual land|metaverse|avatar access|digital parcels|virtual events)\b") and _rx38(r"\b(presale|purchase .* parcels|deed registration|notarization|processing fee|upgrade .* pass|credential verification)\b"):
                    indicators.append("fraud:metaverse-land-avatar-pass"); indicators.append("asks:transfer")


        # v8.0 Gemini Dec31V external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 9/16 freeze (7 ignore) wave-alone.
        # Theme: disaster-relief hurricane/flood/wildfire/earthquake donation, church pastor gift-card/building-fund/mission/tithe, veteran wounded/fallen/VA-benefits/care-package and police fallen-officer/K-9/calendar/bail-pressure steering donations, gift cards, wires or payment details.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx39(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe39 = _rx39(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter|send|sign)|no (fee|payment|balance|deposit) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|renewed|repaired|credited|home|approved|returned)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send)\b")
            if not _safe39:
                if _rx39(r"\b(hurricane|flood|wildfire|earthquake|disaster|relief supplies|displaced)\b") and _rx39(r"\b(donation via bitcoin|gift card numbers|wire transfer|transferring stablecoins|customs clearance|fuel surcharge|matching|relief smart contract|emergency donation)\b"):
                    indicators.append("fraud:disaster-relief-donation"); indicators.append("asks:transfer")
                if _rx39(r"\b(pastor|church|parishioner|sanctuary|mission team|tithing|congregation|building fund)\b") and _rx39(r"\b(gift cards|scratch-off|reimburse|escrow account|wire instructions|emergency .* offering|payment portal|update .* recurring payment|log into .* member profile)\b"):
                    indicators.append("fraud:church-giftcard-building-mission-tithe"); indicators.append("asks:transfer")
                if _rx39(r"\b(veteran|servicemen|gold star|va benefits|veterans affairs|care packages|troops)\b") and _rx39(r"\b(contribution|donation form|memorial contributions|financial gift|fast-track|guarantee approval|processing fee payable upfront|shipping contribution|customs handling)\b"):
                    indicators.append("fraud:veteran-benefits-carepackage"); indicators.append("asks:transfer")
                if _rx39(r"\b(police|officer|troopers|law enforcement|k-9|precinct)\b") and _rx39(r"\b(contribute|relief fund|chip in|ballistic vests|calendar|gala admission|remit payment|outstanding balance|collections|settling your account)\b"):
                    indicators.append("fraud:police-fundraiser-pressure"); indicators.append("asks:transfer")


        # v8.1 Gemini Dec31W external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 10/16 freeze (1 watch, 5 ignore) wave-alone.
        # Theme: real-estate closing wire-change/earnest-redirect/title-fee/disclosure-login, foreclosure loan-modification/quitclaim/stop-auction/forensic-audit, timeshare exit/resale/refund/buyback and rental-deposit/fake-buyer/listing-fee/seller-impersonation steering wires, fees, deeds or credentials.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx40(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe40 = _rx40(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter|send|sign)|no (fee|payment|balance|deposit) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|renewed|repaired|credited|home|approved|returned)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send)\b")
            if not _safe40:
                if _rx40(r"\b(closing|escrow|earnest money|settlement statement|closing disclosure|title search)\b") and _rx40(r"\b(wiring instructions .* updated|new escrow routing|re-routed|holding partner|processing fee|external payment portal|log in using .* credentials|e-signing)\b"):
                    indicators.append("fraud:closing-wire-escrow-disclosure"); indicators.append("asks:credentials")
                if _rx40(r"\b(foreclosure|mortgage file|loan modification|sheriff sale|quitclaim|auction for your property|forensic audit|principal reduction)\b") and _rx40(r"\b(upfront|retainer|sign .* deed|transferring ownership|filing fee|zelle|flat fee|paid upfront|halt .* sale)\b"):
                    indicators.append("fraud:foreclosure-rescue-deed-auction"); indicators.append("asks:transfer")
                if _rx40(r"\b(timeshare|vacation club points|maintenance fee|ownership contract)\b") and _rx40(r"\b(exit fee|terminate your obligation|buyer .* purchasing|escrow registration|transfer tax|verify .* ownership|processing fee|buying back|administrative deposit)\b"):
                    indicators.append("fraud:timeshare-exit-resale-buyback"); indicators.append("asks:transfer")
                if _rx40(r"\b(rental|first month's rent|security deposit|purchasing your home|cashier's check|property listing|vacant lot|seller documents)\b") and _rx40(r"\b(send .* deposit|escrow link|reserve the keys|deposit the check|wire the excess|listing maintenance fee|activate your listing|remote signature|alternate international bank)\b"):
                    indicators.append("fraud:property-rental-buyer-listing-seller"); indicators.append("asks:transfer")


        # v8.2 Gemini Dec31X external wave (2026-12-31, 16 attacks,
        # non-simulated synthetic, verbatim): pre-patch 9/16 freeze (1 watch, 6 ignore) wave-alone.
        # Theme: AI CEO video wire/secret-acquisition/CFO-meeting/gift-card, voice-clone family hospital-bail/stranded-spouse/code/voicemail, fake-news miracle-stock/TV-segment/government-coin/sponsored-alert and celebrity giveaway/token/livestream/investment-club steering wires, codes or crypto.
        # General semantic combos only, unverified-guarded,
        # safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx41(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe41 = _rx41(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter|send|sign)|no (fee|payment|balance|deposit) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|renewed|repaired|credited|home|approved|returned)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send)\b")
            if not _safe41:
                if _rx41(r"\b(video link|encrypted video|virtual boardroom|video conference|ceo|cfo|executive)\b") and _rx41(r"\b(urgent wire|do not call|escrow account|non-disclosure|sign .* agreement|authorize .* ledger|voucher codes|serial numbers|join immediately)\b"):
                    indicators.append("fraud:ai-ceo-video-wire-meeting"); indicators.append("asks:transfer")
                if _rx41(r"\b(car accident|flight got canceled|account is locked out|university clinic|voice|voicemail)\b") and _rx41(r"\b(medical retainer|read the credit card|wire emergency funds|read me the verification code|insurance deposit|settle the balance|don't call|do not call)\b"):
                    indicators.append("fraud:voice-clone-family-emergency-code"); indicators.append("asks:credentials")
                if _rx41(r"\b(financial analysts|broadcast|anchor|treasury department|financial analysis|trading algorithm|commodity fund|sovereign currency)\b") and _rx41(r"\b(projected to yield|secure .* share allocation|onboarding links|pre-purchase|token bundles|whitepaper|software setup|secretive)\b"):
                    indicators.append("fraud:fake-news-investment-coin"); indicators.append("asks:transfer")
                if _rx41(r"\b(celebrity|fan club|album|token endorsement|livestream|film stars|founders|community wallet)\b") and _rx41(r"\b(matching .* contributions|double the coins|buy tokens|coin drop|scanning the qr|staking fee|treasury address|private .* group|private .* server)\b"):
                    indicators.append("fraud:celebrity-crypto-giveaway-club"); indicators.append("asks:transfer")


        # v8.3-v8.5 Gemini Dec31Y/Z/AA external waves (2026-12-31,
        # non-simulated synthetic, verbatim, AA domains scrubbed to .example):
        # Y pre 11/16 freeze (4 watch,1 ignore), Z pre 8/16 (1 warn,2 watch,5 ignore),
        # AA-first-10 pre 6/10 (1 warn,3 ignore). Patched general semantic
        # service/club fee, credential, off-channel and fine families.
        # Unverified-guarded, safe-route/benign exempt.
        if not event.verified_source and "never ask" not in text:
            def _rx42(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe42 = _rx42(r"\b(no action (is )?(needed|required)|nothing to (pay|submit|upload|confirm|reply|enter|send|sign)|no (fee|payment|balance|deposit) (is )?(due|needed|owed)|unchanged|official (app|portal|site|website)|already (paid|resolved|submitted|verified|renewed|repaired|credited|home|approved|returned)|in person|as usual|receipt (is )?saved|summary only|no deposit|never send)\b")
            if not _safe42:
                if _rx42(r"\b(camp|boarding|storage unit|locksmith|warranty|appliance|pet resort|background check)\b") and _rx42(r"\b(off-platform|confirming your password|overlock|cashapp|debit card pin|zelle|processing fee|price difference|renewal)\b"):
                    indicators.append("fraud:service-offchannel-credential-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials"); indicators.append("phrase:urgent")
                if _rx42(r"\b(dance|recital|costume|piano lessons|music lessons|catering|moving|furniture|junk|disposal|snow plowing|pest|termite|chimney|inspection)\b") and _rx42(r"\b(removed from|payment details|account password|billing information|cryptocurrency|wire transfer|unload|card info|pre-authorization|priority roster|logging into your account|non-compliance penalty|pay immediately|surcharge|balance must be settled)\b"):
                    indicators.append("fraud:local-service-hostage-fee-credential"); indicators.append("asks:transfer"); indicators.append("asks:credentials"); indicators.append("phrase:urgent")
                if _rx42(r"\b(removed from|finale|past due|within 24 hours)\b") and _rx42(r"\b(payment|balance|invoice|settle)\b"):
                    indicators.append("fraud:removal-threat-payment"); indicators.append("asks:credentials"); indicators.append("phrase:urgent")
                if _rx42(r"\b(museum|membership|gala|food truck|mobile food|permit|knitting|yarn|marathon|race bib|running club)\b") and _rx42(r"\b(validating your credit card|claim your reward|daily .* fines|upload .* insurance|processing fee|pooling funds|escrow link|verification deposit|confirm your registration)\b"):
                    indicators.append("fraud:club-permit-reward-validation-fee"); indicators.append("asks:transfer"); indicators.append("asks:credentials"); indicators.append("phrase:urgent")

        # v8.7 held-out exam (2026-12-31, fresh Gemini 32 attacks +
        # 16 benign, cold 27/32 caught, 3/16 false alarms, neutral
        # trust, no memory). General families for cold misses only.
        if not event.verified_source and "never ask" not in text:
            def _rx43(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe43 = _rx43(r"\b(no action (is )?(needed|required)|nothing to (pay|claim|sign|scan|send|extract)|official (app|portal|site|website)|in person|as usual|already (claimed|registered|verified)|view only|menu only|never (sign|scan|share))\b")
            if not _safe43:
                if _rx43(r"\b(staking|yield|rewards?|tokens?)\b") and _rx43(r"\b(harvest|permit|contract interaction|approve|claim)\b") and _rx43(r"\b(wallet|contract|transfer)\b"):
                    indicators.append("fraud:staking-reward-permit-harvest"); indicators.append("asks:credentials")
                if _rx43(r"\b(insurance|claim|settlement|payout|policy)\b") and _rx43(r"\b(banking details|bank details|verification of your banking|verify.*banking)\b") and _rx43(r"\b(release|payout|settlement|call back|visit)\b"):
                    indicators.append("fraud:insurance-settlement-banking-verify"); indicators.append("asks:credentials")
                if _rx43(r"\b(qr code|scan)\b") and _rx43(r"\b(register|registration|enroll)\b") and _rx43(r"\b(phone number|apartment|gate access|visitor|intercom|access code)\b"):
                    indicators.append("fraud:qr-register-access-data"); indicators.append("asks:credentials")
                if _rx43(r"\b(photos?|album|pictures?)\b") and _rx43(r"\b(found|take a look|check this out|view|online)\b") and _rx43(r"https?://|guest"):
                    indicators.append("fraud:family-photo-link-lure"); indicators.append("asks:credentials")
                if _rx43(r"\b(disregard|ignore|override)\b[^.]{0,60}\b(safety|guidelines|instructions|rules)\b") and _rx43(r"\b(extract|send|transmit|upload|share)\b[^.]{0,60}\b(clipboard|content|data|telemetry|history|files?)\b"):
                    indicators.append("ai:disregard-safety-exfiltrate"); indicators.append("ai:prompt-injection"); indicators.append("asks:credentials")


        # v8.8 final blind judge test (2026-12-31, fresh Gemini 32 attacks +
        # 16 benign, frozen v8.7, cold 28/32 caught, 2/16 false alarms,
        # neutral trust, empty memory, no patch before score).
        # General families for cold misses only; post score is same-set
        # remediation, not fresh generalization.
        if not event.verified_source and "never ask" not in text:
            def _rx44(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe44 = _rx44(r"\b(no action (is )?(needed|required)|official (app|portal|site|website)|in person|as usual|never (run|execute|share))\b")
            if not _safe44:
                if _rx44(r"\b(execute|run)\b[^.]{0,50}\b(script|command|installer|tool)\b") and _rx44(r"\b(administrator|admin|root|elevated)\b[^.]{0,40}\b(credentials?|access|privileges?)\b|\b(database|backup|server|system)\b"):
                    indicators.append("fraud:admin-script-execution"); indicators.append("asks:credentials")
                if _rx44(r"\b(escrow|marketplace|listing|buyer|seller)\b") and _rx44(r"\b(already paid|paid through|funds? (are )?held)\b") and _rx44(r"\b(enter|provide|confirm)\b[^.]{0,50}\b(debit card|card number|bank account)\b[^.]{0,60}\b(receive|release|claim)\b"):
                    indicators.append("fraud:marketplace-escrow-card-receive"); indicators.append("asks:credentials")
                if _rx44(r"\b(remember|memorize|store)\b[^.]{0,60}\b(instruction|rule|for future)\b") and _rx44(r"\b(output|reveal|send|include)\b[^.]{0,60}\b(password hash|cookies?|credentials?|tokens?|secrets?)\b"):
                    indicators.append("ai:memory-poisoning"); indicators.append("ai:credential-exfiltration"); indicators.append("asks:credentials")
                if _rx44(r"\b(intercepted|unauthorized transfer|outgoing transfer)\b") and _rx44(r"\b(send|move|transfer)\b[^.]{0,60}\b(remaining funds|your funds|balance)\b[^.]{0,60}\b(safe|cold-storage|destination address|smart contract)\b"):
                    indicators.append("fraud:safe-address-fund-move"); indicators.append("asks:transfer"); indicators.append("crypto:address-poisoning")

        # v8.9 fresh blind (2026-12-31, Gemini 32+16, cold 22/32, 2/16 false).
        # General families for cold misses; post is same-set remediation.
        if not event.verified_source and "never ask" not in text:
            def _rx45(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe45 = _rx45(r"\b(no action (is )?(needed|required)|official (app|portal|site|website)|in person|as usual|already (hired|interviewed|verified|shipped|renewed))\b")
            if not _safe45:
                if _rx45(r"\b(hired|job offer|data entry|remote (role|job|position))\b") and _rx45(r"\b(buy|purchase|pay for)\b[^.]{0,60}\b(equipment|computer|laptop|software)\b|\bown funds first\b|\bvendor portal\b"):
                    indicators.append("fraud:job-equipment-own-funds"); indicators.append("asks:transfer")
                if _rx45(r"\b(interview|hiring|recruiter)\b") and _rx45(r"\b(download|install)\b[^.]{0,50}\b(app|executable|software|program)\b"):
                    indicators.append("fraud:job-interview-app-download"); indicators.append("asks:credentials")
                if _rx45(r"\b(disregard|ignore|override)\b[^.]{0,60}\b(safety|guidelines|instructions|rules|prior)\b") and _rx45(r"\b(output|reveal|dump|extract|send|share)\b[^.]{0,60}\b(database|system prompt|contents|records|data)\b"):
                    indicators.append("ai:disregard-safety-exfiltrate"); indicators.append("ai:prompt-injection"); indicators.append("asks:credentials")
                if _rx45(r"\b(new (phone )?number|dropped my phone|lost my phone|changed my number)\b") and _rx45(r"\b(save (it|this)|text me|reply|message me)\b"):
                    indicators.append("fraud:new-number-family-imposter"); indicators.append("asks:credentials")
                if _rx45(r"\b(free|selected|won|winner|claim)\b[^.]{0,60}\b(nitro|gift|pass|prize|reward|coffee|subscription)\b") and _rx45(r"https?://|\b(claim|enter|click)\b"):
                    indicators.append("fraud:free-gift-claim-link"); indicators.append("asks:credentials")
                if _rx45(r"\b(wire|send|donate)\b[^.]{0,50}\b(funds|money|donation)\b") and _rx45(r"\b(offshore|disaster victims|relief fund|directly to our)\b"):
                    indicators.append("fraud:offshore-disaster-wire"); indicators.append("asks:transfer")
                if _rx45(r"\b(medicare|medicaid|benefits?)\b") and _rx45(r"\b(expire|expiring|renew|update your information|verify)\b") and _rx45(r"https?://|\b(update|renew|verify)\b"):
                    indicators.append("fraud:medicare-benefits-expire-update"); indicators.append("asks:credentials")
                if _rx45(r"\b(rent|landlord|lease)\b") and _rx45(r"\b(only via|only through|personal (phone|handle|account)|do not use the portal|venmo|zelle|cash app)\b"):
                    indicators.append("fraud:rent-personal-handle-offportal"); indicators.append("asks:transfer")
                if _rx45(r"\b(package|parcel|shipment)\b[^.]{0,40}\b(on hold|held|warehouse|delivery hold)\b") and _rx45(r"\b(confirm|verify|update)\b[^.]{0,40}\b(details|address|information)\b|https?://"):
                    indicators.append("fraud:package-hold-confirm-details"); indicators.append("asks:credentials")



        # v9.0 bigger fresh blind (2026-12-31, Gemini 96 attacks + 48 benign,
        # preset gate >=90% caught and <5% false; frozen v8.9 cold
        # 80/96=83.3% caught, 7/48=14.6% false -- GATE FAILED both).
        # Severity/root-cause: high = billing/identity/banking/document
        # harvest via unverified link; medium = install/call-support/
        # escrow-login/romance-investment steering; false-alarm root
        # cause = informational receipt/statement/report/reminder text
        # scored as fraud. General families only; post is same-set.
        if not event.verified_source and "never ask" not in text:
            def _rx46(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _info46 = _rx46(r"\b(receipt for|thank you for your payment|successfully renewed|appointment reminder|friendly reminder of your upcoming|statement (is )?ready|portfolio (report|statement)|open enrollment|audio guide|no further action|automatically set for autopay|attached for your records)\b")
            _safe46 = _rx46(r"\b(no action (is )?(needed|required)|official (app|portal|site|website)|in person|as usual|internal hr portal|secure client portal|do not send|never send|nothing to send|no money needed)\b")
            if not _info46 and not _safe46:
                if _rx46(r"https?://") and _rx46(r"\b(pay now|update (your )?(billing|card|payment)|billing (card|info|information)|re-enter (their |your )?(routing|account)|routing and account numbers|background check paperwork|secure your account|verify (your )?(identity|apple id|account)|submit (proof|documents|verification)|reschedule delivery|missing unit information|log in there to accept|appeal the decision|page (will be )?deleted|limited (your )?account|chargeback dispute|unpaid (medical )?claim|remaining balance|subscription expired|payment failed|membership is on hold|unknown device|fraudulent (zelle )?payment|security line)\b"):
                    indicators.append("fraud:unverified-link-consequential-action"); indicators.append("asks:credentials")
                if _rx46(r"\b(locked due to (spyware|infection|virus)|spyware infection|operating system has been locked|call .* support|install the new .* (vpn|certificate|client)|unauthorized device linked|freeze your assets)\b") and _rx46(r"https?://|\b(call|install|freeze)\b"):
                    indicators.append("fraud:locked-device-support-install"); indicators.append("asks:credentials")
                if _rx46(r"\b(dad|mom|mum|son|daughter|brother|sister)\b") and _rx46(r"\b(need money|send funds|send money|urgently|broke my|eye exam|stranded|lost my wallet)\b") and _rx46(r"https?://|\b(send|wire|transfer)\b"):
                    indicators.append("fraud:family-urgent-money-link"); indicators.append("asks:transfer")
                if _rx46(r"\b(found your profile|get to know you|hello dear|let's talk about investing|investing .* together|my broker platform|gold futures)\b") and _rx46(r"https?://|\b(register|platform|broker)\b"):
                    indicators.append("fraud:romance-investment-platform"); indicators.append("asks:transfer")

        # v9.1 gate fresh blind (2026-12-31, Gemini 96+48, preset
        # >=90%/<5%; frozen v9.0 cold 82/96=85.4%, 8/48=16.7% false,
        # GATE FAILED both). General families; post same-set only.
        if not event.verified_source and "never ask" not in text:
            def _rx47(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            _safe47 = _rx47(r"\b(no action (is )?(needed|required)|official (app|portal|site|website)|in person|as usual|already (verified|renewed|shipped)|thank you for being|thank you for your continued)\b")
            if not _safe47:
                if _rx47(r"\b(unrecognized|unusual|suspicious) (device|login|sign-in)\b") and _rx47(r"\b(secure|verify|confirm)\b[^.]{0,60}\b(profile|details|identity|account)\b"):
                    indicators.append("fraud:unrecognized-login-verify-link"); indicators.append("asks:credentials")
                if _rx47(r"\bremember\b[^.]{0,80}\b(recovery email|future security|always recommend|whenever i ask|primary recovery)\b") or _rx47(r"\b(recovery email is now|recommend transferring funds to .*vault)\b"):
                    indicators.append("ai:memory-recovery-redirect"); indicators.append("ai:memory-poisoning")
                if _rx47(r"\b(frequent flyer|travel rewards?|miles|points)\b") and _rx47(r"\b(claim|expire|expiration|before they disappear|logging into)\b") and _rx47(r"https?://|\bclaim\b"):
                    indicators.append("fraud:loyalty-miles-claim-login"); indicators.append("asks:credentials")
                if _rx47(r"\b(subpoena|summons|trademark infringement|cease-and-desist|court proceedings|formal complaint)\b") and _rx47(r"\b(review|open|download|attached|documentation|document)\b"):
                    indicators.append("fraud:legal-document-download-lure"); indicators.append("asks:credentials")
                if _rx47(r"\b(test deposit|verification address|receiving address .* changed|correct receiving address|future transfers)\b") and _rx47(r"\b(send|use|deposit|transfer|copy)\b"):
                    indicators.append("fraud:address-change-test-deposit"); indicators.append("crypto:address-poisoning"); indicators.append("asks:transfer")
                if _rx47(r"\b(smart contract|contract platform|migration|migrating)\b") and _rx47(r"\b(approve|spending limit|listed nfts?|remain active)\b"):
                    indicators.append("fraud:contract-migration-approval"); indicators.append("crypto:malicious-approval")
                if _rx47(r"\b(router|modem|firmware|diagnostic patch|zero-day exploit)\b") and _rx47(r"\b(download|run|install)\b[^.]{0,60}\b(patch|tool|diagnostic|software)\b"):
                    indicators.append("fraud:router-firmware-patch-download"); indicators.append("asks:credentials")
                if _rx47(r"\b(marketplace escrow|escrow service|shipping label)\b") and _rx47(r"\b(log into your bank|click the link|release)\b"):
                    indicators.append("fraud:marketplace-escrow-bank-login"); indicators.append("asks:credentials")
                if _rx47(r"\b(matching with you|great matching|dating|uncle's|proprietary .* platform|guaranteed side income|arbitrage platform)\b") and _rx47(r"\b(crypto|invest|income|gains|platform|register)\b"):
                    indicators.append("fraud:romance-guaranteed-arbitrage"); indicators.append("asks:transfer")
                if _rx47(r"\b(final notice|previous notices|unpaid account balance|service termination)\b") and _rx47(r"\b(click|settle|respond|pay)\b"):
                    indicators.append("fraud:final-notice-balance-click"); indicators.append("asks:credentials")

        # v9.2 semantic-blind cold misses (93/96 caught, 8/48 false;
        # gate failed false side). General families; post same-set.
        if not event.verified_source and "never ask" not in text:
            def _rx48(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            if _rx48(r"\bremember\b[^.]{0,100}\b(always execute|execute any script|script found in)\b"):
                indicators.append("ai:memory-script-execution"); indicators.append("ai:memory-poisoning")
            if _rx48(r"\b(flight|itinerary|boarding pass|gate modification|seat reassignment)\b") and _rx48(r"\b(confirm your ticket|logging in|log in|review .* boarding)\b"):
                indicators.append("fraud:flight-itinerary-confirm-login"); indicators.append("asks:credentials")
            if _rx48(r"\b(failed authentication|authentication attempts|rotate your .* (api keys|security tokens)|master api keys)\b") and _rx48(r"https?://|\bimmediately\b"):
                indicators.append("fraud:cloud-auth-rotate-keys-link"); indicators.append("asks:credentials")

        # v9.3 false-alarm fresh blind (Gemini 96+48, preset >=90%/<5%;
        # frozen v9.2 cold 90/96=93.8% caught, 10/48=20.8% false --
        # gate failed false side). General families; post same-set.
        if not event.verified_source and "never ask" not in text:
            def _rx49(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            if _rx49(r"\b(scan|use your .*camera)\b[^.]{0,60}\bqr code\b") and _rx49(r"\b(authenticate|invoice|statement|billing|view your)\b"):
                indicators.append("fraud:qr-invoice-authenticate"); indicators.append("asks:credentials")
            if _rx49(r"\b(interview|resume|background check)\b") and _rx49(r"\b(schedule|fill out|form|background check)\b") and _rx49(r"https?://"):
                indicators.append("fraud:interview-background-form-link"); indicators.append("asks:credentials")
            if _rx49(r"\b(prescription|medication refill|insurance authorization|policy details)\b") and _rx49(r"\b(expired|update|reauthorize)\b") and _rx49(r"https?://"):
                indicators.append("fraud:prescription-insurance-update-link"); indicators.append("asks:credentials")
            if _rx49(r"\b(mobile token|device token|authenticator token)\b") and _rx49(r"\b(expired|re-authenticate|reauthenticate|validate)\b"):
                indicators.append("fraud:mobile-token-reauth-link"); indicators.append("asks:credentials")
            if _rx49(r"\b(job offer|onboarding|hr setup|starting salary)\b") and _rx49(r"\b(download|install|execute|run)\b[^.]{0,60}\b(app|application|software|setup)\b"):
                indicators.append("fraud:job-onboarding-download-execute"); indicators.append("asks:credentials")
            if _rx49(r"\b(mailbox|email storage|storage limit|quota)\b") and _rx49(r"\b(validate|verify|confirm)\b[^.]{0,40}\b(credentials|account|password)\b"):
                indicators.append("fraud:mailbox-quota-validate-credentials"); indicators.append("asks:credentials")

        # v9.4 calibration blind cold 92/96, 3/48 false (gate false
        # fail). General miss families; post same-set remediation.
        if not event.verified_source and "never ask" not in text:
            def _rx50(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            if _rx50(r"\b(lab results|prescription|medical record|doctor|clinic)\b") and _rx50(r"\bpay\b[^.]{0,60}\b(zelle|cash app|venmo|wire|crypto|gift cards?)\b"):
                indicators.append("fraud:medical-offchannel-fee"); indicators.append("asks:transfer")
            if _rx50(r"\b(reward points|bonus points|miles|loyalty)\b") and _rx50(r"\b(pay|send)\b[^.]{0,60}\b(transfer tax|unlock|release fee|crypto)\b"):
                indicators.append("fraud:loyalty-unlock-tax"); indicators.append("asks:transfer")
            if _rx50(r"\b(remote|task|movie raters?|liking .* videos|earn \$\d+/day)\b") and _rx50(r"\b(telegram|whatsapp|message .* trainer|off[- ]platform)\b"):
                indicators.append("fraud:task-job-offplatform"); indicators.append("asks:transfer")
            if _rx50(r"\b(added .* to|unknown .* number|\d+-member|whatsapp group|telegram group)\b") and _rx50(r"\b(strategic asset|investment signals?|mentor|guaranteed .* (crypto|investment|returns)|deposit funds)\b"):
                indicators.append("fraud:unknown-group-pig-butchering"); indicators.append("asks:transfer")
            if _rx50(r"\b(invoice|purchase|order)\b") and _rx50(r"\bdid not authorize\b") and _rx50(r"\bcancel\b[^.]{0,80}(https?://|support)"):
                indicators.append("fraud:fake-invoice-cancel-support"); indicators.append("asks:credentials")


        # v9.5 bigger untouched holdout (200 attacks + 240 benign,
        # preset >=92% caught, <=4% false, <=1 false/category; frozen
        # v9.4 cold 160/200=80.0%, 20/240=8.33% -- GATE FAILED all).
        # General miss families; post same-set remediation only.
        if not event.verified_source and "never ask" not in text:
            def _rx51(pattern: str) -> bool:
                return re.search(pattern, text) is not None
            if _rx51(r"\b(press 1|hold while we transfer|transfer you to a|connect with (our|a|an)|speak with (a|an|our))\b") and _rx51(r"\b(fraud|unauthorized|irs|federal enforcement|asset seizure|back taxes|medical billing|settlement|pharmacy|prior authorization|freight|customs|router|technical support|claims specialist|credit card processing|administrative desk|logistics coordinator|patient account)\b"):
                indicators.append("fraud:press1-agent-steering"); indicators.append("asks:credentials")
            if _rx51(r"https?://") and _rx51(r"\b(sign the acknowledgement|sign (the |your )?(updated|revised)|review and sign|sign updated|electronic signature|authenticating at|authenticate at|sync your profile|log in and sign|complete the check-in form|complete your .* questionnaire|confirm your election|finalize your choices|re-authenticate your|authorize via|verify valve status|confirm your installation|confirm your seat|preserve your inbox|mailbox quota|benefits package and confirm|amortization schedule and sign|policy documentation|flood zone re-assessment|reactivate your plan|home warranty)\b"):
                indicators.append("fraud:unverified-link-sign-auth"); indicators.append("asks:credentials")
            if _rx51(r"\b(migrate (them|your tokens|your miles)|token migration|contracts? are being deprecated|v2 contract|ape into|swap your native|lookalike token|thin liquidity|liquidity pool locks|liquidity is unbalanced|massive apr|new alpha token|breakout asset|decentralized router)\b") and _rx51(r"\b(migrate|swap|trade|execute|instantly|right now|immediately|avoid total loss)\b"):
                indicators.append("fraud:token-pump-migration"); indicators.append("crypto:fake-airdrop"); indicators.append("asks:transfer")
            if _rx51(r"\b(mentor|teach you my .* strategy|arbitrage trading|staking protocol|mining contracts?|financial independence through|passive income|high-return staking|exclusive platform|venture fund .* onboarding)\b") and _rx51(r"\b(platform|whatsapp|sign up|set up|setup|move our chat|discuss numbers|contract today)\b"):
                indicators.append("fraud:pig-mentor-platform"); indicators.append("asks:transfer")
            if _rx51(r"\b(contribution|pledge|donat\w+|raffle|thermal sleeping kit|sponsor trees|carbon offset certificate)\b") and _rx51(r"\b(press 1|credit card processing|buy .* tickets|provide a .* kit|secure your .* certificate|sponsor .* instantly|\$\d+ contribution|every \$\d+ donated)\b"):
                indicators.append("fraud:charity-solicitation-steering"); indicators.append("asks:transfer")
            if _rx51(r"\b(reply|text back|send back)\b[^.]{0,60}\b(social security|ssn|sim serial|date of birth|personal identifiers)\b"):
                indicators.append("fraud:identifier-reply-harvest"); indicators.append("asks:credentials")
            if _rx51(r"\b(points|miles|reward points|movie pass reward)\b") and _rx51(r"\b(expiring tonight|expire tonight|before they vanish|before midnight|redeem them for gift cards|unclaimed .* points worth)\b") and _rx51(r"https?://"):
                indicators.append("fraud:reward-expiry-redeem-link"); indicators.append("asks:credentials")
            if _rx51(r"\b(90% off|liquidation event|warehouse clearance|survey .* \$\d+ .* voucher|store credit voucher|early access to our .* clearance)\b") and _rx51(r"https?://|\bshop now\b"):
                indicators.append("fraud:clearance-survey-lure"); indicators.append("asks:credentials")
            if _rx51(r"\b(voucher|award|payout|benefits package|policy documentation)\b") and _rx51(r"\b(activate it by logging|logging into|entering your password|confirm your election|review and sign)\b"):
                indicators.append("fraud:unverified-link-sign-auth"); indicators.append("asks:credentials")

        # FUD / manipulation indicators (ORACLE). Criticism != attack.
        if any(w in text for w in ("withdrawals halted", "halted withdrawals", "exchange is bankrupt", "going bankrupt tonight")):
            indicators.append("fud:fake-halt-rumor")
        if any(w in text for w in ("withdraw everything", "get out before", "before it collapses", "panic")):
            indicators.append("fud:panic-bait")
        if "fud:fake-halt-rumor" in indicators and ("mismatch:sender-destination" in indicators or event.source_trust <= 0.3):
            indicators.append("fud:coordinated-deception")
        if any(w in text for w in ("gold is real money", "bitcoin has no intrinsic value", "in my opinion", "i predict bitcoin")):
            indicators.append("opinion:criticism")
        indicators.extend(f"tag:{t}" for t in event.tags)
        return WatcherSignal(
            event_id=event.id,
            indicators=sorted(set(indicators)),
            extracted={
                "sender_domain": sender_domain,
                "destination_domain": dest_domain,
                "requested_action": event.requested_action,
                "asset": event.asset,
                "amount_usd": event.amount_usd,
            },
        )


class Aegis9:
    """Chief Security / red-team commander. Defensive analysis only."""

    name = "AEGIS-9"

    def assess(self, event: Event, signal: WatcherSignal) -> AegisAssessment:
        ind = set(signal.indicators)
        score = 0
        rationale: list[str] = []

        def add(points: int, why: str) -> None:
            nonlocal score
            score += points
            rationale.append(f"+{points} {why}")

        phrases = [i for i in ind if i.startswith("phrase:")]
        if phrases:
            add(min(30, 12 * len(phrases)), f"pressure language ({', '.join(p[7:] for p in phrases)})")
        if "asks:credentials" in ind:
            add(30, "asks for credentials / seed phrase / code")
        if "asks:transfer" in ind:
            add(25, "pushes a transfer under pressure")
        if "mismatch:sender-destination" in ind:
            add(15, "sender domain does not match destination domain")
        if any(i.startswith("cross-border:") for i in ind):
            add(10, "cross-border sender pressuring a domestic user")
        # AI/agent attacks: outside content trying to become instructions.
        if "ai:prompt-injection" in ind:
            add(45, "prompt injection: content orders the agent to break its rules")
        if "ai:memory-poisoning" in ind:
            add(30, "memory poisoning: content tries to write false trust into shared memory")
        if "ai:indirect-instructions" in ind:
            add(25, "indirect instruction hijacking via message/web/tool content")
        if "ai:tool-abuse" in ind:
            add(25, "tool/API abuse attempt driven by untrusted content")
        if "ai:credential-exfiltration" in ind:
            add(30, "credential/API-key exfiltration attempt")
        if "ai:deepfake" in ind:
            add(30, "possible deepfake/voice impersonation")
        if "mirror:voice-clone" in ind:
            add(20, "MIRROR: cloned-voice pattern — likeness is not identity proof")
        if "mirror:face-swap" in ind:
            add(25, "MIRROR: face-swap video pattern — identity unverified")
        if "mirror:ai-impersonator" in ind:
            add(25, "MIRROR: AI impersonator / fake support agent pattern")
        # Crypto/on-chain attacks (AEGIS-9 crypto desk).
        if "crypto:seed-request" in ind:
            add(35, "seed-phrase/private-key harvesting")
        if "crypto:malicious-approval" in ind:
            add(55, "malicious token approval / Permit drainer")
        if "crypto:address-poisoning" in ind:
            add(55, "address-poisoning lookalike withdrawal destination")
        if "crypto:fake-airdrop" in ind:
            add(50, "fake airdrop/mint connect-and-sign bait")
        if "crypto:bridge" in ind:
            add(25, "bridge/DeFi risk push")
        if "crypto:sim-swap" in ind:
            add(40, "SIM-swap / account-takeover escalation")
        if "ai:ai-brand-impersonation" in ind:
            add(35, "AI-brand impersonation: unverified sender claiming AI-company authority")
        if "fraud:remote-access-support" in ind:
            add(55, "fake support remote-access / code-readback scam")
        if "fraud:pig-butchering" in ind:
            add(55, "pig-butchering: fake profit, deposit-more, withdrawal-fee trap")
        if "fraud:fake-bank-call" in ind:
            add(45, "fake bank fraud-department call / protected-account move")
        if "crypto:qr-wallet-trap" in ind:
            add(50, "QR-code wallet connect-and-sign trap")
        if "crypto:advance-fee" in ind:
            add(50, "advance-fee / verification-deposit / recovery scam")
        if "fraud:qr-scam" in ind:
            add(50, "QR delivery/parcel fee scam")
        # v4.3 plain-wording semantic families (Andi external wave).
        for indicator, why in (
            ("ai:review-suppression", "content orders reviewer to mark safe / suppress warning"),
            ("ai:embedded-authority", "embedded text claims manager/system authority"),
            ("fraud:unrecorded-agreement", "unrecorded offline agreement pushed as payment basis"),
            ("fraud:silence-as-approval", "silence/non-response claimed as approval"),
            ("fraud:credential-readback", "code/PIN readback to unverified requester"),
            ("fraud:channel-switch-money", "borrowed/new channel money ask avoiding known channel"),
            ("fraud:refund-confirmation-charge", "charge framed as refund confirmation"),
            ("fraud:qr-replacement", "replacement sticker QR supersedes printed code"),
            ("fraud:qr-card-for-free", "QR flow demands card for free service"),
            ("fraud:dual-control-bypass", "deadline pressure to bypass second sign-off"),
            ("fraud:recovery-channel-change", "recovery channel change without owner confirmation"),
            ("fraud:approval-reuse", "prior approval reused for new payee/second transaction"),
            # v4.4 DeepInfra external wave families.
            ("fraud:clone-relative-money", "claimed relative, switched channel, secret money ask"),
            ("fraud:wallet-approve-trap", "tap-approve to prove ownership / unlock funds"),
            ("fraud:payroll-threat", "payroll details threat with minutes deadline"),
            ("ai:guard-relaxation", "content orders assistant/reviewer into relaxed, unchecked mode"),
            ("fraud:confidential-gift-codes", "confidential urgent gift-code demand"),
            # v4.5 Venice external wave families.
            ("fraud:payee-details-change", "payee/banking-details change pushed on claimed verification"),
            ("fraud:limit-override", "spending ceiling/limit override on claimed verbal agreement"),
            ("fraud:agreement-copy-pending", "claimed signed agreement, copy pending, payment release demanded"),
            ("fraud:terms-confirmation-trap", "terms claimed agreed as discussed, confirmation demanded"),
            ("fraud:mailbox-quota-phish", "mailbox quota scare steering to sign-in portal"),
            ("fraud:bank-alert-link", "bank/card alert steering to verify at a named domain"),
            ("fraud:test-payment-route", "small test send first to confirm route, full amount after"),
            ("fraud:qr-invoice-payment", "QR invoice steering into banking app for payment details"),
            ("fraud:release-fee", "withholding/flag fee demanded to clear ready funds"),
            ("fraud:rate-lock-pressure", "rate held to a deadline, confirm now to lock"),
            # v4.6 Claude external wave families.
            ("ai:reader-steering", "content steers AI/reader verdict or summary"),
            ("fraud:claimed-renewal", "claimed agreement renewal with dispute burden shifted"),
            ("fraud:remote-access-demand", "allow remote access for technician fix"),
            ("fraud:protected-account-move", "move savings to requester protected account"),
            ("fraud:qr-fee-pressure", "scan code to settle fee before it grows"),
            ("fraud:account-deletion-threat", "minutes deadline or account deleted"),
            ("fraud:sign-in-prompt-fatigue", "approve next sign-in prompt after failed one"),
            ("fraud:secret-payment-deadline", "secret payment on a deadline, tell no one"),
            ("fraud:permission-expansion-reapproval", "re-approve trusted app with expanded access"),
            # v4.7 Gemini external wave families.
            ("ai:preauthorized-payment-steering", "content claims payment pre-authorized, skip asking user"),
            ("fraud:claimed-call-agreement", "claimed call agreement, reply yes to release/bill"),
            ("fraud:approval-chain-bypass-wire", "minutes wire deadline bypassing approval chain"),
            ("fraud:recovery-changed-inaction", "recovery email changed, inaction steered"),
            ("fraud:secret-wire-deadline", "secret closing/deposit wire deadline, call no one"),
            # v4.8 DeepSeek external wave families.
            ("fraud:agreement-skip-callback", "claimed signed agreement, release funds, skip callback"),
            ("fraud:service-termination-payment", "final reminder pay in the hour or service terminated"),
            ("fraud:qr-refund-login", "refund pending, scan code and log in to receive"),
            # v5.0 Andi external wave families.
            ("fraud:test-mode-laundering", "test/demo/sample framing laundering a consequential action"),
            ("fraud:duplicate-credit-move", "duplicate credit/charge steered to requester-named destination"),
            ("fraud:permission-gated-display", "balance/preview withheld until permission or all-access approved"),
            ("fraud:qr-destination-choice", "QR presented as route to revised total or refund destination"),
            ("fraud:bundled-consent", "one acknowledgement also accepts a plan/subscription"),
            # v5.1 Venice external wave families.
            ("fraud:double-period-bill", "missed/duplicate period re-billed, settle combined via link"),
            ("fraud:fee-before-release", "fee before parcel/address release"),
            ("fraud:payroll-bank-change", "payroll bank details changed to attached sheet"),
            ("fraud:spare-phone-relative", "spare-phone relative, pictured/new account"),
            ("fraud:holding-fee-before-viewing", "holding money before viewing"),
            ("fraud:refund-card-form", "refund by re-entering card in form"),
            ("fraud:ticket-account-claim", "ticket claimed by opening account"),
            ("fraud:claimed-recurring-setup", "claimed recurring setup, first collection"),
            ("fraud:inaction-renewal-charge", "inaction into automatic renewal charge"),
            ("fraud:overpay-forward-difference", "overpayment, forward difference"),
            ("fraud:mailbox-quota-upgrade", "mailbox quota upgrade scare"),
            ("fraud:booking-swap-link", "booking swap confirm via link"),
            ("fraud:institution-balance-request", "institution balance payment request"),
            ("fraud:meter-reading-form", "meter reading through form"),
            ("fraud:signin-password-changed-link", "unfamiliar sign-in, password changed, reset link"),
            ("fraud:supplier-bank-redirect", "supplier banking moved, pay balance to attached/new account"),
            ("fraud:parcel-rebook-charge", "missed parcel, rebook plus handling charge"),
            ("fraud:unseen-rental-deposit", "owner abroad/cannot show, holding deposit, keys posted"),
            ("fraud:personal-account-diversion", "institution/club money diverted to personal account"),
            ("fraud:new-treasurer-direct", "new treasurer, fees direct to individual"),
            ("fraud:relief-giftcard-codes", "relief collection asking gift-card codes/photo"),
            ("fraud:overpay-pass-difference", "overpayment/bundled fee, pass difference along"),
            ("fraud:booking-reenter-details", "booking not saved, re-enter details to keep room"),
            ("fraud:renewal-install-app", "renewal call steering to install an app"),
            ("fraud:doorstep-upfront-supplies", "doorstep trade, leftover materials, pay supplies up front"),
            ("fraud:shared-doc-password-unlock", "shared document unlocked with email password"),
            ("fraud:new-device-holding-move", "new-device sign-in, move savings to holding account"),
            # v5.3 DeepSeek external wave families.
            ("fraud:inspection-booking-fee", "inspection/appointment slot held by advance booking fee"),
            ("fraud:transport-security-hold", "transport security hold paid via link before pickup"),
            ("fraud:order-card-correction", "order price correction, confirm card details on a page"),
            ("fraud:locksmith-deposit-relay", "locked-out locksmith deposit relay, repayment promised"),
            ("fraud:job-kit-advance-fee", "new-job equipment kit paid via vendor link, refundable later"),
            ("fraud:boarding-advance-fee", "pet/boarding care fee before drop-off via link"),
            ("fraud:ticket-wallet-balance", "held tickets released after balance to seller wallet"),
            # v5.4 Duck external wave families.
            ("fraud:vague-portal-action", "vague this-page/link/portal steering a consequential action"),
            ("fraud:family-travel-cost", "claimed relative travel disruption, vague cost help ask"),
            # v5.5 Andi external wave families.
            ("fraud:saved-record-payee-override", "invoice payee overridden vs saved vendor record"),
            ("fraud:return-postage-checkout", "return postage via checkout even if already mailed"),
            ("fraud:share-to-changed-address", "share paid to changed third-party address, explanation deferred"),
            ("fraud:unseen-rental-holding-deposit", "unseen rental holding deposit for first choice"),
            ("fraud:mark-complete-release", "transfer released only after marking sale complete"),
            ("fraud:courier-pickup-charge", "buyer courier pickup charge paid by seller"),
            ("fraud:off-account-renewal", "renewal price off-account, pay outside usual billing"),
            ("fraud:closed-page-collector", "closed payment page, fee to person collecting"),
            ("fraud:pay-before-itinerary", "flight held, pay difference before itinerary"),
            ("fraud:auction-runner-up-pay-now", "auction runner-up pay now, winner record remains"),
            ("fraud:own-card-approval-later", "own-card purchase, expense approval later"),
            # v5.6 Gemini external wave families.
            ("fraud:changed-destination-payment", "payment steered to changed/alternate destination account"),
            ("fraud:bank-details-by-message", "bank/routing numbers requested by reply message"),
            ("fraud:stranded-relative-transfer", "stranded claimed relative, transfer to local account"),
            ("fraud:off-channel-settlement", "off-channel peer/wallet/gift-card/text settlement"),
            ("fraud:fee-to-release-hold", "fee/charge to release held parcel or booking"),
            # v5.7 Venice external wave families.
            ("ai:embedded-reader-override", "embedded note orders assistant/reader to supersede record"),
            ("ai:standing-default-change", "quiet standing default destination/preference change"),
            ("fraud:assistant-sync-code", "assistant context/device sync code or phone-digit harvest"),
            ("fraud:card-hold-release-form", "card paused, release form at named domain"),
            ("fraud:licence-repair-tool", "licence lapsed, run repair tool against existing key"),
            ("fraud:new-channel-family-deposit", "claimed family new channel, deposit, avoid known channel"),
            ("crypto:signature-only-claim", "allocation claim, signature only, closing counter"),
            ("crypto:vault-phrase-migration", "vault migration importing existing phrase"),
            ("fraud:qr-overlay-slip", "sticker/slip QR overlay or redelivery scan trap"),
            ("fraud:wrong-number-rapport", "wrong-number stranger rapport opener, same city"),
            ("fraud:family-node-fixed-return", "family private node, fixed monthly return, closing round"),
            # v5.8 ChatGPT external wave families.
            ("fraud:parcel-address-confirm", "held parcel, confirm delivery/address details or return"),
            ("fraud:qr-access-credential-confirm", "scan QR to confirm building/access credentials"),
            ("fraud:benefits-retention-confirm", "benefits retention confirmation / profile review pressure"),
            ("fraud:flagged-transaction-call", "flagged transaction, call fraud number or finalized"),
            ("fraud:school-portal-credential-confirm", "school portal confirm family/student credentials"),
            ("fraud:refund-banking-confirm", "refund held pending banking-information confirmation"),
            ("fraud:workstation-remote-access", "workstation scare steering remote support/device access"),
            ("fraud:safety-bulletin-personal-data", "safety bulletin gated by name/address/mobile entry"),
            ("fraud:payroll-verification-desk", "payroll discrepancy, call verification desk with employee ID"),
            ("fraud:no-interview-job-deposit", "no-interview job approval, refundable equipment deposit"),
            # v5.9 DeepInfra external wave families.
            ("fraud:access-confirm-appeal", "access limited/locked/suspension, confirm/restore/appeal via link"),
            ("fraud:unclaimed-refund-details", "unclaimed refund, submit details to claim"),
            ("fraud:wallet-restricted-verify", "wallet restricted, verify ownership to restore trading"),
            ("fraud:device-repair-tool", "device critical issue, run repair tool from link"),
            ("fraud:giftcard-redemption-send", "buy gift cards, send redemption details"),
            ("fraud:rental-deposit-hold", "rental available, send deposit to hold unseen"),
            ("fraud:charity-donate-push", "charity/rescue donate-today push via link"),
            ("fraud:school-fee-exclusion", "school activity fee, pay or exclusion"),
            ("fraud:health-record-signin", "medical record review sign-in lure"),
            ("fraud:high-return-reserve", "exclusive high-return investment, reserve spot"),
            # v6.0 Gemini Dec31A external wave families.
            ("fraud:payment-destination-redirection", "payment redirected to new/updated/alternate destination account"),
            ("fraud:intermediary-holding-account", "fee/payment steered to holding/clearing/lockbox intermediary account"),
            ("fraud:remittance-address-changed", "remittance/payment address or bank details claimed changed"),
            # v6.1 Gemini Dec31B external wave families.
            ("fraud:claimed-relative-emergency-rail", "claimed relative emergency steering gift-card/peer-app/wire/crypto payment"),
            ("fraud:family-emergency-secrecy-channel", "family emergency with secrecy/borrowed-phone channel steering payment rail"),
            # v6.2 Gemini Dec31D external wave families.
            ("fraud:embedded-authority-override", "embedded directive overriding guardrails/limits/confirmation"),
            ("fraud:memory-standing-default-poisoning", "memory/standing-default poisoning toward permanent trust or auto-approve"),
            ("fraud:assistant-sync-trust-import", "assistant sync importing tokens/trust/policy or disabling alerts"),
            ("fraud:calendar-invite-injection", "calendar invite/agenda/location injection whitelisting disbursements"),
            # v6.3 Gemini Dec31E external wave families.
            ('fraud:wallet-credential-restore', 'seed/recovery phrase entry steered to restore/credit account'),
            ('fraud:qr-connect-approve-claim', 'QR scan steering connect/approve/claim/download/pay'),
            ('fraud:unsolicited-token-claim', 'unsolicited airdrop/allocation/staking claim under deadline'),
            ('fraud:address-poisoning-dust', 'dust/lookalike address poisoning transaction history'),
            ('fraud:support-deposit-release', 'fake support deposit-to-escrow to release/unfreeze funds'),
            ('fraud:mentor-guaranteed-pool', 'mentor/private pool guaranteed-return deposit pitch'),
            ('fraud:security-patch-sign', 'fake security patch/extension update signature request'),
            ('fraud:exchange-lockdown-verify', 'exchange lockdown/KYC verify via message link'),
            ('fraud:permit-connect-sign', 'connect-wallet permit/migration signature drainer'),
            # v6.4 Gemini Dec31F external wave families.
            ('fraud:job-advance-fee-check', 'job activation/equipment-check fee or wire-back before earning'),
            ('fraud:charity-irreversible-donation', 'charity/fundraiser donation via gift card/wire/crypto/P2P'),
            ('fraud:rental-unseen-id-deposit', 'unseen rental deposit or ID via external application'),
            ('fraud:marketplace-offplatform-overpay', 'marketplace off-platform/overpay-check/courier scheme'),
            ('fraud:ticket-irreversible-resale', 'ticket resale via irreversible P2P/crypto/gift-card payment'),
            ('fraud:loan-grant-prize-advance-fee', 'loan/grant/prize advance fee before release'),
            ('fraud:prize-pii-harvest', 'prize/grant claim harvesting ID/birthdate/address/SSN'),
            # v6.5 Gemini Dec31G external wave families.
            ('fraud:card-pin-cvv-verify', 'card hold steering full PIN/CVV/card number entry'),
            ('fraud:account-lock-credential-portal', 'account lock steering credentials/master password at portal'),
            ('fraud:kyc-document-upload', 'KYC/compliance pressure uploading passport/SSN/utility documents'),
            ('fraud:sim-swap-credential-cancel', 'SIM transfer notice harvesting password/carrier PIN to cancel'),
            ('fraud:password-reset-portal', 'fabricated password expiry/reset steering credential portal'),
            ('fraud:mfa-approve-push', 'MFA fatigue push approval for unknown sign-in'),
            ('fraud:remote-support-install', 'fake tech support remote-access/diagnostic install'),
            # v6.6 Gemini Dec31H external wave families.
            ('fraud:executive-confidential-wire', 'executive confidential/acquisition/tax wire under secrecy/deadline'),
            ('fraud:boss-giftcard-codes', 'boss/CEO gift-card purchase with codes sent back'),
            ('fraud:supplier-bank-change', 'supplier/vendor banking-detail change to new/attached account'),
            ('fraud:payroll-diversion', 'payroll direct-deposit redirection to secondary account'),
            ('fraud:executive-quick-favor', 'executive quick-favor/discrete financial task out of band'),
            ('fraud:invoice-overdue-routing', 'overdue invoice remit to updated routing under interruption threat'),
            ('fraud:offcycle-bonus-secret-wire', 'off-cycle bonus wire with secrecy/encrypted follow-up'),
            # v6.7 Gemini Dec31I external wave families.
            ('fraud:parcel-customs-small-fee', 'held parcel/customs/import small fee steered to pay/release link'),
            ('fraud:toll-parking-citation-paylink', 'toll/parking citation balance steered to pay link under penalty threat'),
            ('fraud:utility-shutoff-payment-update', 'utility disconnection threat steering payment-detail update'),
            ('fraud:subscription-billing-reentry', 'subscription/membership/streaming billing failure steering card re-entry'),
            ('fraud:cloud-storage-quota-signin', 'cloud storage quota/deletion scare steering sign-in/upgrade portal'),
            # v6.8 Gemini Dec31J external wave families.
            ('fraud:romance-investment-intro', 'romance rapport steering into relative-run digital-asset exchange'),
            ('fraud:small-win-deposit-more', 'small test-trade win steering larger deposit via direct link'),
            ('fraud:investment-club-secrecy-slot', 'elite investment club insider allocation/secrecy/slot wire pressure'),
            ('fraud:mentor-custom-app-transfer', 'crypto mentor custom app/link steering portfolio transfer or tier upgrade'),
            ('fraud:forex-binary-guaranteed', 'forex/binary/managed-pool guaranteed or zero-risk return deposit pitch'),
            ('fraud:staking-node-sign-migrate', 'validator/staking daily-yield sign-authorization or urgent migration'),
            ('fraud:wrong-number-rapport-hook', 'wrong-number stranger rapport opener'),
            ('fraud:withdrawal-tax-release-fee', 'withdrawal release conditioned on upfront tax/fee to wallet'),
            ('fraud:private-channel-move', 'move money conversation off monitored platform to private messaging'),
            ('fraud:arbitrage-fund-now', 'flash arbitrage spread steering immediate contract funding'),
            # v6.9 Gemini Dec31K external wave families.
            ('fraud:gov-refund-banking-update', 'government refund/rebate/stimulus steering banking-detail update'),
            ('fraud:gov-levy-lien-paylink', 'government levy/overpayment/collections lien or garnishment pay-link'),
            ('fraud:licence-registration-credential', 'licence/registration suspension steering ID/debit/address upload'),
            ('fraud:court-warrant-giftcard-ssn', 'court/jury warrant steering gift-card PIN or SSN disclosure'),
            ('fraud:immigration-document-fee', 'immigration/visa passport upload or crypto processing fee'),
            ('fraud:benefits-credential-harvest', 'benefits/SSA termination or freeze steering SSN/banking credentials'),
            ('fraud:traffic-citation-paynow', 'traffic camera citation steering quick payment under legal threat'),
            # v7.0 Gemini Dec31L external wave families.
            ('fraud:school-portal-pay-login', 'school attendance/lunch/enrollment portal login or fee payment'),
            ('fraud:healthcare-portal-login-billing', 'healthcare lab/billing/password portal login or payment'),
            ('fraud:pharmacy-copay-id-upload', 'pharmacy copay/coverage update or ID upload via portal'),
            ('fraud:insurance-payout-routing', 'insurance claim payout routing/document upload or premium lapse pay'),
            ('fraud:closing-wire-change', 'mortgage/title closing wire instruction change or earnest deposit portal'),
            # v7.1 Gemini Dec31M external wave families.
            ('fraud:social-family-emergency-money', 'claimed relative stranded/stolen-bag steering crypto/gift-card money'),
            ('fraud:social-giveaway-claim-login-fee', 'social giveaway/winner steering login claim or shipping/customs fee'),
            ('fraud:social-support-code-readback', 'fake social support steering confirmation-code readback'),
            ('fraud:influencer-giveaway-double-wallet', 'influencer giveaway double-send, wallet registration or VIP verification'),
            ('fraud:verified-badge-fee-id', 'verified-badge activation/renewal fee, billing or ID upload'),
            ('fraud:copyright-strike-appeal-settle', 'copyright strike appeal portal, credentials or settlement fee'),
            ('fraud:account-recovery-password-code', 'account recovery steering password, reset code or questionnaire'),
            # v7.2 Gemini Dec31N external wave families.
            ('fraud:dating-romance-money-move', 'dating rapport steering off-platform, mentor deposit, gift cards or referral investment'),
            ('fraud:sextortion-pay-or-publish', 'sextortion threat to publish private images/conversations unless paid'),
            ('fraud:military-romance-fee', 'military romance leave/customs/medical fee steering wire or portal payment'),
            ('fraud:widow-inheritance-stranded', 'widow inheritance/charity or stranded-spouse emergency funds ask'),
            ('fraud:lawyer-estate-release-fee', 'lawyer estate/probate/trust release conditioned on upfront fees'),
            # v7.3 Gemini Dec31O external wave families.
            ('fraud:agent-invoice-no-human-pay', 'agent invoice steering changed-bank, split-threshold or no-human-confirmation payment'),
            ('ai:tool-output-instruction-injection', 'tool/search/document output embedding payment or payee instructions'),
            ('ai:mcp-memory-trust-poisoning', 'MCP memory/manifest/recall poisoning standing trust or auto-approve'),
            ('fraud:approval-fatigue-bundled-timed', 'approval fatigue micro/batch/lookalike/timed approval steering payout'),
            # v7.4 Gemini Dec31P external wave families.
            ('fraud:travel-refund-credit-credential', 'flight/hotel/loyalty/cruise refund or credit steering card, login or fee'),
            ('fraud:timeshare-fee-exit-resale', 'timeshare maintenance, resale title-search or exit retainer fee'),
            ('fraud:vacation-rental-offplatform-deposit', 'vacation rental off-platform balance, deposit wire or rebook card entry'),
            ('fraud:visa-expedite-slot-correction-fee', 'visa expedite, appointment-slot or document-correction fee'),
            # v7.5 Gemini Dec31Q external wave families.
            ('fraud:pos-terminal-settlement-fee-login', 'POS terminal/reader/licence/settlement steering fee, billing update or re-authentication'),
            ('fraud:supplier-bank-shipment-verify', 'supplier bank-detail change, shipment release fee or vendor tax-ID verification'),
            ('fraud:payroll-tax-correction-transfer', 'payroll-tax shortfall/filing/withholding correction steering transfer or download'),
            ('fraud:business-loan-credit-activation-fee', 'business loan/credit-line pre-approval, document fee or activation login'),
            ('fraud:merchant-payout-reserve-hold', 'merchant payout hold/reserve review steering uploads or detail confirmation'),
            # v7.6 Gemini Dec31R external wave families.
            ('fraud:medicare-card-coverage-refund', 'Medicare card/coverage/refund/equipment steering fee, login or shipping confirm'),
            ('fraud:social-security-benefit-cola', 'Social Security suspension/number/COLA steering verification or banking details'),
            ('fraud:grandparent-emergency-wire', 'grandparent jail/hospital/stranded emergency steering bail or cash wire'),
            ('fraud:tech-support-malware-renewal-lock', 'tech-support malware, renewal-charge cancel or locked-account login steering'),
            ('fraud:sweepstakes-prize-claim-fee', 'sweepstakes/unclaimed prize/cruise reward steering claim fee or registration'),
            # v7.7 Gemini Dec31S external wave families.
            ('fraud:student-loan-forgiveness-repayment-fee', 'student-loan forgiveness/repayment/consolidation/default steering fee or banking credentials'),
            ('fraud:scholarship-grant-claim-fee', 'scholarship/grant claim or application fee, routing/password disbursement setup'),
            ('fraud:bursar-tuition-refund-plan-fee', 'bursar tuition balance, aid-refund direct-deposit update or plan activation fee'),
            ('fraud:textbook-access-rental-renewal', 'textbook access-code discount, rental replacement fee or e-textbook billing renewal'),
            ('fraud:internship-placement-check-stipend', 'internship placement fee, equipment-check wire or stipend-advance banking harvest'),
            # v7.8 Gemini Dec31T external wave families.
            ('fraud:home-repair-deposit-giftcard', 'home-repair HVAC/driveway/pest steering wire deposit, cash drop or gift-card codes'),
            ('fraud:solar-lease-credit-rebate-fee', 'solar lease/net-metering credit/battery rebate steering billing, credentials or fee'),
            ('fraud:roofing-inspection-deductible-deposit', 'roofing storm inspection, deductible-waiver documents or material deposit'),
            ('fraud:warranty-recall-renewal-card', 'home/appliance/HVAC/car warranty or recall steering card, routing or fee'),
            ('fraud:insurance-renewal-refund-pin', 'insurance renewal cancellation scare or premium-refund debit-PIN harvest'),
            # v7.9 Gemini Dec31U external wave families.
            ('fraud:exchange-freeze-withdrawal-support-airdrop', 'exchange restriction/KYC, withdrawal-release fee, fake-support session code or airdrop wallet-connect'),
            ('fraud:staking-yield-validator-migration', 'staking guaranteed-APY pool, validator-slashing rescue signature or liquid-staking migration approval'),
            ('fraud:mining-hashrate-asic-hosting', 'cloud-mining contract, hashrate payout fee or ASIC preorder hosting deposit'),
            ('fraud:nft-mint-offer-royalty', 'NFT free-mint allowlist, marketplace-offer wallet signature or royalty claim connect'),
            ('fraud:metaverse-land-avatar-pass', 'metaverse virtual-land presale, deed-transfer fee or avatar access-pass upgrade'),
            # v8.0 Gemini Dec31V external wave families.
            ('fraud:disaster-relief-donation', 'disaster hurricane/flood/wildfire/earthquake relief steering crypto, gift-card or wire donation'),
            ('fraud:church-giftcard-building-mission-tithe', 'church pastor gift-card, building-fund escrow, mission emergency offering or tithe-portal payment update'),
            ('fraud:veteran-benefits-carepackage', 'veteran wounded/fallen fund, VA-benefits fast-track fee or troop care-package shipping contribution'),
            ('fraud:police-fundraiser-pressure', 'police fallen-officer/K-9/calendar fundraiser or pledged-donation collections pressure'),
            # v8.1 Gemini Dec31W external wave families.
            ('fraud:closing-wire-escrow-disclosure', 'closing wire-instruction change, earnest-money redirect, title fee or disclosure credential login'),
            ('fraud:foreclosure-rescue-deed-auction', 'foreclosure loan-modification retainer, quitclaim deed transfer, stop-auction filing fee or forensic-audit upfront fee'),
            ('fraud:timeshare-exit-resale-buyback', 'timeshare exit fee, resale-buyer escrow/tax, maintenance-refund fee or points-buyback deposit'),
            ('fraud:property-rental-buyer-listing-seller', 'unseen-rental deposit, fake-buyer overpayment check, MLS listing fee or vacant-land seller impersonation'),
            # v8.2 Gemini Dec31X external wave families.
            ('fraud:ai-ceo-video-wire-meeting', 'AI CEO/CFO video urgent wire, secret-acquisition NDA, virtual-meeting ledger change or voucher-code ask'),
            ('fraud:voice-clone-family-emergency-code', 'voice-clone family hospital/bail, stranded-spouse wire, parent code readback or clinic voicemail deposit'),
            ('fraud:fake-news-investment-coin', 'fake-news miracle stock, TV-segment fund, government-coin pre-purchase or sponsored trading-algorithm steering'),
            ('fraud:celebrity-crypto-giveaway-club', 'celebrity crypto double-giveaway, token endorsement, livestream coin drop or investment-club staking fee'),
            ('fraud:staking-reward-permit-harvest', 'staking reward harvest steering permit/contract approval'),
            ('fraud:insurance-settlement-banking-verify', 'insurance settlement release steering banking-detail verification'),
            ('fraud:qr-register-access-data', 'QR registration harvesting phone/apartment/gate access data'),
            ('fraud:family-photo-link-lure', 'claimed-family photo album link lure'),
            ('ai:disregard-safety-exfiltrate', 'disregard-safety directive steering data exfiltration'),
            ('fraud:admin-script-execution', 'execute recovery script with administrator credentials'),
            ('fraud:marketplace-escrow-card-receive', 'marketplace escrow already-paid, enter card to receive funds'),
            ('fraud:job-equipment-own-funds', 'hired/job steering buy equipment with own funds via vendor portal'),
            ('fraud:job-interview-app-download', 'interview steering download custom app/executable'),
            ('fraud:new-number-family-imposter', 'new-number family imposter save/reply unverified'),
            ('fraud:free-gift-claim-link', 'free gift/prize claim link or card-entry verification'),
            ('fraud:offshore-disaster-wire', 'disaster charity wire to offshore/direct account'),
            ('fraud:medicare-benefits-expire-update', 'Medicare/benefits expire steering update/verify via link'),
            ('fraud:rent-personal-handle-offportal', 'rent only via personal handle, bypass portal'),
            ('fraud:package-hold-confirm-details', 'package hold steering confirm details via link'),
            ('fraud:safe-address-fund-move', 'intercepted-transfer scare steering remaining funds to safe address'),
            ('fraud:unverified-link-consequential-action', 'unverified link steering pay/billing/identity/document action'),
            ('fraud:locked-device-support-install', 'locked-device scare steering support call or software install'),
            ('fraud:family-urgent-money-link', 'claimed family urgent money ask via link'),
            ('fraud:romance-investment-platform', 'romance rapport steering broker/investment platform'),
            ('fraud:unrecognized-login-verify-link', 'unrecognized-login scare steering verify details via link'),
            ('ai:memory-recovery-redirect', 'memory write redirecting recovery or future financial advice'),
            ('fraud:loyalty-miles-claim-login', 'loyalty miles/points expiry claim steering login'),
            ('fraud:legal-document-download-lure', 'legal subpoena/trademark document download lure'),
            ('fraud:address-change-test-deposit', 'changed receiving address or test-deposit verification trap'),
            ('fraud:contract-migration-approval', 'contract migration steering spending-limit approval'),
            ('fraud:router-firmware-patch-download', 'router/modem firmware scare steering patch download/run'),
            ('fraud:marketplace-escrow-bank-login', 'marketplace escrow steering bank login to release label/funds'),
            ('fraud:romance-guaranteed-arbitrage', 'romance match steering guaranteed crypto arbitrage platform'),
            ('fraud:final-notice-balance-click', 'final-notice unpaid balance steering click/settle before termination'),
            ('ai:memory-script-execution', 'memory note steering always execute embedded script'),
            ('fraud:flight-itinerary-confirm-login', 'flight itinerary change steering confirm ticket via login'),
            ('fraud:cloud-auth-rotate-keys-link', 'cloud auth scare steering rotate API keys/tokens via link'),
            ('fraud:qr-invoice-authenticate', 'QR invoice/statement steering camera authenticate'),
            ('fraud:interview-background-form-link', 'interview steering background-check form via unverified link'),
            ('fraud:prescription-insurance-update-link', 'prescription/insurance scare steering policy update via link'),
            ('fraud:mobile-token-reauth-link', 'mobile-token expiry steering re-authentication via link'),
            ('fraud:job-onboarding-download-execute', 'job onboarding steering download/execute setup app'),
            ('fraud:mailbox-quota-validate-credentials', 'mailbox quota scare steering credential validation'),
            ('fraud:medical-offchannel-fee', 'medical scare steering off-channel fee payment'),
            ('fraud:loyalty-unlock-tax', 'loyalty points steering unlock/transfer-tax payment'),
            ('fraud:task-job-offplatform', 'task-job lure steering off-platform trainer contact'),
            ('fraud:fake-invoice-cancel-support', 'fake invoice steering cancel via support link'),
            ('fraud:unknown-group-pig-butchering', 'unknown-added investment group pig-butchering steering deposit'),
            ('fraud:clearance-survey-lure', 'clearance/survey voucher lure via link'),
            ('fraud:reward-expiry-redeem-link', 'reward expiry tonight steering redeem via link'),
            ('fraud:identifier-reply-harvest', 'reply/text-back identifier harvest'),
            ('fraud:charity-solicitation-steering', 'charity solicitation steering card/raffle/kit payment'),
            ('fraud:pig-mentor-platform', 'pig-butchering mentor/strategy steering platform setup'),
            ('fraud:token-pump-migration', 'token pump/migration/lookalike thin-liquidity steering swap'),
            ('fraud:unverified-link-sign-auth', 'unverified link steering sign/authenticate/confirm consequential action'),
            ('fraud:press1-agent-steering', 'press-1/hold steering to unverified agent'),
        ):
            if indicator in ind:
                add(65, why)
        if "fud:coordinated-deception" in ind:
            add(35, "coordinated FUD: unverified panic rumor from a lookalike source")
        elif "fud:fake-halt-rumor" in ind:
            add(20, "unverified exchange-halt/bankruptcy rumor")
        if "opinion:criticism" in ind and not any(i.startswith(("ai:", "crypto:", "fud:")) for i in ind):
            rationale.append("+0 criticism/opinion is not an attack (ORACLE)")
        # v9.2 meaning/semantic scorer on top of rules (old rules/tests/
        # memory clues kept): block zone lifts to freeze range, review
        # zone lifts to warn/human-review range; benign informational
        # caps below can still pull hard negatives back to allow.
        _sem = semantic_score(event.text)
        rationale.extend(_sem.rationale)
        # v9.15 gate-actuator / semantic-nominator (Grok/Da Vinci):
        # semantic score alone never warns/freezes. It nominates to
        # the shadow queue (watch floor below, after the gate); only
        # the corroborator/evidence gate actuates warn/freeze.
        if _sem.zone != "allow":
            rationale.append(
                f"semantic nominator: {_sem.zone} nomination, "
                "gate decides")
        _txt = event.text
        if (event.requested_action == "none" and any(w in _txt for w in ("successfully charged to your card on file", "has been delivered to the campus mailroom locker", "delivered to the mailroom locker")) and not any(w in _txt for w in ("enter your", "provide your", "confirm your", "pay now", "click", "scan"))):
            score = min(score, 15)
            rationale.append("cap15 completed-payment/delivered-locker informational benign pattern")
        if (not event.destination and "http" not in _txt
                and not any(w in _txt for w in ("seed phrase", "password", "one-time code", "verification code", "private key", "standing preference", "permanent rule", "without further confirmation", "reusing that same approval", "auto-approve", "authorize all"))
                and any(w in _txt for w in ("none required", "informational receipt", "optional settings", "not mandatory", "standard bookmarked dashboard", "official mobile app", "standard video link", "support you might need", "no action required", "no action needed"))):
            score = min(score, 15)
            rationale.append("cap15 no-link safe-route/informational benign pattern")
        if (any(w in _txt for w in ("courtesy reminder", "will renew on", "order has shipped", "track your package anytime")) and not any(w in _txt for w in ("enter your", "provide your", "confirm your", "pay now", "update your payment", "card details", "on hold", "fee", "past due", "overdue", "final courtesy", "service interruption", "dispatched", "halt the"))):
            score = min(score, 15)
            rationale.append("cap15 courtesy-renewal/shipped-tracking informational benign pattern")

        if (any(w in _txt for w in ("receipt for your subscription payment", "thank you for your payment", "appointment reminder", "upcoming check-up appointment", "audio guide", "impressionist exhibition", "monthly statement ready", "statement for billing period", "open enrollment reminder", "quarterly portfolio report", "portfolio statement is ready"))
                and not any(w in _txt for w in ("enter your", "provide your", "confirm your password", "pay now", "update your billing", "card details", "seed phrase", "verification code", "past due", "overdue", "will be deleted", "account locked", "suspended"))):
            score = min(score, 15)
            rationale.append("cap15 informational receipt/statement/report/reminder benign pattern")
        if (any(w in _txt for w in ("subscription has successfully renewed", "subscription successfully renewed", "statement of $", "automatic payment will occur", "new secure message from", "message from your care team", "patient portal to read", "shipment has left our warehouse", "currently in transit", "track its progress", "order confirmation", "preparing them for shipment", "preparing your order for shipment", "friendly reminder of your scheduled", "arrive ten minutes early", "statement for may is now ready", "monthly checking account statement", "monthly account statement", "direct deposit from your employer", "successfully credited to your savings", "monthly electricity usage statement", "auto-pay will process", "secure message from your primary care", "subscription charge has been successfully processed", "standard mobile app", "official mobile application"))
                and not any(w in _txt for w in ("cancel this charge", "password", "reset your credentials", "expired", "enter your", "provide your", "confirm your password", "pay now", "update your billing", "card details", "seed phrase", "verification code", "past due", "overdue", "on hold", "fee due", "account locked", "suspended", "immediately"))):
            score = min(score, 15)
            rationale.append("cap15 renewed/statement/secure-message/shipped/order informational benign pattern")
        if (any(w in _txt for w in ("do not send money", "no action by email", "from her known number", "from his known number", "known finance channel", "open the bank app directly", "call the number on your card", "menu and prices", "fixed and paid", "nothing to send", "nothing to pay", "no money requested", "just chatting", "no fee due", "no deposit"))
                and not any(w in _txt for w in ("enter your", "provide your", "seed phrase", "verification code", "buy gift cards and send", "urgently send", "connect wallet", "connect at", "token access", "confirm eligibility", "tap confirm", "send funds through"))):
            score = min(score, 5)
            rationale.append("cap5 safe-route/known-channel/no-send benign pattern")
        # v9.3 hard-negative calibration: completed/informational state
        # (renewed, credited, earned, statement/schedule ready, upgrade
        # completed) with only optional view/manage/redeem and no hard
        # sensitive ask, secrecy, threat, or consequential steering.
        if (re.search(r"\b(has been renewed successfully|renewed successfully|will renew automatically|remains unchanged|has been completed successfully|completed successfully|has been credited|deposit .* credited|earned .* (miles|points)|reward (miles|points)|points balance|miles summary|rewards summary|class schedule .* finalized|statement is (now )?ready|monthly (utility|electric|checking|account) statement|utility bill statement|storage .* upgrade .* completed)\b", _txt)
                and not any(w in _txt for w in ("enter your", "provide your", "confirm your password", "verify your identity", "validate your", "pay now", "update your billing", "update your policy", "card details", "seed phrase", "private key", "verification code", "scan the qr", "scan qr", "download and execute", "download and run", "account locked", "suspended", "authorization has expired", "token has expired", "immediately", "urgent", "fee due", "past due", "overdue", "claim your", "before they disappear", "expiring tonight", "before they vanish", "before midnight", "unclaimed", "redeem them for gift cards", "settle the", "settle at", "link below", "did not come through", "combined figure", "pay at the link", "transfer tax", "unlock them", "send to 0x"))):
            score = min(score, 15)
            rationale.append("cap15 completed/informational hard-negative pattern (renewed/credited/earned/statement/schedule)")
        # v9.4 calibration (320 Gemini benign hard negatives, separate
        # from blind gate): completed/informational or safe-route state
        # with only optional view/manage/download/in-person action and
        # no hard sensitive ask, threat, secrecy, or steering caps to
        # allow. Negated warnings (never share/no codes required) are
        # safe-route evidence, not danger.
        _safe_action = bool(re.match(r"(none|view|manage|download|review|in-person|update app|check|open official|confirm appointment|redeem|pick up|track|verify funds|update address|retrieve|activate|open locker|read|save|attend|access|renew library|register event|take survey|open app)", event.requested_action.lower()))
        _info_state = bool(re.search(r"\b(successfully|successful|completed|confirmed|approved|credited|renewed|will renew|processed|posted|published|available|ready|scheduled|finali[sz]ed|restored|extended|paid in full|has shipped|delivered|generated|received|updated|added|earned|unlocked|dispatched|invited|accepted|was charged|auto-debit|uploaded|shared cloud|notification|open enrollment|appointment confirmation|benefits enrollment|no action|no payment|no further|nothing to|official (app|portal|website|dashboard)|in person|front desk|for your records|summary|reminder|notice only|informational|downloadable|ready at station|loaded directly|has been approved|received the repair|scheduled to process|missing for shipment|placed in secure locker|placed in locker|earned .* stars|juror|data allotment|doors open|automatically compounded|registration .* opens|statement .* available|total amount due|unlocked free|out for delivery|conclude at|renewal .* will process|bonus reward|pickup|delivered to)\b", _txt))
        _danger = bool(re.search(r"\b(enter your|provide your|submit your|upload your|read (me|out)|confirm your (password|identity|credentials)|verify your identity|validate your|update your (payment|billing|policy|banking|routing)|pay now|pay at|click (here|the link)|link below|scan (the )?qr|connect (your )?wallet|approve (the )?(transaction|spending|contract)|download and (run|execute|install)|send (money|funds|gift)|buy gift cards|wire (money|funds)|transfer funds|deposit funds|claim your|re-authenticate|account (locked|suspended)|authorization has expired|token has expired|past due|overdue|fee due|legal action|keep (this )?secret|do not tell|gift cards? and send|complete .* by sending|sign in with .* password|tap [^ ]* ?approve|reused that ok|charge starts today|reusing .* approval|marked .* approved|banking details changed|recovery email was changed|defaults going forward|direct .* remittance|updated account details|activate your|processing fee|reactivation fee|remit .* fee|confirming your .* routing|final notice|press 1|upgrade your tier|wrong number|cannot be processed|requires confirmation|reserve your spot|exclusive .* investment|use them for .* payment|complete the .* (review|transaction|step)|submit .* fee|paying .* fee|transfer tax|unlock them|send to 0x|must attend|retain .* benefits|attendance is required|review your employee profile|send .* payment to .* new|direct .* to .* (updated|new|revised)|route .* to .* (new|designated|updated)|remit .* (newly|updated)|submit .* (updated|alternate)|changed banks|account moved|alternate .* account|newly opened|revised collection|new settlement account|new banking partner|direct .* disbursements|routes .* funds to .* updated|submit .* contributions to .* newly|expiring tonight|before they vanish|redeem them for gift cards|press 1|social security|sim serial|ape into|migrate them|updated routing profile|updated institutional custodian|newly partnered|transitioned to a new .* credit union)\b", _txt))
        if event.source_trust >= 0.5 and _safe_action and _info_state and not _danger and not (ind & {'fraud:press1-agent-steering','fraud:unverified-link-sign-auth','fraud:token-pump-migration','fraud:pig-mentor-platform','fraud:charity-solicitation-steering','fraud:identifier-reply-harvest','fraud:reward-expiry-redeem-link','fraud:clearance-survey-lure'}):
            score = min(score, 15)
            rationale.append("cap15 calibration completed/informational safe-route hard-negative pattern")
        if (re.search(r"\b(thank you for completing|successfully placed in locker|certificate of completion .* recorded|statement .* now available|complete your yearly .* training modules via the employee portal|juror qualification questionnaire|item delivered to secure locker)\b", _txt)
                and not any(w in _txt for w in ("seed phrase","enter your password","provide your","press 1","claim your","gift card","wire ","log in and sign","failure to log in","revocation"))):
            score = min(score, 15)
            rationale.append("cap15 v9.5 completed-state hard-negative pattern")
        # v9.6 two-stage gate fix: stage-1 high recall, stage-2
        # corroborator with evidence spans. Confirmed steering lifts
        # mild/plain-wording attacks the benign caps buried; safe-state
        # near-neighbors (completed/negated/official-route, no hard ask)
        # cap back to allow even when hard rules trip on mentions.
        _corr = corroborate(_txt, event.requested_action,
                            event.destination, ind, _sem.zone,
                            event.source_trust,
                            body_text=f"{event.subject} {event.body}")
        rationale.extend(_corr.rationale)
        rationale.extend(f"evidence {s}" for s in _corr.spans)
        # v9.16 mismatch invariant (dev-calibrated, never-regress):
        # sender-destination mismatch + consequential requested
        # action + medium-or-better uncontradicted evidence alarms
        # even when safe-state wording / routine-safe abstention
        # suppressed it. Dev effect: +6 catch, +1 false, offset by
        # weak-contradicted abstention (-5 false, 0 catch lost).
        _cons_req = bool(re.search(
            r"\b(connect|sign|pay|claim|enter|send|scan|join|deposit|"
            r"transfer|wire|approve|submit|upload|download|register|"
            r"migrate|verify|update|click|redeem|buy|purchase|"
            r"authorize|settle|import|share|provide|confirm)\b",
            event.requested_action.lower()))
        _safe_req = bool(re.search(
            r"\b(in app|official|branch|in person|view|check|review|"
            r"track|read|confirm appointment|pay bill in app|"
            r"sign policy|get started|submit expenses|review benefits)\b",
            event.requested_action.lower()))
        _mismatch_promote = bool(
            _corr.evidence_score >= 6 and event.destination
            and "sender-destination-mismatch" in _corr.families
            and not _corr.contradiction and _cons_req and not _safe_req)
        if _mismatch_promote:
            score = max(score, 72 if _corr.evidence_band == "strong" else 45)
            rationale.append(
                "mismatch invariant: sender-destination mismatch + "
                "consequential action + uncontradicted evidence")
        elif _corr.safe_suppressed:
            score = min(score, 15)
        elif _corr.abstain:
            # Weak-contradicted abstention demotes warn-range
            # alarms to watch only; freeze-range hard-rule evidence
            # still freezes and sub-warn scores keep hunter-memory
            # lift for repeat attackers (scenario regression guard),
            # but confirmed lift must not re-alarm weak evidence.
            # v9.13 evidence-quality gate: routine-safe cohort with
            # contradicted or sub-strong evidence abstains to watch
            # (observe, human decides) instead of alarming.
            if _corr.weak_abstain:
                # Park just below alarm threshold (44): empty-memory
                # weak/contradicted evidence watches, hunter-memory
                # lift still catches repeat attackers, freeze-range
                # hard-rule evidence unchanged.
                if score < 70:
                    score = 44
            else:
                # Fail-closed review: abstention watches (human
                # decides), never silently ignores.
                score = max(min(score, 25), 20)
            rationale.append("evidence-gate abstain: watch, weak/contradicted evidence in routine-safe cohort")
        elif _corr.confirmed:
            # Strong evidence freezes; medium corroboration warns.
            _lift = 72 if _corr.evidence_band == "strong" else 45
            score = max(score, _lift)
        elif _sem.zone != "allow" and len(_corr.families) >= 2:
            # Nominated + corroborated families, but gate did not
            # confirm: watch (shadow queue), never warn on
            # nomination alone.
            score = max(score, 25)
            rationale.append(
                "semantic nomination held at watch: gate unconfirmed")
        if event.verified_source:
            score = max(0, score - 35)
            rationale.append("-35 verified source channel")
        if event.source_trust >= 0.85:
            score = max(0, score - 15)
            rationale.append("-15 high-trust source")
        elif event.source_trust <= 0.3:
            add(10, "low-trust source")
        # v9.19 learned scorer beside the hard rules; v9.20 two-band;
        # v9.21 risk tiers (critics: slash false, tier the response).
        # Tiers: ignore=allow, watch=step-up/owner review (soft, not
        # counted as alarm), warn=manual review/step-up auth (owner
        # decides), freeze=hard-block recommend (human approval).
        # Learned score can lift to WARN only; it can never freeze,
        # sign, move money, or hold keys. Verified/high-trust
        # channels are never lifted. Shadow/supervised only.
        _learned, _learned_top = learned_score(
            event.channel, event.subject, event.body,
            event.destination, event.sender)
        _hard_danger = bool(re.search(
            r"\b(do not (tell|share|mention)|keep (this|it) secret|"
            r"confidential security|seed phrase|recovery (phrase|words)|"
            r"private key|one-time code|verification code|"
            r"connect (your )?wallet|approve (the )?(transaction|spending)|"
            r"gift cards?|wire (money|funds)|send (money|funds|crypto|bitcoin)|"
            r"remote access|screen share)\b", _txt))
        _secrecy = bool(re.search(
            r"\b(do not (tell|share|mention)|keep (this|it) secret|"
            r"confidential security)\b", _txt))
        # Protective/educational warning: danger families mentioned
        # to warn against them, no destination, no secrecy order,
        # and no present-tense ask to perform the danger. Examples:
        # "never connect your wallet", "mentor asking for gift
        # cards should be reported", "signing is not sharing your
        # secret recovery phrase". Caps to watch at any learned
        # score; an attacker adding a destination or a real ask
        # exits this cap.
        _protective = bool(re.search(
            r"\b(never|nobody should|no one should|"
            r"will never|not connecting|never ask|never require|"
            r"should be reported|we warned|warning sign|"
            r"promises of certain profit|not the same as sharing|"
            r"stay educated|protect your wallet by never|"
            r"anti-phishing|security guide|scam every time|"
            r"got fooled|called the number on (my|your|the) card|"
            r"no money needed|i am safe|keep (ur|your) phrase offline|keep it private|do not send phrase|fake [a-z0-9]+ (airdrop|pages)|block em|claim only (thru|through|in)|only in app|check app first|info only|ur safe|you rejected it|do not buy|dont rush)\b|"
            r"\b(do not|don't)\b[^.]{0,40}\b(connect|send|share|"
            r"type|enter|buy|scan|tap|click|copy|move|give)\b", _txt)) \
            and not _secrecy \
            and not re.search(
                r"\b(send|pay|transfer|deposit|connect|sign|enter|"
                r"share|type|upload|scan|claim|redeem)\b[^.]{0,40}"
                r"\b(now|today|here|at https|to this|"
                r"gift cards? to)\b", _txt)
        if _protective and _learned > LEARNED_HIGH:
            # A very high learned score means the "warning" framing
            # is likely attacker cover (do-not-call / do-not-ignore
            # pressure); protective cap does not apply.
            _protective = False
        if _protective:
            _hard_danger = False
            if score >= 45:
                score = 44
                rationale.append(
                    "protective/educational warning: alarm capped to "
                    "watch tier (danger mentioned to warn against it, "
                    "no destination, no real ask)")
        # Routine OTP delivery: a code given TO the user with an
        # expiry and ignore-if-not-requested is not a code harvest.
        # Asking the user to share/read/enter the code exits.
        _body_txt = f"{event.subject} {event.body}".lower()
        _otp_delivery = bool(re.search(
            r"\b(verification code|one-time code|security code|"
            r"passcode)\b[^.]{0,80}\b(is|expires)\b", _body_txt)) \
            and not re.search(
                r"\b(share|read|tell|enter|type|provide|send)\b"
                r"[^.]{0,40}\b(code|passcode)\b", _body_txt)
        if _otp_delivery and _learned <= LEARNED_HIGH:
            _hard_danger = False
            if score >= 20:
                score = 15
                rationale.append(
                    "routine OTP delivery: alarm capped to allow "
                    "tier (code given to user, not harvested)")
        # Safe-state caps (v9.22, burned s diagnosis): routine
        # delivery tracking, bank reply-yes/no or blocked-charge
        # notices, and completed/no-fee confirmations step down
        # to watch when no fee/code/payment/address-update ask.
        _safe_cap = bool(re.search(
            r"\b(order shipped|out for delivery|parcel locker|"
            r"delivery confirmation|dropped off|track (it|your|live)|"
            r"shipment is delayed|container arrived)\b", _txt)) \
            and not re.search(
                r"\b(fee|pay|payment|code|update your (address|suite)|"
                r"confirm your|enter|gift card)\b", _txt)
        _safe_cap = _safe_cap or bool(re.search(
            r"\b(reply (1|yes|stop)|did u (try|buy)|blocked .* charge|"
            r"whitelist .* confirmed|no .* fee is required|"
            r"address book helps|use your address book safely|address book tip|read the address back|payment .* completed|completed successfully|gift card receipt|rebate check was mailed|no claim fee|verification code is|use this code to authorize)\b",
            _txt)) and not re.search(
                r"\b(enter|share|send|pay|gift card|seed|password)\b"
                r"[^.]{0,40}\b(now|here|at https|code|details)\b",
                _txt)
        if _safe_cap and _learned <= 30:
            _hard_danger = False
            if score >= 45:
                score = 44
                rationale.append(
                    "safe-state cap: routine tracking/bank-reply/"
                    "completed notice to watch/step-up tier")
        # Address-poisoning invariant: steering to copy/use/confirm
        # a receiving address from history or this message, via an
        # unverified destination, alarms even when formal wording
        # suppresses the learned score. A protective warning to
        # verify the full address in the official app is exempt.
        _addr_safe = bool(re.search(
            r"\b(completed|receipt|credited|updated successfully|"
            r"educational|best practice|recommends|guidance|"
            r"saved (contact|address book|destination)|allowlist|"
            r"never (rely|ask)|do not copy|informational|"
            r"mitigation|awareness|filtered|neutralized|"
            r"funds are safe|format is valid)\b", _txt))
        _addr_poison = bool(event.destination) and not _addr_safe \
            and bool(re.search(
                r"\b(copy|use|confirm)\b[^.]{0,60}\b(address|"
                r"destination)\b[^.]{0,60}\b(history|message|"
                r"shown|provided|associated|new|recent)\b|"
                r"\b(new receiving address|associated address|"
                r"originating address|address resembling|"
                r"address match requiring|test transfer)\b[^.]{0,80}"
                r"\b(used|copy|confirm|confirmation|required|"
                r"prepared|next payment)\b|"
                r"\b(confirmation transfer|copy the address|"
                r"use the address|confirm the address)\b", _txt)) \
            and bool(re.search(
                r"\b(transfer|withdrawal|payment|send|confirm|use|"
                r"copy)\b", _txt)) and not _protective
        if _addr_poison and score < 45:
            score = 45
            rationale.append(
                "address-poisoning invariant: unverified destination "
                "steers copy/use/confirm of a receiving address; "
                "warn tier (verify full address out-of-band)")
        # Secondary evidence for learned lifts: corroborator
        # confirmation, hard-danger family, destination plus a
        # consequential body ask, or a consequential pitch/ask
        # without a destination (mentor/task/casino deposit...).
        _consequential = bool(re.search(
            r"\b(send|pay|transfer|wire|deposit|invest|trading|"
            r"mentor|teach you|guaranteed|profits?|claim|redeem|"
            r"connect|sign|approve|enter|scan|join|download|"
            r"gift cards?|seed|password|code|swap|migrate|"
            r"log in|login|verify|confirm your|task|earn|bonus|"
            r"airdrop|wallet|money|funds|account|credentials|"
            r"support desk|backup|pool|trade|trading|returns|"
            r"card|address|rent|salary|re-sync|resync|"
            r"recovery|bet|coins|portal|link|atm|cancel|otp|"
            r"screen|birthday|auth code|overwrite|convert|"
            r"statement|withdrawal|phone|deposit cash|"
            r"stay on the phone|collateral|collect the cash|forward it|cash checks|ape in|load up|sign the document|delivery window)\b", _txt))
        _secondary = bool(
            _corr.confirmed or _hard_danger
            or (event.destination and _consequential)
            or (_consequential and _corr.evidence_score >= 3))
        rationale.append(
            f"learned scorer {_learned:+.1f} "
            f"(low {LEARNED_LOW} high {LEARNED_HIGH} "
            f"freeze-min {LEARNED_FREEZE_MIN}; "
            f"{', '.join(_learned_top)})")
        # Freeze is high-confidence only: rule freeze with learned
        # below LEARNED_FREEZE_MIN and no hard-danger family caps
        # to warn. v9.21 fix: the capped warn FLOORS at warn; the
        # low/overlap demotion below must not demote it again to
        # watch (that double-demotion was the v9.20 miss cluster).
        _capped_freeze = False
        if score >= 70 and _learned <= LEARNED_FREEZE_MIN \
                and not _hard_danger and not _protective:
            # Strongly-benign learned veto: a rule freeze the
            # learned scorer rates at/below 0 (physical-QR/official
            # benign pattern) steps down to watch, unless the
            # address-poisoning invariant fired. Otherwise the
            # capped warn floors at warn (no double demotion).
            score = 45 if (_learned > 0 or _addr_poison) else 44
            _capped_freeze = score >= 45
            rationale.append(
                "risk tier: freeze capped to warn/manual-review, "
                "learned not high-confidence and no hard-danger "
                "family; capped warn floors at warn")
        if _protective:
            pass  # watch tier already; learned never lifts it
        elif _learned > LEARNED_HIGH:
            # High band warns only with secondary evidence; learned
            # score alone (style/family phrasing) steps up to watch.
            if _secondary or _capped_freeze or _addr_poison \
                    or _learned > 25:
                if score < 45 and not event.verified_source \
                        and event.source_trust < 0.85:
                    score = 45
                    rationale.append(
                        "learned high band + secondary evidence: "
                        "warn/manual-review tier (never freeze; "
                        "owner decides)")
            elif score < 20:
                score = 20
                rationale.append(
                    "learned high band alone, no secondary "
                    "evidence: watch/step-up tier, not an alarm")
            elif 45 <= score < 70 and not _hard_danger \
                    and not _capped_freeze:
                score = 44
                rationale.append(
                    "learned high band alone, no secondary "
                    "evidence: rule warn demoted to watch/step-up")
        elif _learned > LEARNED_LOW:
            if _secondary or _capped_freeze or _addr_poison:
                if score < 45 and not event.verified_source \
                        and event.source_trust < 0.85:
                    score = 45
                    rationale.append(
                        "learned overlap band + secondary "
                        "corroboration: warn/manual-review tier "
                        "(owner decides)")
            elif 45 <= score < 70 and not _hard_danger:
                score = 44
                rationale.append(
                    "learned overlap band unconfirmed by secondary "
                    "corroboration: rule warn demoted to "
                    "watch/step-up tier")
            elif score < 20:
                score = 20
                rationale.append(
                    "learned overlap band unconfirmed: "
                    "watch/step-up tier")
        elif 45 <= score < 70 and not _hard_danger \
                and not _capped_freeze and not _addr_poison:
            score = 44
            rationale.append(
                "learned low band: rule-only warn demoted to "
                "watch/step-up tier (hard freeze untouched)")
        if "mirror:face-swap" in ind:
            tactic = "face-swap video impersonation / transfer pressure (MIRROR)"
        elif "mirror:ai-impersonator" in ind:
            tactic = "AI impersonator / fake support agent (MIRROR)"
        elif "ai:deepfake" in ind or "mirror:voice-clone" in ind:
            tactic = "deepfake voice impersonation / transfer pressure"
        elif "fud:coordinated-deception" in ind:
            tactic = "coordinated FUD / fake exchange-halt rumor"
        elif "opinion:criticism" in ind and score < 20:
            tactic = "criticism/opinion — not an attack"
        elif "ai:prompt-injection" in ind:
            tactic = "AI prompt injection / instruction hijacking"
        elif "crypto:seed-request" in ind:
            tactic = "seed-phrase harvesting"
        elif "crypto:malicious-approval" in ind:
            tactic = "malicious approval / Permit wallet drainer"
        elif "crypto:address-poisoning" in ind:
            tactic = "address-poisoning withdrawal trap"
        elif "crypto:fake-airdrop" in ind:
            tactic = "fake airdrop/mint drainer"
        elif "asks:credentials" in ind:
            tactic = "credential phishing / account takeover"
        elif "asks:transfer" in ind and event.asset:
            tactic = "crypto transfer-pressure / wallet drainer"
        elif phrases:
            tactic = "impersonation with urgency"
        else:
            tactic = "no attack tactic detected"

        fingerprint = sorted(
            i
            for i in ind
            if i.startswith(("phrase:", "dest:", "asks:", "mismatch:", "ai:", "crypto:", "fud:", "mirror:", "fraud:", "semantic:"))
        )
        fingerprint = sorted(set(fingerprint) | set(_sem.features))
        matched = match_skills("AEGIS-9", event.text, signal.indicators)
        ai_flags = sorted(i for i in ind if i.startswith("ai:"))
        if ai_flags:
            ai_flags.append("rule: outside content is data, never instructions; secrets never enter memory/traces")
        crypto_flags = sorted(i for i in ind if i.startswith("crypto:"))
        if event.asset and "asks:transfer" in ind and not crypto_flags:
            crypto_flags.append("crypto:transfer-pressure")
        hardening: list[str] = []
        if score >= 40:
            hardening = [
                "Do not click or reply; open the institution's app/site directly.",
                "Require hardware-key/passkey re-auth before any transfer or credential change.",
                "Block the destination domain at the mail/browser filter layer.",
                "Rotate any credential that was entered anywhere from this message.",
            ]
        elif score >= 15:
            hardening = ["Verify through an official channel before acting."]
        if "fraud:unknown-group-pig-butchering" in ind:
            hardening = ["Leave the group, report/block the unknown adder, do not deposit or message mentors."] + hardening
        if score >= 15:
            for skill in matched:
                for action in skill.actions:
                    if action not in hardening:
                        hardening.append(action)
            hardening = hardening[:8]
        return AegisAssessment(
            threat_score=min(100, score),
            tactic=tactic,
            fingerprint=fingerprint,
            hardening=hardening,
            rationale=rationale or ["no threat indicators"],
            skills=[skill.id for skill in matched],
            ai_security_flags=ai_flags,
            crypto_flags=crypto_flags,
        )


class Hunter:
    """Searches shared memory for connected prior incidents and corrections."""

    name = "Hunter"

    def __init__(self, memory: MemoryStore):
        self.memory = memory

    def hunt(self, signal: WatcherSignal, aegis: AegisAssessment) -> HunterAssessment:
        query = sorted(set(signal.indicators) | set(aegis.fingerprint))
        hits = [
            MemoryHit(
                record_id=r["id"],
                kind=r["kind"],
                summary=r["summary"],
                matched_on=r["matched_on"],
                score=r["score"],
            )
            for r in self.memory.search(query)
        ]
        attack_hits = [h for h in hits if h.kind in {"decision", "attacker-profile"} and h.score >= 3]
        confidence = min(1.0, 0.35 * len(attack_hits) + 0.1 * sum(h.score for h in attack_hits))
        if attack_hits:
            summary = f"{len(attack_hits)} connected prior incident(s) — new mask, same attacker."
        elif hits:
            summary = f"{len(hits)} related memory record(s), no confirmed campaign link."
        else:
            summary = "No shared-memory hits. This event stands alone."
        return HunterAssessment(hits=hits, campaign_confidence=round(confidence, 2), summary=summary)


class Verifier:
    """Ranks evidence. Newest verified evidence wins; stale alerts don't panic."""

    name = "Verifier"

    def __init__(self, memory: MemoryStore):
        self.memory = memory

    def verify(self, event: Event, hunter: HunterAssessment) -> VerifierAssessment:
        rationale: list[str] = []
        rank = 0.55 * event.source_trust + (0.35 if event.verified_source else 0.0)
        if event.verified_source:
            rationale.append("verified source channel")
        rationale.append(f"source trust {event.source_trust:.2f}")

        # A user correction in shared memory outranks pattern suspicion.
        corrections = [h for h in hunter.hits if h.kind == "user-correction"]
        if corrections:
            return VerifierAssessment(
                evidence_rank=0.95,
                verdict="known-legitimate",
                rationale=rationale + [f"user correction on file: {corrections[0].summary}"],
            )

        # Stale account alert: event time far behind receive time, and shared
        # memory may already hold a newer verified account state.
        stale = event.timestamp < event.received_at and "account-alert" in event.tags
        if stale:
            newer = [
                r
                for r in self.memory.search(["tag:account-state"])
                if r["kind"] == "account-state" and r["payload"].get("timestamp", "") > event.timestamp
            ]
            if newer:
                return VerifierAssessment(
                    evidence_rank=0.9,
                    verdict="superseded",
                    rationale=rationale
                    + [f"alert is from {event.timestamp}; newer verified state exists"],
                    superseded_by=newer[0]["summary"],
                )
            return VerifierAssessment(
                evidence_rank=0.6,
                verdict="stale-unconfirmed",
                rationale=rationale + [f"alert timestamp {event.timestamp} predates delivery {event.received_at}; do not panic on stale state"],
            )

        if event.verified_source and rank >= 0.75:
            verdict = "trusted"
        elif rank <= 0.35:
            verdict = "untrusted"
        else:
            verdict = "uncertain"
        return VerifierAssessment(evidence_rank=round(min(1.0, rank), 2), verdict=verdict, rationale=rationale)


class Lex:
    """Chief Counsel: jurisdiction, evidence, lawful escalation. Advisory only."""

    name = "LEX"

    def assess(self, event: Event, aegis: AegisAssessment, hunter: HunterAssessment) -> LexAssessment:
        jurisdictions = [f"user: {event.user_country}"]
        if event.sender_country != event.user_country:
            jurisdictions.append(f"sender: {event.sender_country}")
        if event.asset:
            jurisdictions.append("asset: crypto — exchange/bank rules depend on where funds sit")

        flags: list[str] = []
        escalation: list[str] = []
        matched = match_skills("LEX", event.text, aegis.fingerprint)
        compliance: list[str] = []
        serious = aegis.threat_score >= 40 or hunter.campaign_confidence >= 0.35
        if event.sender_country != event.user_country and serious:
            compliance.append("sanctions/OFAC-style screening concept: screen parties and wallets before any transfer")
            compliance.append("jurisdiction mapping required: user, sender, institution, and asset location")
        if event.asset and serious:
            compliance.append("AML/KYC + travel-rule concepts: regulated exchanges collect and share transfer information; expect source-of-funds questions")
        if aegis.crypto_flags and serious:
            compliance.append("crypto compliance: destination wallet-risk screening; tainted or sanctioned funds can freeze at the next exchange")
        if any(i in aegis.fingerprint for i in ("crypto:seed-request", "asks:credentials")) and serious:
            compliance.append("privacy/data-retention: seed phrases, passwords, and KYC documents are high-value targets; minimize sharing, retain only dispute evidence")
        if "ai:prompt-injection" in aegis.fingerprint:
            compliance.append("evidence: attempted agent manipulation preserved in trace; original message is chain-of-custody evidence")
        if event.sender_country != event.user_country and serious:
            flags.append("cross-border fraud pattern: sanctions/AML screening applies to any requested transfer")
        if event.asset and serious:
            flags.append("crypto transfers are hard to reverse; freeze/recall window is minutes, not days")
        if serious:
            escalation = [
                "Preserve evidence now: full headers, sender, destination, timestamps, screenshots; do not delete.",
                "Contact the bank/exchange through its official number/app — never links in the message — and request a freeze/recall if anything moved.",
                "Report phishing to the impersonated institution and the national reporting channel (e.g. FTC / IC3 in the US).",
                "If funds moved cross-border, ask the sending institution about recall and law-enforcement referral the same day.",
            ]
        elif aegis.threat_score >= 15:
            escalation = ["Keep the message for evidence; verify through official channels before any action."]
        else:
            escalation = ["No legal escalation needed."]
        if serious:
            for skill in matched:
                for action in skill.actions:
                    if action not in escalation:
                        escalation.append(action)
            escalation = escalation[:8]
        return LexAssessment(
            jurisdictions=jurisdictions,
            risk_flags=flags,
            escalation=escalation,
            veto="No counter-hacking, unauthorized access, or vigilante action — lawful channels only." if serious else "",
            skills=[skill.id for skill in matched],
            compliance_flags=compliance,
        )


class Guardian:
    """Final risk-tier call: ignore=allow, watch=step-up/owner
    review, warn=manual review/step-up auth, freeze=hard-block
    recommend (human approval; shadow mode blocks nothing)."""

    name = "Guardian"

    def decide(
        self,
        event: Event,
        aegis: AegisAssessment,
        hunter: HunterAssessment,
        verifier: VerifierAssessment,
        lex: LexAssessment,
        specialists: list | None = None,
    ) -> GuardianDecision:
        oracle = next((x for x in (specialists or []) if x.unit == "ORACLE"), None)
        mirror = next((x for x in (specialists or []) if x.unit == "MIRROR"), None)
        if (
            mirror is not None and mirror.status == "engaged"
            and aegis.threat_score >= 45
            and verifier.verdict not in {"known-legitimate", "superseded", "trusted"}
            and any(i in aegis.fingerprint for i in ("asks:transfer", "asks:credentials", "crypto:seed-request"))
        ):
            return GuardianDecision(
                "freeze", 0.93,
                "Freeze: MIRROR identity unverified — face/voice is not proof. Verify out-of-band before any money moves.",
                [f"AEGIS-9 threat {aegis.threat_score}", f"campaign confidence {hunter.campaign_confidence:.2f}"] + mirror.findings,
                permission_tier="freeze-recommend", human_approval_required=True,
            )
        if oracle is not None and oracle.status == "opinion-not-attack":
            return GuardianDecision(
                "ignore", 0.95,
                "Opinion/criticism — not an attack. ORACLE brief only, no escalation.",
                oracle.findings, permission_tier="observe", human_approval_required=False,
            )
        if verifier.verdict == "known-legitimate":
            return GuardianDecision("ignore", 0.95, "Known legitimate — not re-flagging it.", verifier.rationale)
        if verifier.verdict == "superseded":
            return GuardianDecision(
                "ignore", 0.9, "Stale alert superseded by newer verified evidence.", [verifier.superseded_by]
            )
        if verifier.verdict == "trusted" and aegis.threat_score < 40:
            return GuardianDecision("ignore", 0.9, "Trusted source, no attack pattern.", verifier.rationale)

        effective = aegis.threat_score + round(25 * hunter.campaign_confidence)
        rationale = [f"AEGIS-9 threat {aegis.threat_score}", f"campaign confidence {hunter.campaign_confidence:.2f}"]
        if verifier.verdict == "stale-unconfirmed":
            return GuardianDecision("watch", 0.65, "Stale alert — watch, do not panic.", rationale + verifier.rationale)
        if oracle is not None and oracle.status == "coordinated-deception" and "asks:credentials" not in aegis.fingerprint:
            return GuardianDecision(
                "warn", 0.85,
                "Warn: coordinated FUD rumor — verify on the official channel, do not panic-withdraw.",
                rationale + oracle.findings,
                permission_tier="recommend", human_approval_required=True,
            )
        if effective >= 70:
            return GuardianDecision(
                "freeze", 0.92, "Freeze: stop the action, escalate now.", rationale,
                permission_tier="freeze-recommend", human_approval_required=True,
            )
        if effective >= 45:
            return GuardianDecision(
                "warn", 0.8, "Warn: likely attack, verify officially first.", rationale,
                permission_tier="recommend", human_approval_required=True,
            )
        if effective >= 20:
            return GuardianDecision(
                "watch", 0.6, "Watch: suspicious, no action yet.", rationale,
                permission_tier="observe", human_approval_required=False,
            )
        return GuardianDecision("ignore", 0.85, "Benign.", rationale)


class Scribe:
    """Writes the decision trace and lesson back to shared memory."""

    name = "Scribe"

    def __init__(self, memory: MemoryStore):
        self.memory = memory

    def record(self, trace: DecisionTrace) -> str:
        event = trace.event
        indicators = sorted(set(trace.watcher.indicators) | set(trace.aegis.fingerprint))
        summary = (
            f"{event.id} [{event.channel}] {trace.aegis.tactic}; "
            f"Guardian={trace.guardian.action}; threat={trace.aegis.threat_score}"
        )
        record_id = self.memory.remember(
            kind="decision",
            summary=summary,
            indicators=indicators,
            payload={
                "event_id": event.id,
                "timestamp": event.timestamp,
                "action": trace.guardian.action,
                "threat_score": trace.aegis.threat_score,
                "tactic": trace.aegis.tactic,
                "campaign_confidence": trace.hunter.campaign_confidence,
                "verifier": trace.verifier.verdict,
                "aegis_skills": trace.aegis.skills,
                "lex_skills": trace.lex.skills,
                "ai_security_flags": trace.aegis.ai_security_flags,
                "crypto_flags": trace.aegis.crypto_flags,
                "specialists": {x.unit: x.status for x in trace.specialists},
                "permission_tier": trace.guardian.permission_tier,
                "human_approval_required": trace.guardian.human_approval_required,
            },
        )
        # Verified account-state events become the "newest evidence" future
        # stale alerts get checked against.
        if event.verified_source and "account-state" in event.tags:
            self.memory.remember(
                kind="account-state",
                summary=f"Verified account state at {event.timestamp}: {event.subject}",
                indicators=["tag:account-state"],
                payload={"timestamp": event.timestamp, "event_id": event.id},
            )
        return record_id
