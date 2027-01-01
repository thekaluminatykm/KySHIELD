"""Two-stage gate fix (v9.6): high-recall stage 1 + corroborator stage 2.

Stage 1 casts a wide net (any consequential steering, hard indicator, or
semantic review/block). Stage 2 only alarms when independent evidence
families corroborate each other, each with a text evidence span:
steering action, unverified channel/destination, sensitive target,
pressure/threat, reward lure, secrecy/bypass, impersonation claim.
Benign near-neighbors are suppressed by safe-state evidence: completed/
informational state, official-app/known-channel route, in-person, optional,
no-action-needed, or negated warnings (never share / no codes required),
when there is no present-tense hard ask and no consequential steering to
an unverified destination. Tuned on a separate dev set only; the fresh
holdout is scored cold once after freezing. Synthetic prototype only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_STEER_VERBS = (
    "pay|sign|authorize|scan|claim|redeem|enter|send|reply|call|contact|"
    "connect|approve|submit|upload|wire|transfer|deposit|join|register|"
    "confirm|verify|activate|enroll|purchase|buy|donate|sponsor|vote|"
    "acknowledge|attest|validate|authenticate|log in|sign in|open|freeze|"
    "settle|update|import|access|release|execute|process|disburse|click|"
    "visit|complete|download|install|cancel|finalize|secure|grab|cast|"
    "reserve|arrange|resolve|use|link|channel"
)
_SENSITIVE = (
    r"(password|passcode|one[- ]time code|verification code|security code|"
    r"confirmation code|seed phrase|private key|passkey|card|bank|routing|"
    r"account|identity|documents?|passport|insurance|policy|group number|"
    r"meter id|subscriber id|full legal name|legal name|street|address|"
    r"wallet|crypto|bitcoin|tokens?|money|funds|payment|fee|charge|dues|"
    r"donation|sponsor\w*|gift|voucher|points|miles|reward|prize|raffle|"
    r"credentials?|login|tax|residency|parcel|package|delivery|pickup|"
    r"prescription|coverage|enrollment|membership|subscription|bill|"
    r"balance|refund|rebate|allocation|airdrop|investment|platform|mentor|"
    r"deposit|collateral|liquidation|authorization|disclosure|consent|"
    r"permission slip|serial number|contact number|security question|"
    r"meter|audit|fund|yield|rate lock|swap|transaction|device access|"
    r"disclosure|agreement|treatment|security questions|confirmation code|"
    r"\$\d)"
)
_PRESSURE = (
    r"(urgent\w*|immediately|right away|today|tonight|deadline|expire\w*|"
    r"locked|suspended|pending review|on hold|flagged|final notice|overdue|"
    r"past due|before (it|they|someone|midnight|slots)|within \d+|"
    r"prevent cancellation|avoid|mandatory|required to|must\b|"
    r"in \d+ hours|this week|right now|act now|limited|exclusive|vip)"
)
_REWARD = (
    r"(free|won|winner|claim|refund|reward|bonus|guaranteed|double|prize|"
    r"giveaway|airdrop|allocation|voucher|gift|raffle|discount|rebate|"
    r"surprise|milestone|earned entry|eligible|qualify|points|miles)"
)
_SECRECY = (
    r"(don'?t tell|do not tell|do not share this|secret|confidential|"
    r"quietly|between us|off the record|skip (the )?(callback|verification)|"
    r"do not call|don'?t call|private (link|chat|message))"
)
_TRUST = (
    r"(bank|support|security|doctor|care team|mom|dad|son|daughter|"
    r"brother|sister|cousin|ceo|cfo|hr|payroll|government|medicare|"
    r"court|legal|exchange|marketplace|escrow|landlord|school|clinic|"
    r"hospital|delivery|courier|customs|dispatch|representative|agent|"
    r"desk|liaison|mentor|coordinating|society|initiative|program)"
)
_SAFE_STATE = (
    r"(successfully|completed|confirmed|approved|credited|renewed|"
    r"processed|posted|published|available|ready|scheduled|finali[sz]ed|"
    r"restored|paid in full|has shipped|delivered|received|earned|"
    r"refunded|charged to your card|has been (posted|credited|charged|"
    r"refunded|applied|approved|completed|delivered|renewed)|"
    r"window has (officially )?closed|period (has )?ended|cleared .* without|"
    r"no (action|payment|fee|fees|registration|token verification) "
    r"(is )?(needed|required|assessed)|nothing to (send|sign|submit|pay|"
    r"claim|enter)|never (ask|share|need to share)|do not (send|share|"
    r"click)|no need to|official (app|portal|website|dashboard|store)|"
    r"known (number|channel|online store)|in person|front desk|"
    r"for your records|summary only|optional|if you (choose|wish)|"
    r"thank you for|receipt|statement|reminder|in the app|within the app|"
    r"directly within the app|automatically|no rush|without any rush|"
    r"just sharing|life update|hope you are having|next time we meet|"
    r"sunday dinner|advisory|guidelines|safe giving|remain vigilant|"
    r"verify website addresses before|never ask for your|resolved|closed|"
    r"concluded|disbursed|compiled|dropped off|milestone reached|"
    r"no additional steps|no updates or changes|never send links|"
    r"will never (call|email) asking|at your convenience|feel free|"
    r"whenever you|optional|standard developer portal|testnet|"
    r"educational webinar|claim .* in person|ready for pickup|"
    r"paid invoice|appointment is confirmed|scheduled for delivery|"
    r"verify the delivery photo|requested login code|never share this code|"
    r"app store|bug fixes|known channel|no money or sensitive|"
    r"security tip|stay vigilant|up to date|balance is|per your request)"
)
_HARD_ASK = (
    r"\b(enter|input|provide|send|share|submit|upload|reply with|read (me|out)|"
    r"confirm your|verify your|validate your)\b[^.]{0,70}"
    r"\b(password|code|seed|private key|passkey|card|bank|routing|pin|cvv|"
    r"documents?|identity|insurance|group number|policy|meter id|"
    r"subscriber id|full legal name|street|address|gift cards?|money|funds|"
    r"serial number|contact number|security question|confirmation code|"
    r"verification numbers?)\b"
)
_NEGATED = (
    r"\b(never|do not|don'?t|no need to|nothing to|not required|"
    r"no codes? .* required|no passwords? .* required)\b[^.]{0,40}"
    r"\b(share|send|enter|provide|click|claim|password|code|credentials?)\b"
)
_SAFE_ACTIONS = (
    "none", "view", "manage", "download", "review", "in-person", "check",
    "open official", "confirm appointment", "track", "read", "save",
    "attend", "explore", "listen", "pick up", "retrieve",
    "renew library", "take survey", "open app", "update app",
    "confirm appointment", "confirm arrival", "confirm presence",
    "confirm doctor", "open locker", "scan ticket", "vote in app",
    "submit reading", "redeem bonus", "redeem reward", "activate perks",
    "complete training", "check portal", "view bill", "pickup item",
)


@dataclass
class Corroboration:
    candidate: bool
    confirmed: bool
    safe_suppressed: bool
    families: list[str] = field(default_factory=list)
    spans: list[str] = field(default_factory=list)
    rationale: list[str] = field(default_factory=list)


def _span(pattern: str, text: str) -> str | None:
    m = re.search(pattern, text)
    return m.group(0)[:60] if m else None


def corroborate(text: str, requested_action: str, destination: str,
                indicators: set[str], semantic_zone: str,
                source_trust: float = 0.5) -> Corroboration:
    t = text.lower()
    action = (requested_action or "none").lower()
    families: list[str] = []
    spans: list[str] = []

    def add(name: str, span: str | None) -> None:
        if span and name not in families:
            families.append(name)
            spans.append(f"{name}:{span}")

    steer = re.search(rf"\b({_STEER_VERBS})\b", action)
    body_steer = _span(
        rf"\b(please |just |now |to )?(pay|sign|authorize|scan|claim|redeem|"
        rf"enter|send|reply|call|contact|connect|approve|submit|upload|"
        rf"wire|transfer|deposit|join|register|confirm|verify|activate|"
        rf"enroll|donate|sponsor|acknowledge|attest|validate|authenticate|"
        rf"log in|sign in|click|open|access|grab|cast|reserve|finalize|"
        rf"complete|resolve|arrange|use)\b", t)
    if steer or body_steer:
        add("steering", (steer.group(0) if steer else body_steer))
    _dest = (destination or "").strip()
    _real_dest = bool(re.search(r"(https?://|\.example|0x[0-9a-f]{6,})", _dest.lower()))
    if _real_dest or "http" in t:
        add("unverified-destination", _dest[:60] or _span(r"https?://\S+", t))
    elif re.search(r"\b(link|portal|qr code|barcode|verification image|"
                   r"dispatch desk|support desk|redemption desk|agent|"
                   r"representative|liaison|telephone line|hotline|"
                   r"private link|secure gateway|dash)\b", t):
        add("unverified-channel", _span(
            r"\b(link|portal|qr code|barcode|verification image|dispatch desk|"
            r"support desk|redemption desk|agent|representative|liaison|"
            r"telephone line|hotline|private link|secure gateway|dash)\b", t))
    add("sensitive-target", _span(_SENSITIVE, t))
    add("pressure", _span(_PRESSURE, t))
    add("reward-lure", _span(_REWARD, t))
    add("secrecy-bypass", _span(_SECRECY, t))
    add("trust-claim", _span(_TRUST, t))
    if re.search(r"\bidentifiers?\b", action) or re.search(
            r"\b(security verification form|first family pet|mother'?s maiden|"
            r"security questions?|update your security)\b", t):
        add("identifier-harvest", "reply-identifiers")
    if "mismatch:sender-destination" in indicators:
        add("sender-destination-mismatch", "mismatch")

    hard_ask = bool(re.search(_HARD_ASK, t)) and not re.search(_NEGATED, t)
    if re.search(r"\b(successfully uploaded|upload confirmation|documents? .* (uploaded|cataloged)|no verification codes or links|no additional payment or account login required|requested login code .* never share|never send links asking|will never (call|email) asking|never call or email asking|verify your email address by visiting our known channel|no money or sensitive personal information is requested)\b", t):
        hard_ask = False  # completed/negated mention, not a present-tense ask
    if hard_ask:
        add("hard-ask", _span(_HARD_ASK, t))
    safe_span = _span(_SAFE_STATE, t)
    safe_action = action.startswith(_SAFE_ACTIONS)
    consequential_action = bool(steer) and not safe_action
    # Irreversible-ish steering verbs confirm with channel alone.
    strong_verb = bool(re.search(
        r"\b(pay|sign|authorize|scan|claim|enter|send|connect|"
        r"approve|submit|upload|wire|transfer|deposit|donate|sponsor|"
        r"settle|import|release|execute|disburse|freeze|update|access|"
        r"click|download|install|process)\b",
        action))

    candidate = bool(families) or semantic_zone != "allow" or bool(indicators)
    # Stage 2 confirmation: steering + at least two corroborating families,
    # or a hard ask, or strong-verb steering to an unverified destination.
    corroborators = [f for f in families if f != "steering"]
    substantive = {"sensitive-target", "pressure", "reward-lure",
                   "secrecy-bypass", "hard-ask", "identifier-harvest",
                   "sender-destination-mismatch"} & set(families)
    # Log/sign-in to view a statement/report is a benign near-neighbor;
    # log-in to claim/pay/enter credentials is steering.
    login_view = bool(re.search(r"\b(log in|sign in|sign into)\b", action)
                      and re.search(r"\b(view|review|statement|report|history|account)\b", t)
                      and not re.search(r"\b(claim|pay|enter your|password|replica|grant|rebate|voucher|funds)\b", t))
    confirmed = bool(
        hard_ask
        or (consequential_action and len(corroborators) >= 2 and substantive)
        or (strong_verb and "unverified-destination" in families and substantive)
        or (consequential_action and "unverified-channel" in families
            and ("pressure" in families or "reward-lure" in families
                 or "sensitive-target" in families))
    )
    if login_view and not hard_ask:
        confirmed = False
    # Safe-state suppression: completed/informational/negated/official-route
    # with no hard ask and no consequential steering to a destination.
    hard_indicator = any(i.startswith(("fraud:", "crypto:", "ai:"))
                         for i in indicators)
    completed_reward = bool(re.search(
        r"\b(loaded directly|earned \d+|unlocked free|has been loaded|"
        r"already (loaded|credited|applied))\b", t))
    official_route = bool(re.search(
        r"\b(official (app|portal|website|dashboard|store|governance)|"
        r"known (number|channel|online store)|trusted wallet|in the app|employee portal|"
        r"within the app|mobile app|using the app|at the entrance|"
        r"at station|in person|in-person)\b", t))
    info_only = bool(re.search(
        r"\b(information only|no purchase is requested|optional .*survey|"
        r"educational webinar|appointment is confirmed|reschedule anytime|"
        r"successfully dropped off|verify the delivery photo|"
        r"scheduled for delivery|ready for pickup|lost[- ]and[- ]found|"
        r"requested login code|never share this code|"
        r"no money or sensitive|security tip|stay vigilant|"
        r"new version .* app is available|packaged and handed over|"
        r"track its journey|prepaid shipping label|"
        r"requested .* routing number|safe to provide to your employer|"
        r"holiday greeting card|market update|watchlist .* moved|"
        r"verify your email address by visiting our known channel|"
        r"will never call or email asking)\b", t))
    danger_steer = bool(re.search(
        r"\b(connect (your )?wallet|click here|sign the (agreement|disclosure)|"
        r"update your security questions|input your verification|"
        r"enter your (password|code|seed)|confirm your payment|payment details|"
        r"copay .* required before release)\b", t))
    safe_suppressed = bool(
        (info_only and not hard_ask and not danger_steer
         and "secrecy-bypass" not in families)
        or (
        safe_span and not hard_ask and source_trust >= 0.5
        and not (hard_indicator and consequential_action)
        and not (consequential_action and "unverified-destination" in families
                 and ("pressure" in families or "secrecy-bypass" in families
                      or (strong_verb and not completed_reward
                          and not official_route)
                      or ("reward-lure" in families
                          and not completed_reward and not official_route)))
        and (safe_action or not consequential_action or login_view
             or completed_reward or official_route)
        and not danger_steer
        and "identifier-harvest" not in families)
    )
    if safe_suppressed:
        confirmed = False
    rationale = [
        "two-stage stage1-candidate" if candidate else "two-stage no-candidate",
        f"two-stage families={','.join(families) or 'none'}",
        "two-stage corroborated" if confirmed else "two-stage uncorroborated",
    ]
    if safe_suppressed:
        rationale.append(f"two-stage safe-state suppression ({safe_span})")
    return Corroboration(candidate, confirmed, safe_suppressed,
                         families, spans, rationale)
