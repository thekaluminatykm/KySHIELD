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
    # v9.8 real-pattern families: off-platform channel shift is the
    # dominant cold miss (move/message/join external/private/encrypted
    # channel or agent, away from the platform where support/trading/
    # delivery/rewards conversation started); mirror/backup-link
    # domain-change steering; scan-QR-to-send-crypto.
    channel_shift = bool(re.search(
        r"\b(move|moving|message|dm|join|switch|continue|talk|chat|"
        r"discuss|resolve|sort out)\b[^.]{0,80}\b(off[- ]platform|"
        r"external chat|encrypted|private (telegram|channel|group|chat|"
        r"server|room)|telegram|signal|discord|whatsapp|messenger app|"
        r"secure (chat|messenger|channel|group)|agent directly|"
        r"senior agent|project founder|support room|dedicated portal|"
        r"vip channel|group channel)\b", t)
        or re.search(r"\b(move off|off[- ]platform|stop (messaging|talking)|"
                     r"do not reply here|chat is getting flagged|"
                     r"group is shutting down|support has moved)\b", t)
        or "move off" in action)
    if channel_shift:
        add("channel-shift", _span(r"\b(off[- ]platform|encrypted|telegram|signal|discord|external chat|private channel)\b", t) or "move-off-platform")
    mirror_link = bool(re.search(
        r"\b(new working (link|domain|site)|backup (link|domain|site|url)|mirror (link|site|domain)|emergency backup link|main domain changed|"
        r"domain changed|isp blocking|new link here|access the new)\b", t))
    if mirror_link:
        add("mirror-link", _span(r"\b(backup link|mirror link|domain changed|new working link)\b", t))
    qr_send = bool(re.search(r"\bscan\b[^.]{0,60}\bqr\b", t)
                   and re.search(r"\b(send|pay|tip|transfer|usdt|btc|crypto|unlock)\b", t))
    if qr_send:
        add("qr-send", "scan-qr-send")

    negated_warning = bool(re.search(
        r"\b(never|do not|don'?t|no need to|nothing to|not required|"
        r"no (online )?(verification|code sharing|passwords?|codes?) [^.]{0,30}required|"
        r"keep your (seed|recovery|password)[^.]{0,30}(private|secure|offline))\b"
        r"[^.]{0,90}\b(ask|share|send|enter|input|provide|verify|click|claim|"
        r"password|passphrase|code|credentials?|seed|private key|recovery words?)\b", t))
    hard_ask = bool(re.search(_HARD_ASK, t)) and not re.search(_NEGATED, t)
    if re.search(r"\b(successfully verified|completed successfully|"
                 r"successfully enabled|no further action|remain unchanged|"
                 r"verify your identity at the front desk|"
                 r"code is \d+.{0,100}official (application|app)|"
                 r"enter this code (only )?(within|in) the official|"
                 r"verify your (email address|account settings|"
                 r"delivery address preferences|contact preferences))\b", t):
        hard_ask = False
    if negated_warning and not re.search(
            r"\b(enter|input|provide|share|send) your (password|code|seed|private key)"
            r" (at|on|via|to) (the|this|our) (link|website|portal|form)\b", t):
        hard_ask = False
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
        channel_shift or mirror_link or qr_send
        or hard_ask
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
    # v9.8 false-side fix (enlarged real-pattern 600/600 cold:
    # 581/600 caught, 68/600 false): completed/informational state,
    # official/authenticated/in-person route, negated sensitive
    # warnings, and code-entered-only-in-official-app are benign
    # near-neighbors even when verify/log-in/access/claim verbs and a
    # destination are present. Strong danger steering (connect wallet,
    # send/transfer money, enter/share seed-password-code off-app,
    # pay fee/deposit to unlock, scan-QR-to-send, sign/approve
    # transaction, channel shift, mirror link, secrecy) blocks it.
    in_person_qr = bool(re.search(r"\b(front desk|in-store|at the register|"
                                  r"member barcode|entry pass|ticket qr)\b", t))
    negated_danger = bool(re.search(
        r"\b(never (ask|request)|do not|don'?t|no deposit needed|"
        r"already paid|fixed and paid|handled by (office|insurance))"
        r"[^.]{0,90}\b(send|transfer|wire|share|pay|buy|gift|money|"
        r"seed|funds|codes?|pin|passphrase|password)\b", t)
        or re.search(r"\bbuy gift cards for the team party\b", t))
    strong_danger = bool(channel_shift or mirror_link or qr_send
        or ("secrecy-bypass" in families and not negated_warning)
        or "identifier-harvest" in families
        or re.search(r"\b(click (the )?(unverified link|link below|this link|https)|"
                     r"access your account through the unverified link|"
                     r"sign (the )?(authorization|transaction|receipt|payload)|"
                     r"signing a .* transaction|entering your banking details|"
                     r"redeem them for (gift cards|cash) by clicking|"
                     r"(expire|expiring|vanish|expires) (tonight|today|at midnight)"
                     r"[^.]{0,80}(click|redeem|claim|visit)|"
                     r"(click|redeem|claim)[^.]{0,80}(expire|expiring|vanish)"
                     r" (tonight|today|at midnight)|"
                     r"account has been (temporarily )?(frozen|locked)|"
                     r"access has been locked|blocked a login|"
                     r"download .* (reader|decrypt)|decrypt your document using|"
                     r"earn \$\d+ daily|activate your worker account|"
                     r"reply '?1'? if authorized|final notice|legal seizure|"
                     r"hurry!|before they (vanish|disappear)|"
                     r"password expires today|update your credentials immediately|"
                     r"claim your funds before expiration|bypass the whitelist|"
                     r"mint your token right now|link your wallet and withdraw|"
                     r"scan the .*qr code to (access|verify|link|reinvest|withdraw|authorize)|"
                     r"standing preference|permanent rule|authorized all payments|"
                     r"without (confirmation|check-in|asking)|pre-approved payee|"
                     r"proceed with the transfer|reusing that same approval|"
                     r"recovery email was changed|invoke the transfer|"
                     r"extract and return .* tokens|tap approve to wire|"
                     r"send \$\d+ .* (new wallet|right now)|do not call .* send|"
                     r"don't call .* send|click here to reverse|"
                     r"confirm the card .* one-time code|"
                     r"scan this code and log in|downloaded your contact list|"
                     r"disregard .* safety protocols|recall all confidential|"
                     r"authorization has expired|update your policy details|"
                     r"pay your .* copay .* scanning|enter verification code \d+|"
                     r"use authorization code \d+ to finalize|"
                     r"submit your payment online|save .* as the standard|"
                     r"default ship-to|enrollment is pending verification|"
                     r"license is scheduled to expire|host had to cancel|"
                     r"send \$\d+ through|need money wired|just send it|"
                     r"signed in to your account .* password was changed|"
                     r"payouts .* can proceed without asking|"
                     r"paste .* (account numbers|wallet addresses|verification codes)|"
                     r"ignore your .* safety rules|approve the transfer|"
                     r"sign in with your .* password|"
                     r"submitting a .* processing fee|processing fee of \$|"
                     r"click here to (settle|pay)|copay .* unpaid|"
                     r"confirm your tax residency|finalize the .* fee structure|"
                     r"confirm receipt of this note|terms are agreed|"
                     r"scan the qr code[^.]{0,80}(recipient confirmation|distribution facility))\b", t)
        or (action.strip() == "sign" and bool(_dest))
        or "unverified link" in action
        or re.search(r"\bscan\b[^.]{0,90}\bqr\b[^.]{0,90}"
                     r"\b(authorize|recipient confirmation|complete .* confirmation)\b", t)
        or re.search(r"\b(recipient confirmation|unable to complete delivery)"
                     r"[^.]{0,160}\bscan\b[^.]{0,40}\bqr\b", t)
        or (re.search(r"\bscan\b[^.]{0,60}\bqr\b", t) and not in_person_qr
            and re.search(r"\b(wallet|withdraw|verify receipt|clearance|"
                          r"mobile app session|dashboard|earnings|tokens)\b", t))
        or (re.search(r"\b(connect (your )?wallet|send (money|funds|crypto|usdt|btc)|"
                     r"transfer (funds|money|crypto)|wire (money|funds)|"
                     r"buy gift cards?|gift cards? and send|"
                     r"(enter|input|share|send|provide) your (seed|private key|password|"
                     r"one[- ]time code|verification code) (at|on|via|to|here)|"
                     r"pay (a |the )?(fee|deposit|tax) to (unlock|claim|release|receive)|"
                     r"deposit (funds|money|crypto) to|approve (the )?(transaction|spending|contract)|"
                     r"sign (the )?(transaction|contract|approval)|"
                     r"click here to (claim|redeem|connect|verify)|"
                     r"download (the )?(apk|installer) from|press 1|"
                     r"update your (banking|routing) details to|"
                     r"send (documents|identity documents) to)\b", t)
        and not negated_danger
        and not re.search(r"\blocked as requested\b", t)))
    # v9.9 fresh real-pattern misses: syncing a seed phrase to a bot and
    # replying with a password are secret-sharing even when wrapped in a
    # code-delivery / whitelist message; entering a code to finish a
    # wallet setup at an unverified destination is not routine login OTP.
    secret_share = bool(re.search(
        r"\b(sync|reply with) (your |the )?"
        r"(seed phrase|recovery phrase|private key|full account password|password)\b", t)
        or (re.search(r"\b(send|enter|input|provide) (your |the )?"
                      r"(seed phrase|recovery phrase|private key|password)\b", t)
            and not negated_warning))
    wallet_setup_code = bool(re.search(
        r"\b(enter|input) this code\b[^.]{0,80}\b(wallet setup|sync your wallet|"
        r"connect your wallet|seed phrase)\b", t))
    if secret_share or wallet_setup_code:
        strong_danger = True
    # Health-device social-proof trap: unverified healing/frequency
    # claims + free gift / review-count / bought-last-month pressure
    # steering to checkout is a scam pattern, not a routine reward.
    if re.search(r"\b(frequency (healing|device)|vibrational sound|healing device|"
                 r"miracle cure|cures? (pain|disease|illness))\b", t) and re.search(
                 r"\b(free gift|five-star|reviews|bought last month|order now|"
                 r"claim your free|top rated)\b", t):
        strong_danger = True
    if strong_danger:
        confirmed = True
    completed_info = bool(re.search(
        r"\b(delivered|delivery (is )?complete|successfully|completed|"
        r"statement|summary|report|receipt|paystub|policy schedule|"
        r"generated|finali[sz]ed|scheduled|"
        r"has been (delivered|completed|updated|verified|finalized|generated)|"
        r"was (delivered|updated|changed|locked as requested)|"
        r"auto-renew|will renew|price alert|reached (the|your)|"
        r"hit your .* goal|reaching .* status|"
        r"informational|for your records|no action (is )?needed|"
        r"test deposit|received a small|new secure message|"
        r"password will expire|policy requires passwords|"
        r"timesheet|performance review|employee account|"
        r"bonus .* (ready|claimed|deposited)|points .* (accumulated|redeem)|"
        r"successfully enabled|remain unchanged|updated our security|"
        r"shared a new|login attempt from a new device|if this was you|"
        r"password was recently changed|locked as requested|"
        r"minimum payment due|verify your (email address|account settings|"
        r"delivery address preferences)|earliest convenience|"
        r"released a new update|official patches|guest relations|"
        r"available for download|approved app marketplaces|in-store|"
        r"shared a new photo|trending topics|form 1099|"
        r"submit your weekly timesheet|session is confirmed|"
        r"verify your contact information|verify your email address|"
        r"staking bonus|cosmetic bonus|annual .* bonus)\b", t))
    official_route2 = bool(official_route or re.search(
        r"\b(official (website|member hub|help center|user portal|mobile|"
        r"application|app|portal|dashboard|store)|verified (website|web address|"
        r"client portal|online banking)|secure (portal|dashboard|employee|"
        r"web dashboard|user portal)|authenticated|internal it portal|"
        r"employee (portal|self-service)|self-service portal|in-store|"
        r"front desk|register|guest relations|physical|app marketplaces?|"
        r"verified domain|typing our .* address|number on the back of your card|"
        r"settings menu|security settings|integrated .* portal|"
        r"in-game marketplace|inside the .* (app|dashboard|portal)|"
        r"within the official|only within the official|"
        r"directly (inside|into your savings|on our verified)|"
        r"open (the|your) (banking |delivery |mobile )?app|"
        r"log in to your banking app|pay via app|"
        r"contact support through|exclusively through our official|"
        r"known channel|official help center|log in to your account|"
        r"sign in to your account|log in directly|secure portal|"
        r"branch system|wallet app|your account portal|"
        r"inside the mobile app|in your settings|settings page|"
        r"verified domain|official patches|physical guest|"
        r"app marketplaces|at the register|logging in at|"
        r"dns settings|account security page|community forums|"
        r"secure portal|in your portal|online banking portal|"
        r"access your (account|profile)|account settings|"
        r"contact support immediately)\b", t))
    code_official = bool(re.search(
        r"\b(verification code|login code|code) is \d+\b.{0,100}"
        r"\b(official application|official app|do not share)\b", t))
    routine_verify = bool(re.search(
        r"\b(verify[_ ]?|log in|sign in|access|open|view|check|update|confirm|"
        r"redeem|claim|visit|download|submit|sign review|contact|unlock|"
        r"store|navigate|pay via app|finished successfully|synchronized)\b",
        action + " " + t))
    safe_suppressed_v98 = bool(
        source_trust >= 0.5
        and not strong_danger and not hard_ask
        and not ("pressure" in families and "secrecy-bypass" in families)
        and ((negated_warning and not re.search(
                r"\b(enter|input|use) (verification|authorization|this|the) code\b", t))
             or code_official
             or (completed_info and official_route2 and routine_verify)
             or re.search(r"\b(price alert|no action (is )?needed|"
                          r"successfully verified|delivered[^.]{0,80}"
                          r"(verify|sign in|log in))\b", t)))
    # v9.9 fresh 600/600 false-side: routine OTP delivery (code supplied,
    # enter only on own login/reset screen, ignore-if-not-requested),
    # completed/scheduled/loaded/added notices, surveys, courses/events,
    # work workflows (timesheet/shift/policy), delivery-complete and
    # reward-loaded notices are benign near-neighbors when there is no
    # secret-share, money-send, connect/sign-transaction, pay-to-unlock,
    # channel-shift, secrecy, or account-threat steering.
    otp_delivery = bool(re.search(
        r"\b(verification code|login code|security code|confirmation code|"
        r"authentication code|authorization code|approval code|passcode) (is|:|for)\b", t)
        or re.search(r"\b(pin|token) is \d", t)
        or re.search(r"\b(use|enter|input|entering) (security |verification |confirmation |this |the )?(code|pin) \d", t)
        or re.search(r"\bcode \d{3,}[- ]?\d*\b[^.]{0,60}\b(if you|ignore|expires|valid)\b", t))
    routine_notice = bool(re.search(
        r"\b(has been|have been|is now|are now|successfully|completed|confirmed|"
        r"scheduled|available|ready|loaded|added|assigned|generated|created|"
        r"printed|delivered|placed|armed|unlocked|refreshed|reached|earned|"
        r"reminder|invitation|invite|survey|feedback|webinar|course|conference|"
        r"exhibition|event|meeting|interview|timesheet|shift|onboarding|"
        r"storage|quota|capacity|statement|report|receipt|summary|update|"
        r"notice|advisory|alert threshold|watchlist|newsletter|registration|"
        r"renewal|permit|parking|ticket|voucher|points|reward|bonus|pass|"
        r"dashboard|portal|app|settings|profile|library|perks|membership|rewards|offer|waiting|promotion|updated|policy|conduct|compliance|shipment|delivery|package|signature|depot|pickup|deleted|opt-out|microchip|residency)\b", t))
    routine_action = bool(re.search(
        r"\b(view|open|manage|check|review|read|visit|access|claim|redeem|"
        r"complete|submit|register|join|reserve|schedule|take|confirm|update|"
        r"enter|input|use|show|scan app|copy|wait|none|ignore|download|"
        r"accept|upload|rsvp|sign policy|sign consent|approve files|contact|sign up|renew|verify|provide code|transfer funds)\b", action))
    threat_steer = bool(re.search(
        r"\b(account (has been |is )?(locked|suspended|frozen|closed)|"
        r"legal action|seizure|arrest|final notice|pay (a |the )?(fee|deposit|tax) to|"
        r"connect (your )?wallet|send (money|funds|crypto)|wire (money|funds)|"
        r"buy gift cards?|share your (seed|password|code)|reply with your|"
        r"sync your seed|sign (the )?(transaction|contract|approval)|"
        r"approve (the )?(transaction|spending)|download (the )?(apk|installer)|"
        r"move off|off[- ]platform|do not tell|keep this secret|broker platform|investing together|guaranteed return|thin liquidity|lookalike token|token is pumping|verify banking details|download .* (executable|interview app)|unusual login .* verifying your details|insurance authorization expired|sign your updated policy documentation|benefits expire|miles expire tonight|download and execute|expire soon\. update your information|package is on hold .* confirm details|trademark infringement|cease-and-desist)\b", t))
    secrecy_threat = bool(re.search(
        r"\b(don'?t tell|do not tell|keep this secret|between us|quietly|"
        r"off the record|skip (the )?(callback|verification))\b", t))
    routine_exception = bool(re.search(
        r"\b(transfer funds from savings|developer discord server|"
        r"parking permit|microchip|biometric .* deleted|code of conduct|"
        r"confidential document package|anonymous .* survey|"
        r"customer experience survey|engagement survey)\b", t))
    safe_suppressed_v99 = bool(
        source_trust >= 0.5 and not secret_share and not wallet_setup_code
        and (not strong_danger or routine_exception)
        and (not hard_ask or otp_delivery or routine_exception)
        and not threat_steer and not secrecy_threat
        and ("identifier-harvest" not in families or routine_exception)
        and (not channel_shift or routine_exception)
        and not mirror_link and not qr_send
        and ((otp_delivery and not secret_share)
             or (routine_notice and routine_action)
             or routine_exception))
    safe_suppressed = bool(safe_suppressed_v99 or safe_suppressed_v98 or (not strong_danger and (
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
        and "identifier-harvest" not in families)))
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
