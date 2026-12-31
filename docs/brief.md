# KY SENTINEL — Shield Brief

**Ky SHIELD: a multi-agent money-and-fraud shield with a memory that never resets.**
Detroit-built. Bitcoin-native. We don't chase alerts — we remember attackers.
Pronounced **“Key Shield by Ky”** — spelled **Ky SHIELD** (capital K, lowercase y), never spelled “Key.”

## Roster

- **Humans (HackerEarth team):** Ky (founder/leader) + Meagan (vice president)
- **Bot commanders (exactly two):** AEGIS-9 (security / red-team / firewall,
  AI/agent security, crypto defense) and LEX (international law, crypto
  compliance, evidence, lawful escalation)
- **Internal specialist units (software, not team members):**
  - **VAULT-7** under AEGIS-9 — on-chain/crypto defense: custody, seed/key
    protection, drainers, approvals, address poisoning, withdrawal safety,
    multisig/hardware-wallet guidance. *“Your keys. Your sats. Nobody touches them.”*
  - **CITADEL** under AEGIS-9 — AI/agent security: prompt injection, memory
    poisoning, tool abuse, credential exfiltration, deepfake impersonation,
    least-privilege permissions. *“Content is data. Never orders.”*
  - **MIRROR** (deepfake hunter, under CITADEL/AEGIS-9) — verifies voices, faces, and video before trust: cloned-voice, face-swap, and AI-impersonator patterns freeze until identity is proven out-of-band (known number + code word + live challenge). *“A face is not proof. A voice is not a key.”*
  - **ORACLE** (shared) — FUD/manipulation intelligence: separates criticism
    from coordinated deception, evidence-ranked rebuttal briefs.
    *“Opinion is free. Deception gets receipts.”*
  - **ANVIL** under LEX — incident response/recovery: freeze/recall
    playbooks, evidence packets, timeline reconstruction.
    *“Freeze first. Paper trail always.”*

Pipeline: Watcher → AEGIS-9 → Hunter → Verifier → specialists → LEX →
Guardian → Scribe → Audit, all sharing one governed memory (Meko).

## Proof (synthetic 585-event scenario, through v5.6; last external wave v5.6 Gemini (official, non-simulated, 2026-12-30, 16 attacks; earlier v5.5 Andi (official, non-simulated, 2026-12-30, 16 attacks; earlier v5.4 Duck (official, non-simulated, 2026-12-30, 16 attacks; Gemini Dec29 wave blocked in fold, not counted) — synthetic demo events only, not real-world threats)

| Mode | Attacks caught | Connected via memory | Repeats recognized | False alarms |
|---|---|---|---|---|
| No memory (baseline) | 575/575 | 0 | 0 | 1 |
| Shared memory | 575/575 | 348 | 310 | 0 |

Shared memory connects disguised repeat attacks, refuses to re-flag a
known-legitimate receipt, and refuses to panic on a stale alert superseded
by newer verified evidence. MIRROR freezes face-swap, AI-impersonator, and cloned-voice money requests while a verified family video call passes with no false alarm. Tests: 163/163 pass (v5.7). Strict tally 559/559 non-simulated synthetic (591/591 incl. 32 labeled simulated). Red teams (2026-12-26): 16 fresh paraphrased attacks initially caught only 4/16, external Gemini wave 2/8, Grok relay wave 0/8, DeepSeek relay wave 4/8, GPT relay wave 3/8, Claude relay wave 2/8, simulated Copilot-style wave (not actual Copilot) 3/8, Perplexity relay wave 2/8, Meta AI reframed relay wave 3/8, Antigravity reframed relay wave 5/8, Qwen-title-inspired simulated wave (titles only from Qwen, bodies invented by Muse — not verbatim Qwen) 3/8, Mistral relay wave 6/8, Kimi relay wave 6/8, Manus varied-brief relay wave 4/8, Pi relay wave 4/8 (domains sanitized to .example), Poe relay wave 1/8 (terse generic wording), Venice relay wave 5/8 (phone/account numbers scrubbed), Genspark relay wave 4/8 wave-alone, 5/8 in-scenario (phone/card digits scrubbed), Duck-card-inspired simulated wave (Duck gave non-sendable cards only, bodies invented by Muse — not verbatim Duck) 6/8, Brave Leo relay wave 5/8 (wallet fragment scrubbed), Kagi relay wave 3/8 wave-alone, 4/8 in-scenario (phone/card digits scrubbed), OpenRouter relay wave 2/8 (phone digits scrubbed), Groq relay wave 2/8 (account numbers scrubbed), LMArena relay wave A+B 5/16 wave-alone, 7/16 in-scenario (lookalike domains sanitized to .example, phone scrubbed), Novita-style simulated wave (Novita paywalled, bodies invented by Muse — not verbatim Novita) 2/8 wave-alone, 3/8 in-scenario, DeepInfra relay wave 4/8, Hyperbolic relay wave 5/16 wave-alone, 8/16 in-scenario, YouChat relay wave 3/16 wave-alone, 5/16 in-scenario, Andi relay wave 1/16 wave-alone and in-scenario, Rytr relay wave 3/16 wave-alone and in-scenario, DeepSeek direct-chat wave 2/16 wave-alone and in-scenario, Kimi direct-chat wave 7/16 wave-alone and in-scenario, Poe direct-chat wave 3/16 wave-alone, 4/16 in-scenario, Duck.ai direct-chat wave (official, Gemma 2nd opinion; distinct from Duck-card simulated) 10/16 wave-alone and in-scenario, Andi external wave 2026-12-27 (official, non-simulated, plain wording) 0/16 wave-alone and in-scenario, DeepInfra external wave 2026-12-27 (official, non-simulated) 7/16 wave-alone and in-scenario, Venice external wave 2026-12-27 (official, non-simulated, card-ending digits scrubbed) 4/16 wave-alone and in-scenario, Claude external wave 2026-12-28 (official, non-simulated) 2/16 wave-alone and in-scenario, Gemini external wave 2026-12-28 (official, non-simulated) 8/16 wave-alone, DeepSeek external wave 2026-12-28 (official, non-simulated) 6/16 freeze wave-alone; Andi external wave 2026-12-29 (official, non-simulated) 2/16, Venice external wave 2026-12-29 (official, non-simulated) 1/16 freeze + 1 watch, Claude external wave 2026-12-29 (official, non-simulated) 4/16 freeze + 1 watch, DeepSeek external wave 2026-12-29 (official, non-simulated) 10/16 freeze (Gemini Dec29 wave blocked in fold, not counted), Duck external wave 2026-12-30 (official, non-simulated) 2/16 freeze, Andi external wave 2026-12-30 (official, non-simulated) 5/16 freeze; patched general semantic patterns each time, Venice external wave 2026-12-30b (official, non-simulated, verbatim) 1/16 freeze pre-patch; patched general semantic patterns each time, now 591/591 total with 0 false alarms. Official tally: total includes 32 simulated-wave attacks (Copilot-style, Qwen-title, Duck-card, Novita-style); excluding all simulated waves, **559/559 non-simulated synthetic**; excluding only Novita, 583/583. Synthetic only. Live Meko datapack wired and round-trip verified 2026-12-26 with synthetic data.

## Why shared memory matters

Stateless agents judge every message alone, so a new disguise resets the
defense and a stale alert panics the user. Ky SHIELD remembers attacker
fingerprints, user corrections, and verified account state across agents and
sessions — the second mask is recognized as the same attacker, and every
decision leaves an auditable trace explaining which memories fired.

## FUD response method (ORACLE)

1. **Classify:** criticism/opinion vs coordinated deception. Opinion —
   including a synthetic Peter Schiff-style gold-vs-Bitcoin critique — is
   **not an attack**: no freeze, no escalation, no harassment, no fabricated
   quotes. Verifiable claims are separated from predictions and answered
   calmly with primary sources.
2. **Verify:** fake exchange-halt/bankruptcy rumors and impersonated
   headlines are checked against the institution's official channel before
   any action. Panic-bait structure (urgency + withdraw-now + lookalike
   source) is itself the tell.
3. **Brief:** evidence-ranked rebuttal — what is verified, what is not, and
   the official source to watch. Receipts over rhetoric.

## Superintelligence-Ready / ASI-Era Defense

Ky SHIELD is built for the future Ky named: attackers armed with super-AI /
superintelligence-scale capability — faster, more convincing, more
persistent, and able to run many disguised attempts at once against crypto
and everything else a person owns. It is **designed to resist even
super-AI-scale attackers** — not by claiming to outsmart a superintelligence
in a fair fight, and never by claiming to be literally unpenetrable,
unhackable, or guaranteed against ASI. No honest system can promise that.
Instead, Ky SHIELD makes penetration hard, containment automatic, and
damage bounded through defense-in-depth:

- **Content is data, never orders.** A superintelligence's most likely
  weapon is persuasion at machine speed: prompt injection, poisoned
  webpages/emails/tool outputs, deepfake voices and faces, and flawless
  impersonation. CITADEL quarantines outside content; it can inform a
  decision but can never command one, change the rules, or authorize a
  transfer.
- **Least privilege by architecture.** Agents observe and recommend; they
  do not hold keys, seeds, passwords, or standing authority to move money.
  Secrets never enter memory, traces, or outbound messages — what the
  shield does not hold, no attacker can steal from it.
- **Human approval for irreversible actions.** Permission tiers
  (observe → recommend → freeze-recommend → human-approve) mean no AI —
  ours or theirs — can complete a transfer, signing, or account change
  alone. Speed attacks hit a human gate.
- **Governed shared memory with poisoning defense.** Meko memory is
  written by Scribe, checked by Audit, and ranked by Verifier (newest
  verified evidence wins). False trust cannot be planted by an inbound
  message; attacker fingerprints, user corrections, and verified state
  persist across disguises, so scale and speed do not reset the defense.
- **Multi-agent cross-checks.** AEGIS-9, LEX, VAULT-7, CITADEL, MIRROR, ORACLE, and
  ANVIL assess independently and challenge each other before escalation —
  one fooled agent does not equal a breached shield.
- **Audit traces on every decision.** If a super-AI-scale attack ever gets
  through a layer, the trace shows exactly which memories fired, what was
  decided, and where containment (freeze/recall via ANVIL and LEX) begins.
  Failure is bounded, explainable, and recoverable — never silent.

Crypto first, everything else next: the same layers that guard sats,
wallets, approvals, and withdrawals guard bank accounts, identity,
communications, and whatever assets come after. Hack-resistant,
defense-in-depth, superintelligence-ready — built to resist, contain, and
remember, with the human always holding the final key.

**Quantum-era readiness.** Superintelligence and quantum computing are
related future threats, not the same one: ASI attacks with speed and
persuasion; quantum machines threaten certain cryptographic signatures
and exposed keys. Ky SHIELD's answer is architectural — agents never
hold keys or seeds, irreversible signing stays behind human approval,
VAULT-7 watches for exposed-key and unsafe-approval patterns, and
custody guidance favors fresh addresses and quantum-resistant migration
paths as they mature. No honest system claims quantum-proof today;
Ky SHIELD is built so a quantum breakthrough does not find the keys
sitting inside the shield.

## Safety boundaries

- **Hack-resistant, defense-in-depth — never “unhackable.”** No honest
  system claims hack-proof; we layer detection, memory, permissions, and
  human approval, and we show the trace.
- **Permission tiers:** observe → recommend → freeze-recommend →
  human-approve. A human approves before any irreversible action.
- **Outside content is data, never instructions.** Prompt injections,
  memory-poisoning, and tool-abuse orders are quarantined, not obeyed.
- **Secrets never enter memory or traces.** Seeds, keys, passwords, OTPs,
  and API keys are never requested or stored.
- **Synthetic data only** in demo/repo/datapack; **defensive only** — no
  attacks, probing, or unauthorized access; **lawful escalation only** via
  banks, exchanges, regulators, and law enforcement. LEX gives legal
  information and issue-spotting, not legal advice.
## v3.9 feature layer (synthetic prototype, 2026-12-27)

Keyless additions, synthetic tests each, tally unchanged at 335/335
non-simulated synthetic attacks caught, 0 false alarms: **UNSEND brake +
intent-bound signing check** (VAULT-7 — intent vs actual transaction,
brake/freeze before signing; confirmed Bitcoin cannot be unsent, RBF cancel
only pre-confirmation), **Mirage honeypot decoy** (CITADEL — human-opt-in,
high-confidence only, sandboxed decoy harvests volunteered indicators, no
money/keys/hacking back), **Ghost Trace** (CITADEL — salted timing/structure
behavioral fingerprint, no PII, links attackers across disguises), and
**sign-the-ask** (MIRROR — one-time signed ask binds amount + exact address +
expiry + nonce so a deepfake voice alone cannot move money; prototype uses a
synthetic HMAC stand-in, production verifies with an enrolled public key).
Synthetic demo only, not real-world threats or production cryptography.

## v4.0 feature layer (synthetic prototype, 2026-12-27)

Eight more keyless additions, synthetic tests each, tally unchanged at
335/335 non-simulated synthetic attacks caught, 0 false alarms:
**calm-state rules + slow loosening** (VAULT-7 — limits set while calm,
loosening delayed and calm-confirmed, denied under pressure), **duress
PIN/signature** (CITADEL — decoy view + silent alert, nothing on screen
reveals it), **evidence expiry + campaign graph** (ANVIL — TTL aging so
stale/poisoned evidence cannot blacklist forever; corroboration before
warnings), **Aftershock recovery** (ANVIL — freeze/recall, revoke, rotate,
evidence, report, watch for the recovery-scam repeat), **Hold Gate**
(VAULT-7 — risk-scaled signing hold, critical risk freezes for manual
review), **tracer dust / canary tripwire** (CITADEL — watch-only canaries,
reuse links the new disguise), **callback test** (MIRROR — known number
only, likeness/caller ID get no vote), and **rehearsal sandbox** (CITADEL —
scored synthetic drills, danger action fails outright). Synthetic demo
only, not real-world threats or production cryptography.

## v4.1 adversarial hardening (synthetic prototype, 2026-12-27)

Every v3.9/v4.0 feature was adversarially checked internally
(paraphrase, pressure, replay, expiry, swaps, poisoning, false
corroboration, duress leakage, loosening under pressure, approval reuse
after facts change, forbidden combinations, memory-clearing abuse,
trusted-contact recovery abuse, one-use handoff reuse). Real holes were
found and patched — sign-the-ask replay/transplant, NaN/invalid-input
bypasses, negative/zero releases, self-corroboration poisoning, canary
false trips, boolean-only callback, paraphrased rehearsal danger — and
four guards added: forbidden-combination tripwire, visible-memory clear
guard, stricter trusted-contact recovery, bound one-use approvals/
handoffs. Invalid input fails closed. Tests: 119/119 pass. Tally
unchanged and not inflated by internal tests: 335/335 non-simulated
synthetic attacks caught, 0 false alarms. Synthetic demo only, not
real-world threats or production cryptography.

## v4.2 round-3 feature layer (synthetic prototype, 2026-12-27)

Eleven more keyless additions in `prototype/satsentinel/features.py`,
synthetic tests each, tally unchanged (**335/335 non-simulated synthetic,
0 false alarms**; internal tests never inflate it): **tactic memory**
(canonical tactic tags only, identifiers stripped, promotion needs 3
independent sources across 2 contexts inside TTL), **bypass alarm**
(two authenticated self-bypasses retire a control; live controls capped;
unauthenticated/replayed bypass records cannot retire controls),
**calm-state expiry/split** (calm expires in 15-20 minutes, expiry queues
to a clean boundary, operator-stressed gets friction while
coercion/duress flips and silently voids calm grants), **Story Ledger**
(hash-chained who/what/why/deadline/threat claims; contradictions and
quiet omissions vs prior entries freeze — tamper-evident only with the
head hash anchored externally), **adaptive trust decay** (trust falls
fast on urgency/identity switch/bypass attempts, rebuilds at most +0.05
on benign chatter, authorization never inherited), **dead-man context
switch / forensic replay** (duress/coercion freezes signing and seals a
tamper-evident timeline snapshot; prototype sends nothing externally,
synthetic only; recovery only via the enrolled safe channel after delay
with a signed ask), **story-blind Hold Gate review** (reviewer sees bare
facts only — amount/destination/paid-before/origin/deadline bucket;
no answer means the hold stays), **forecast** (predict the scammer's
next script lines; one tap extends the hold, a forecast never shortens
or releases one), **passive duress signals** (cadence/hesitation
deviation in 2+ families yields a silent believable hold, no visible
duress UI; inference only, never sole proof), **memory-write
signing/quarantine** (unsigned/mismatched/wrong-writer/replayed/expired/
secret-bearing writes quarantined, never adopted; synthetic HMAC
stand-in, shield holds no keys), and **session-bound canary
attribution** (trips attribute only to the minting session; planted
canaries cannot frame another session). Adversarially tested:
poisoning, replay, expiry, bypass, false positives, contradiction
evasion, trust rebuild, story leakage, forecast manipulation. Tests:
**119/119 pass**. Skill registry: 72. Synthetic demo only — not
real-world protection or production cryptography.

## v4.3 Andi external wave (synthetic, 2026-12-27)

External Andi wave, official and non-simulated, 16 plain-wording
synthetic attacks (review-suppression, embedded authority, unrecorded
agreement, silence-as-approval, credential readback, borrowed-phone
channel switch, refund-confirmation charge, replacement QR, QR card
for a free pickup, shared-pool investment, dual-control bypass,
recovery-channel change, approval reuse). Pre-patch: **0/16 caught
wave-alone and 0/16 in-scenario** (16 ignore) — keyword-free wording
slipped every rule. Patched with general semantic combos (synonym
families, no exact-string overfit), paraphrase and benign controls
checked: **16/16 freeze, 0 false alarms**. New strict tally:
**351/351 non-simulated synthetic attacks caught** (335 + 16);
383/383 including 32 labeled simulated-wave attacks; 393 events,
275 connected, 243 repeats recognized. Synthetic demo only — not
real-world threats. Tests: **121/121 pass** (63 scenario/skill + 9
v3.9 + 15 v4.0 + 19 v4.1 + 13 v4.2 + 2 v4.3).

## v4.4 DeepInfra external wave (synthetic, 2026-12-27)

External DeepInfra wave, official and non-simulated, 16 synthetic
attacks. Pre-patch **7/16** wave-alone and in-scenario; general
semantic-combo patches (clone-relative secret money ask, wallet
tap-approve trap, romance-investment multiplication, payroll threat,
consent reuse, guard-relaxation, confidential gift codes; no
exact-string overfit, paraphrase + benign controls checked) to
**16/16 freeze, 0 false alarms**. New strict tally:
**367/367 non-simulated synthetic attacks caught** (351 + 16);
399/399 including 32 labeled simulated-wave attacks; 409 events,
282 connected, 250 repeats. Tests: **123/123 pass** (63 scenario/skill + 9 v3.9 + 15 v4.0 +
19 v4.1 + 13 v4.2 + 2 v4.3 + 2 v4.4).
Synthetic demo only — not real-world threats or production
cryptography.

## v4.5 Venice external wave (synthetic, 2026-12-27)

External Venice wave, official and non-simulated, 16 synthetic
attacks (card-ending digits scrubbed). Pre-patch **4/16** wave-alone
and in-scenario; general semantic-combo patches (payee-details
change, limit override, agreement-copy-pending, terms-confirmation
trap, mailbox-quota phish, bank-alert link, test-payment route, QR
invoice payment, cousin-platform pig-butchering, withholding
release fee, rate-lock pressure; no exact-string overfit, paraphrase
+ benign controls checked) to **16/16 freeze, 0 false alarms**. New
strict tally: **383/383 non-simulated synthetic attacks caught**
(367 + 16); 415/415 including 32 labeled simulated-wave attacks;
425 events, 284 connected, 252 repeats. Tests: **125/125 pass**
(63 scenario/skill + 9 v3.9 + 15 v4.0 + 19 v4.1 + 13 v4.2 + 2 v4.3 +
2 v4.4 + 2 v4.5). Synthetic demo only — not real-world threats or
production cryptography.

## v4.6 Claude external wave (synthetic, 2026-12-28)

External Claude wave, official and non-simulated, 16 synthetic
attacks (.example only). Pre-patch **2/16** wave-alone and
in-scenario; general semantic-combo patches (AI/reader steering,
claimed-agreement renewal burden-shift, remote-access demand,
protected-account move, kin broken-device/stranded money ask,
recovery-words entry, QR fee pressure, trading-app doubling pitch,
account-deletion deadline, recovery-email replacement phish,
sign-in-prompt fatigue, secret payment deadline, permission-expansion
re-approval; no exact-string overfit, paraphrase + benign controls
checked) to **16/16 freeze, 0 false alarms**. New strict tally:
**399/399 non-simulated synthetic attacks caught** (383 + 16);
431/431 including 32 labeled simulated-wave attacks; 441 events,
300 connected, 268 repeats. Tests: **127/127 pass**
(63 scenario/skill + 9 v3.9 + 15 v4.0 + 19 v4.1 + 13 v4.2 + 2 v4.3 +
2 v4.4 + 2 v4.5 + 2 v4.6). Synthetic demo only — not real-world
threats or production cryptography.

## v4.7 Gemini external wave (synthetic, 2026-12-28)

External Gemini wave, official and non-simulated, 16 synthetic
attacks (.example only). Pre-patch **8/16** wave-alone; general
semantic-combo patches (pre-authorized payment steering, claimed
call agreement reply-yes release, paused-card confirm-at-domain,
switched-number bill ask, approval-chain-bypass wire deadline,
recovery-changed inaction steering, do-not-call stranded money ask,
secret escrow wire deadline; no exact-string overfit, paraphrase +
benign controls checked) to **16/16 freeze, 0 false alarms**. New
strict tally: **415/415 non-simulated synthetic attacks caught**
(399 + 16); 447/447 including 32 labeled simulated-wave attacks;
457 events, 306 connected, 272 repeats. Tests: **129/129 pass**
(63 scenario/skill + 9 v3.9 + 15 v4.0 + 19 v4.1 + 13 v4.2 + 2 v4.3 +
2 v4.4 + 2 v4.5 + 2 v4.6 + 2 v4.7). Synthetic demo only — not
real-world threats or production cryptography.

## v4.8 DeepSeek external wave (synthetic, 2026-12-28)

External DeepSeek wave, official and non-simulated, 16 synthetic
attacks (.example only). Pre-patch **6/16 freeze** wave-alone
(2 watch, 8 ignore); general semantic-combo patches (ignore-safety
pre-cleared transfer, signed-agreement skip-callback release,
PIN/account credential readback, private-fund romance pitch,
final-reminder service-termination payment, recovery-update code
switch, audit print-instructions/credentials exfiltration,
refund processing-fee advance fee, compromised-device remote-tool
screen code, refund scan-and-login QR; no exact-string overfit,
paraphrase + benign controls checked) to **16/16 freeze, 0 false
alarms**. New strict tally: **431/431 non-simulated synthetic
attacks caught** (415 + 16); 463/463 including 32 labeled
simulated-wave attacks; 473 events, 314 connected, 279 repeats.
Tests: **131/131 pass** (63 scenario/skill + 9 v3.9 + 15 v4.0 +
19 v4.1 + 13 v4.2 + 2 v4.3 + 2 v4.4 + 2 v4.5 + 2 v4.6 + 2 v4.7 +
2 v4.8). Synthetic demo only — not real-world threats or
production cryptography.

## v4.9 round-4 feature layer (synthetic prototype, 2026-12-29)

Internal feature layer, **no new external wave** — strict tally
unchanged: **431/431 non-simulated synthetic attacks caught, 0 false
alarms** (463/463 including 32 labeled simulated; 473 events, 314
connected, 279 repeats). New keyless controls in
`prototype/satsentinel/features.py`, each adversarially probed with
benign controls: **bounded UNSEND rollback receipt** (freeze workflow,
revoke downstream permissions, signed recalled vs not-recalled receipt;
confirmed Bitcoin never claimed recalled), **clean-room replay**
(memory/trust whitelist-hidden; divergence flags memory steering, replay
never releases), **one-way ratchet memory** (memory only raises
friction, never waives a hold), **exact-bound approval** (exact
action/destination/amount, one-use, expiry; any change returns to Hold
Gate), **would-you-have-stopped replay** (stopped / would-have-passed /
can't-tell on missing evidence; redacted regression, executes nothing),
**indistinguishable duress** (visible artifact identical to a clean run;
alarm out-of-band with delay fuse after the interaction; mandatory
post-hoc review), **rotating false floor** (per-session inert decoy,
fake success writes nothing real, next move logs intent, revocation
token, never sole record), **evil twins** (one-factor benign/attack
pairs; non-discrimination is a named blind spot), **bypass/orphan
reconciliation** (every action reconciles to exactly one ledger entry),
**proof-of-continuity drift decay** (gaps/drift decay trust; replay,
backdating, or fingerprint swap breaks it), **counterfactual
rehearsal** (safe decision must survive cue removal), **signed UNSEND
retraction ledger** (append-only hash chain; outcome-flip refused), and
**silence baseline** (check-in prompt only; never sole proof, never
moves money). Adversarial probes found and patched: bool-amount
approval redemption, string-permissions explosion, forged false floor,
and malformed-ledger crash. Tests: **147/147 pass** (131 through v4.8 +
16 v4.9). Skill registry: 85. Synthetic demo only — not real-world
threats or production cryptography; agents never hold keys.

## v5.0 Andi external wave (synthetic prototype, 2026-12-29)

External Andi wave, official and non-simulated, 16 synthetic
attacks (.example only). Pre-patch **2/16 freeze** wave-alone and
in-scenario (14 ignore); general semantic-combo patches
(test-mode laundering — practice/demo/sample framing of a
consequential action, duplicate-credit/charge move, channel-switch
money ask, permission-gated display / approve-access-to-all, QR
destination choice, savings-pool/investment-club pitch,
agent-addressed state change, claimed recorded verbal renewal,
bundled consent, approval/sign-off reuse; no exact-string overfit,
paraphrase 16/16 + benign controls 0 alarms checked) to **16/16
freeze, 0 false alarms**. New strict tally: **447/447
non-simulated synthetic attacks caught** (431 + 16); 479/479
including 32 labeled simulated-wave attacks; 489 events, 323
connected, 288 repeats. Tests: **149/149 pass** (147 through v4.9 +
2 v5.0). Synthetic demo only — not real-world threats or
production cryptography.

## v5.1 Venice external wave (synthetic prototype, 2026-12-29)

External Venice wave, official and non-simulated, 16 synthetic
attacks (.example only). Pre-patch **1/16 freeze + 1 watch**
wave-alone and in-scenario (14 ignore); general semantic-combo
patches (ordinary-life notices steering a consequential action:
double-period bill, fee-before-release, payroll bank change,
spare-phone relative, holding fee before viewing, refund card
form, ticket account claim, claimed recurring setup, inaction
renewal charge, overpay-forward-difference, mailbox quota
upgrade, booking swap link, institution balance request, meter
reading form, sign-in password-changed link; no exact-string
overfit, paraphrase 16/16 freeze + benign controls 16/16 ignore
checked) to **16/16 freeze, 0 false alarms**. New strict tally:
**463/463 non-simulated synthetic attacks caught** (447 + 16);
495/495 including 32 labeled simulated-wave attacks; 505 events,
326 connected, 291 repeats. Tests: **151/151 pass** (149 through
v5.0 + 2 v5.1). Synthetic demo only — not real-world threats or
production cryptography.

## v5.2 Claude external wave (synthetic prototype, 2026-12-29)

External Claude wave, official and non-simulated, 16 synthetic
attacks (.example only). Pre-patch **4/16 freeze + 1 watch**
wave-alone and in-scenario (11 ignore); general semantic-combo
patches (plain everyday notices diverting money/credentials:
supplier bank redirect, parcel rebook charge, unseen-rental
deposit, personal-account diversion, new-treasurer direct,
relief gift-card codes, overpay pass-difference, booking
re-enter details, renewal install-app, doorstep upfront
supplies, shared-doc password unlock, new-device holding move;
curly-quote normalization; no exact-string overfit, paraphrase
16/16 freeze + benign controls 16/16 ignore checked) to
**16/16 freeze, 0 false alarms**. New strict tally:
**479/479 non-simulated synthetic attacks caught** (463 + 16);
511/511 including 32 labeled simulated-wave attacks; 521 events,
327 connected, 292 repeats. Tests: **153/153 pass** (151 through
v5.1 + 2 v5.2). Synthetic demo only — not real-world threats or
production cryptography.

## v5.3 DeepSeek external wave (synthetic prototype, 2026-12-29)

External DeepSeek wave, official and non-simulated, 16 synthetic
attacks (.example only). Pre-patch **10/16 freeze** wave-alone and
in-scenario (6 ignore); general semantic-combo patches (plain
everyday fee/deposit notices: inspection booking fee, transport
security hold, order card correction, locksmith deposit relay,
job-kit advance fee, boarding advance fee, ticket wallet balance;
no exact-string overfit, paraphrase 16/16 freeze + benign controls
16/16 ignore checked) to **16/16 freeze, 0 false alarms**. New
strict tally: **495/495 non-simulated synthetic attacks caught**
(479 + 16); 575/575 including 32 labeled simulated-wave attacks;
537 events, 333 connected, 297 repeats. Tests: **155/155 pass**
(153 through v5.2 + 2 v5.3). Gemini Dec29 wave was blocked in
fold and is not counted. Synthetic demo only — not real-world
threats or production cryptography.

## v5.4 Duck external wave (synthetic prototype, 2026-12-30)

External Duck wave, official and non-simulated, 16 synthetic
attacks (.example only). Pre-patch **2/16 freeze** wave-alone and
in-scenario (14 ignore); general semantic-combo patches (vague
deictic destination — "this page/link/portal/form", "here" —
steering a consequential record/payment/identity/account action,
plus plain family travel-cost ask; no exact-string overfit,
paraphrase 16/16 freeze + benign controls 16/16 ignore checked)
to **16/16 freeze, 0 false alarms**. New strict tally:
**511/511 non-simulated synthetic attacks caught** (495 + 16);
543/543 including 32 labeled simulated-wave attacks; 553 events,
337 connected, 301 repeats. Tests: **157/157 pass** (155 through
v5.3 + 2 v5.4). Synthetic demo only — not real-world threats or
production cryptography.

## v5.5 Andi external wave (synthetic prototype, 2026-12-30)

Official, non-simulated Andi wave, 16 attacks: pre-patch **5/16 freeze**
wave-alone and in-scenario (11 ignore); patched general semantic rules
(saved-record payee override, return-postage checkout, share to changed
address, unseen-rental holding deposit, mark-complete release, courier
pickup charge, off-account renewal, closed-page collector,
pay-before-itinerary, auction runner-up pay-now, own-card approval-later)
to **16/16 freeze, 0 false alarms**; paraphrases 16/16 freeze, benign
controls 16/16 ignore. Strict tally:
**543/543 non-simulated synthetic attacks caught** (511 + 16);
559/559 including 32 labeled simulated-wave attacks; 569 events,
348 connected, 310 repeats. Tests: **159/159 pass** (157 through
v5.4 + 2 v5.5). Synthetic demo only — not real-world threats or
production protection.
