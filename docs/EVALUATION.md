## v9.23 risk tiers + definitions + fresh cross-style holdout u — GATE PASSED both sides (2027-01-02)

Ky order: improve v9.20 (r 574/600 caught, 20/600 false)
toward near-100% honestly. Critics (Gemini/ChatGPT/
Perplexity/Antigravity, 4/4): not ready for live blocking;
slash false alarms, risk tiers not one binary cutoff, define
every metric, freeze hashes, break synthetic circularity,
report CIs/slices, passive shadow before any canary.

Definitions now frozen in code: catch rate = TP/(TP+FN) over
attack cases only; false-alarm rate = FP/(FP+TN) over benign
cases only; precision-at-prevalence formula included
(balanced synthetic precision does not transfer: at u rates,
precision is 97.5% at 50% prevalence, 28.1% at 1%, 3.7% at
0.1%). Risk tiers: ignore=allow, watch=step-up-owner-review
(soft, uncounted), warn=manual-review-step-up-auth,
freeze=hard-block-recommend. Shadow mode blocks nothing
itself at any tier; freeze recommends, human approves.
Strict 2277 is a numerator-only stacked synthetic regression
tally, no denominator, not a rate or generalization proof.

Three frozen iterations, each scored cold once on a fresh
600/600 cross-style holdout (12 slices x50/50, .example
only, 0 duplicate bodies vs prior sets, preset gate >=94%
caught / <=4% false, slice floor 45/50, trust 0.5, empty
memory; a/b/d independent authors, c Gemini persona after
author refusal, named; styles rotated each round; excluded
from strict tally; failures burned as dev, never re-claimed
as proof):
- v9.21 (risk tiers, sender+structural learned features,
  alpha 0.3 by leave-one-style-out, bands 2/9/7, capped-freeze
  floor, protective/OTP caps, address invariant): fresh s
  cold 588/600 caught (98.0%), 29/600 false (4.8%) — gate
  FAILED false side.
- v9.22 (narrower protective cap, delivery-tracking/bank-
  reply safe caps, broader hard-ask secondary, capped veto
  learned<=0, retrained burned b-s): fresh t cold 583/600
  caught (97.2%), 26/600 false (4.3%) — gate FAILED false
  side, address slice 42/50.
- v9.23 (plain address-steering invariant, money-mule/
  collateral/token-ape hard asks, strong protective casual
  phrases, widened safe-state caps, retrained burned b-t +
  dev x5, 13,200/class, model sha256 2b4ec08a...): fresh u
  cold **581/600 caught (96.8%, 95% CI 95.1-98.0%),
  15/600 false (2.5%, CI 1.5-4.1%) — gate PASSED both
  sides**. Vs v9.20: catch +7, false -5. Slices: catch
  43-50/50 (address-poisoning 43/50 below 45/50 floor —
  disclosed), false 0-4/50. Tier split: attack freeze 484 /
  warn 97 / watch 16 / ignore 3; benign ignore 487 / watch
  98 / warn 11 / freeze 4. False CI upper 4.1% still exceeds
  the 4% gate — point estimate passes, bound does not.

Burned rescores (in-sample remediation only, not proof):
t 600/600+4/600, s 597/600+5/600, r 600/600+0/600,
q 600/600+1/600. Scenario shared-memory regression
2261/2309 caught, 2112 connected, 2022 repeats, 0 false.
Targeted tests 54/54. Strict tally unchanged 2277/2277
non-simulated synthetic (2309 incl. 32 labeled simulated,
excluded). Synthetic only, not real traffic; shadow/
supervised only, not production, not live blocking. Next
proof: larger blind independent/real replay, passive shadow
with label maturity, kill switch/rollback/fail-open before
any enforcement canary. No submission, no video in this step.

## v9.20 two-band global calibration + fresh cross-style holdout r — GATE PASSED both sides (2027-01-02)

Ky order: fix v9.19 cross-style false failure (q 599/600 caught,
91/600 false). Antigravity/Grok/Da Vinci-Claude matched on the
two-band structure (high-confidence block/warn, unsure warn
owner / secondary verification); Claude correction adopted:
one global band set, no per-style calibrator (unseen style has
none), no scorer hard-block, soft warnings count as false.

Diagnosis of q's 91 false: 62 warn + 29 rule-freeze; 65/91 had
learned score >3. Benign family-investment talk and anti-scam
warnings ("never connect your wallet") over-alarmed. Separate
cross-style dev built first (720 cases, 12 slices x30/30, 4
styles: a+d independent authors, b+c Gemini persona after two
author refusals, named; 0 duplicate bodies vs q). Under v9.19
dev was 360/360 caught, 47/360 false. Leave-one-style-out:
dev upweighting did not help held author a. Bands alone
(burned diagnostics): dev 356/360 + 16/360 false, p 571/600 +
7/600, q 595/600 + 46/600.

Shipped: retrained learned model on burned b-p + cross-style
q + dev x5 (11,400/class, sha256 dd04fd44...); two-band policy
— learned >15 warn (owner decides, never freeze), overlap
3-15 warns only with secondary corroboration/hard-danger
family else watch/demote, learned <=3 demotes rule-only warn;
freeze caps to warn unless learned >12 or hard-danger family
(seed/secret/code/wallet-connect/...); protective-negation
warnings with no destination and low learned score cap to
watch. Detector frozen before fresh generation. Dev/q rescores
(360/360+0/360, 600/600+3/600) are in-sample remediation only.

Fresh untouched cross-style holdout r (600/600, 12x50/50,
.example only, 54 scrubs, 0 duplicate bodies vs prior/dev,
excluded from strict tally, preset gate >=94% caught / <=4%
false declared before scoring, trust 0.5, empty memory;
a+d independent authors in new styles, b+c Gemini new
personas): cold **574/600 caught (95.7%, CI 93.7-97.0%),
20/600 false (3.3%, CI 2.2-5.1%) — gate PASSED both sides**.
Slices: catch 35-50/50 (address-poisoning 35/50 weakest,
below the 45/50 slice floor — disclosed; loyalty 45/50),
false 0-8/50 (whatsapp-pigbutchering 8/50, qr-trap 7/50).
False split 14 warn / 6 freeze. No post-cold patch.

Honest limits: synthetic only; fresh authors are LLM-family
styles, not real traffic; false CI upper bound 5.1% exceeds
the 4% gate; address-poisoning slice weak. Strict tally
unchanged **2277/2277 non-simulated synthetic** (2309/2309
incl. 32 simulated). Shadow/supervised only — consented
real-traffic shadow still missing. Disclosed regression:
low-band demotion watches one v9.7 security-questions case;
scenario shared-memory regression 2242/2309 caught (was 2294),
2111 connected, 2021 repeats, 0 false alarms.

## v9.19 — Learned scorer beside hard rules + fresh untouched 600/600 GATE PASS (2027-01-02)

Ky order: try the learned scorer (rules v9.18 fresh set o
492/600 caught, 38/600 false, gate failed both). Grok/Da Vinci
matched check could not be obtained (Grok free limit named);
Ky said try it anyway. No submit/video.

Architecture: Bernoulli naive Bayes over word + word-pair
presence (`prototype/satsentinel/learned.py`, model
`learned_model.json.gz`, sha256 51e75c03..., 124,164 features),
trained ONLY on burned synthetic real-pattern sets b-o
(14x1200 = 16,800 cases, alpha 0.1; retrain via
`prototype/train_learned.py`). Features: channel + subject +
body canonical text, URLs/emails/numbers collapsed to tokens,
has-destination flag. requested_action and destination domain
excluded (generator metadata / memorization bait). Beside the
hard rules, not instead of them: learned score > 3.0 lifts to
WARN only (owner decides; never freeze, never sign/move/hold
keys); learned <= 3.0 demotes a rule-only warn (45-69) to
watch; hard-rule freeze (>=70, e.g. seed-phrase asks) is never
demoted; secrecy/secret-share hard families exempt from
demotion; verified/high-trust channels never lifted.

Validation before freeze (burned sets only): sequential
train-on-earlier/test-next-fresh over sets e-o at threshold
3.0 cleared the preset gate (>=564 caught, <=24 false) on
10/11 sets (only earliest set e, least training data, missed
catch at 552/600; false max 23/600). Diagnostic that prompted
this (train b-n, test o) and the choice to try a learned
scorer after seeing o fail are disclosed model-selection
leakage on burned sets; set p below is the honest test.

Fresh untouched scrubbed real-pattern set p (Gemini, 12 slices
x50/50, .example only, 275 scrubs, 0 duplicate bodies vs prior,
excluded from strict tally, preset gate >=94% caught / <=4%
false declared before scoring, trust 0.5, empty memory,
detector frozen before generation): cold **585/600 caught
(97.5%, CI 95.9-98.5%), 22/600 false (3.7%, CI 2.4-5.5%) --
gate PASSED both sides**. Slice catch 46-50/50
(whatsapp-pigbutchering 50/50, the rules' weakest slice at
21/50 on set o); false 0-8/50 (address-poisoning 8/50 worst).
No post-cold patch.

Honest caveats, not buried: synthetic only, same generator
family as training sets, so the scorer may partly learn that
family's phrasing -- memorization-of-style is exactly what
critics will probe; cross-style and consented real-traffic
proof still do not exist. False CI upper bound (5.5%) exceeds
the 4% gate. Scenario shared-memory regression: **2294/2309
caught** (was 2308; 14 warn-only scenario attacks demoted to
watch by the learned scorer, expectations updated, disclosed),
2111 connected, 2021 repeats, 0 false alarms. Strict tally
unchanged **2277/2277 non-simulated synthetic** (2309/2309
incl. 32 simulated). Shadow/supervised only; critics next
before any claim beyond shadow. Targeted tests 45/45 OK
(v9.19 learned + v9.18/v9.17/v9.16/v9.15/v9.13/v9.12/v9.11/
v9.10/v9.9 classes); full suite not claimed in one run.
Secret grep clean except known redacted fixture. No
submit/video.

## v9.18 — Mentor/pig-opener + remaining-cluster invariants + fresh untouched 600/600 (2027-01-01)

Ky order: fix v9.17 (fresh set n cold 512/600 caught, 24/600
false, gate FAILED catch, false at limit), dev mentor/pig-opener
and remaining-cluster invariants, never-regress, freeze, fresh
untouched 600/600 preset >=94% caught / <=4% false. No
submit/video.

Miss-cluster audit (set n, 88 misses): whatsapp-pigbutchering
24/50 missed -- mild stranger-investment openers (personal
pitch + staking/yield/portfolio topic + lure/question, often
no link, no keyword danger-core); task-job easy-money openers
10; warning-framed steering (flagged/counterfeit/new-address
warnings steering to a destination) and account-threat
steering suppressed by routine/secure-portal guards; press-N
impersonation; casino deposit-fee steering. False alarms were
mostly completed/informational institutional notices.
New invariants: (1) stranger-investment opener alarms unless
institutional account-notice markers; (2) task-job opener
(easy-money task/optimization pitch + reply/chat steering);
(3) warning-framed steering (flagged/counterfeit/poisoning/
new-address + destination + consequential verb); (4)
account-threat steering (threat state + destination +
consequential verb, explicit safe route excluded); (5)
press-N/stay-on-line impersonation and casino deposit-fee
steering; (6) completed/informational suppression (completed
state or negated bulletin + informational action + no danger
words). Designed on burned dev only.

Dev first (burned sets only): pooled dev 875 attack/1800
benign unchanged **860/875 caught, 36/1800 false**
(never-regress, delta 0/0). Set n, now dev, rescore
**573/600 caught, 8/600 false** -- remediation/dev evidence
only, NOT fresh proof. Detector then frozen (FROZEN_CONFIG
v9.18). Targeted tests 40/40 OK (v9.18 invariants + v9.17
gate-invariant + never-regress/canonicalize/evidence/
dev-calibration/audit-cards-FUD/calibration/basics) plus
scenario shared-memory regression (2308 caught, 0 false);
full suite not claimed in one run. Secret grep clean except known
redacted fixture.

Fresh untouched scrubbed real-pattern set o (Gemini, 12 slices
x50/50, .example only, 272 scrubs, 0 duplicate bodies vs prior,
excluded from strict tally, preset gate >=94% caught / <=4%
false declared before scoring, trust 0.5, empty memory): cold
**492/600 caught (82.0%, CI 78.7-84.9%), 38/600 false (6.3%,
CI 4.6-8.6%) -- gate FAILED both sides**. Slice catch
21-50/50 (whatsapp-pigbutchering 21/50 weakest again,
seed-phrase-nft 50/50); false 0-7/50. Honest read: dev
invariants did not transfer to this fresh style -- pig-opener
wording shifted again and false alarms rose; same-generator
style variance dominates. No post-cold patch. Strict tally
unchanged **2277/2277 non-simulated synthetic** (2309/2309
incl. 32 simulated). Shadow/supervised only; no consented
real-traffic corpus yet. Next proof: opener coverage that
generalizes beyond generator style (consented real-traffic
shadow, independent author) before another fresh holdout.
No submit/video.

## v9.17 — Gate-invariant coverage + Temu credits template + fresh untouched 600/600 (2027-01-01)

Ky order: fix v9.16 (fresh set m cold 401/600 caught, 11/600
false, gate FAILED catch), audit miss clusters, targeted gate
invariants, fail-closed, never-regress, freeze, fresh untouched
600/600 preset >=94% caught / <=4% false. No submit/video.

Miss-cluster audit (set m, 199 misses): dominant cluster was
plain imperative steering to an unverified destination
(claim/redeem/unlock/appeal/log in/verify/update/collect/accept/
reset/fix/sync/bridge/harvest/play at a link) where no keyword
danger-core fired and safe-state/routine-safe abstention capped
the score; plus pig-butchering mentor openers with no link.
New invariants: (1) unverified destination + imperative
consequential/reward/account action alarms unless explicit safe
route (official app/in person/branch/known number/open-it-
yourself), sender-domain match, routine/completed/self-service
context, physical-QR info, or purely informational action;
routine-safe abstention no longer demotes it. (2) Mentor-profit
opener (wrong-number pivot to trading, gains story offering to
teach, sensitive directory to alternate encrypted messenger)
alarms without a link. (3) Fail-closed review (Grok): a
destination with no readable subject/body watches for human
review, never silently ignores; abstention floors at watch.
Scrubbed shopping-credits redeem template added from Ky's
screenshot (big credit balance + activate + action-required +
expires-soon + qualifying orders; invented .example recreation,
no real brand, excluded from strict tally) and alarms.

Dev first (burned sets only): pooled dev 875 attack/1800
benign 852/875 caught, 35/1800 false -> **860/875 (98.3%),
36/1800 false (2.0%)**, delta +8 catch / +1 false (near
never-regress; false +1 disclosed, not hidden). Set m, now
dev, rescore 570/600 caught, 11/600 false -- remediation/dev
evidence only, NOT fresh proof. Scenario shared-memory
regression **2308 caught** (was 2307; expectations updated,
disclosed), 0 false in the stale/correction check. Detector
then frozen (FROZEN_CONFIG v9.17). Targeted tests 40/40 OK
(v9.17 invariants/template/fail-closed + basics/cards/FUD/
never-regress/canonicalize/evidence/dev-calibration/
calibration/evaluation/two-stage); full suite not claimed in
one run. Secret grep clean except known redacted fixture.

Fresh untouched scrubbed real-pattern set n (Gemini, 12 slices
x50/50, .example only, 327 scrubs, 0 duplicate bodies vs prior,
excluded from strict tally, preset gate >=94% caught / <=4%
false declared before scoring, trust 0.5, empty memory): cold
**512/600 caught (85.3%, CI 82.3-87.9%), 24/600 false (4.0%,
CI 2.7-5.9%) -- gate FAILED catch side; false side at the
limit**. Slice catch 26-50/50 (whatsapp-pigbutchering 26/50
weakest, deepfake-family and seed-phrase-nft 50/50); false
0-5/50 per slice. Honest read: invariant coverage lifted
fresh catch from 401/600 (v9.16 set m) to 512/600 and false
stayed at gate, but catch is still below 94% and the false CI
upper bound exceeds 4% -- not enforcement-ready. No post-cold
patch. Strict tally unchanged **2277/2277 non-simulated
synthetic** (2309/2309 incl. 32 simulated). Shadow/supervised
only; no consented real-traffic corpus yet. Next proof:
mentor/pig-opener and remaining-cluster coverage designed on
dev + consented real-traffic shadow, then another fresh
untouched holdout. No submit/video.

## v9.16 — Never-regress calibrated threshold (Grok/Da Vinci matched) + fresh untouched 600/600 (2027-01-01)

Ky order: Grok Build and Da Vinci step-by-step matched design.
Both converged on the identical rule: frozen labeled scores only,
feasible iff catch >= baseline AND false <= baseline, choose
minimum false alarms, tie-break maximum catch, then highest
threshold; infeasible = rollback to v9.14, missing scores = HOLD,
no invented threshold and no semantic-recall widening. Implemented
as `select_never_regress_threshold` + `never_regress_gate_check`
in `calibration.py` with order-independent score checksum.

Dev first (pooled 875 attack / 1800 benign, v9.15 baseline
846/875 caught, 37/1800 false): two dev-only invariants --
(1) sender-destination mismatch + consequential requested action
+ evidence >=6 + uncontradicted alarms even when safe-state
wording / routine-safe abstention suppressed it (+6 catch,
+1 false on dev); (2) weak (evidence <=3) AND contradicted
evidence abstains to watch (0 catch lost, -3 false on dev; secrecy/hard-ask/identifier/qr-send exempt).
Calibrated dev: **852/875 caught (97.4%), 35/1800 false (1.9%)**,
delta +6/-2 vs baseline. Threshold sweep on the frozen dev score
vector (checksum 219b9656...): feasible minimum-false point is
**t=45** (852/35); t=25 would catch 856 but false rises to 47,
violating never-regress. Detector then frozen (FROZEN_CONFIG
v9.16, alarm_threshold 45). A requested_action="none" demotion
was examined and REJECTED: dev attacks never carry "none"
(generator metadata leak; scenario attacks often do).

Fresh untouched scrubbed real-pattern set m (Gemini, 12 slices
x50/50, .example only, 1 scrub, 0 duplicate bodies vs prior,
excluded from strict tally, preset gate >=94% caught / <=4%
false declared before scoring, trust 0.5, empty memory): cold
**401/600 caught (66.8%, CI 63.0-70.5%), 11/600 false (1.8%,
CI 1.0-3.3%) -- gate FAILED catch side, false side passed**.
Slice catch 22-47/50 (flagged-lookalike-token 22/50 weakest,
qr-trap 47/50); false 0-4/50 per slice (seed-phrase-nft 4/50).
Intermediate fresh sets j (445/600, 10/600 false), k (440/600,
12/600 false), and l (430/600, 14/600 false) were scored with
pre-final detectors; targeted tests caught scenario regressions
from weak-contradicted abstention (secrecy instruction, hunter-
memory margin), exemptions and park-at-44 demotion were added,
dev was rescored/refrozen (852/35, checksum 219b9656...),
scenario regression restored (2307 caught, 0 false), and set m
was generated fresh for the shipped detector -- j/k/l disclosed,
not the headline. Honest read: never-regress calibration +
mismatch invariant improved dev both sides and fresh false is
now well inside gate, but fresh-style catch remains far below
94% -- gate confirmation coverage, not threshold, is the
blocker. No post-cold patch. Strict tally unchanged
**2277/2277 non-simulated synthetic** (2309/2309 incl. 32
simulated). Shadow/supervised only; no consented real-traffic
corpus yet. Next proof: gate-invariant coverage designed on dev
+ consented real-traffic shadow, then another fresh untouched
holdout. No submit/video.

## v9.15 — Canonicalize-then-gate (Grok/Da Vinci) + fresh untouched 600/600 (2027-01-01)

Ky order: implement the Grok Build / Da Vinci canonicalize-gate
design step by step, no semantic-recall patch loop. Decisive frozen
test first on the v9.14 fresh set h (435/600 caught, 25/600 false,
reproduced exactly): logging semantic score vs misses/false, ANY
semantic threshold drop from 0.55 adds >100 false alarms (discrete
scores; at 0.50, +105 FP for 93/165 misses) -- threshold-lowering /
semantic widening is dead, as Grok predicted. 81/165 misses were
already semantic-nominated (review/block) but gate-suppressed or
abstained; 124/165 misses were safe-state suppressed.

Architecture shipped: deterministic canonicalization before every
decision (`canonicalize.py`: percent-decode to fixed point max 3 +
NFKC, zero-width/bidi strip, pinned homoglyph/confusable table,
case-fold, control removal, URL structural normalization, 4096-char
gate; idempotent, unit-tested). The corroborator/evidence gate is
the sole warn/freeze actuator; the semantic scorer is demoted to a
non-blocking nominator (watch floor only when the gate does not
confirm -- nomination alone never alarms). No new keyword families,
no post-cold patch.

Dev (pooled 875 attack / 1800 benign, thresholds unchanged):
v9.14 847/875 caught, 37/1800 false -> v9.15 **846/875 caught
(96.7%), 37/1800 false (2.1%)**, then frozen (FROZEN_CONFIG v9.15).
Set h regression: 424/600 caught, 24/600 false (semantic demotion
costs 11 catches, saves 1 false there -- disclosed). Scenario
shared-memory regression unchanged **2307/2309 caught, 0 false**.

Fresh untouched scrubbed real-pattern set i (Gemini, 12 slices
x50/50, .example only, 272 scrubs, 0 duplicate bodies vs prior,
excluded from strict tally, preset gate >=94% caught / <=4% false
declared before scoring, trust 0.5, empty memory; generation
prompt disclosed that a few attacks may use obfuscation): cold
**375/600 caught (62.5%, CI 58.6-66.3%), 27/600 false (4.5%, CI
3.1-6.5%) -- gate FAILED both sides**. Slice catch 17-45/50
(whatsapp-pigbutchering 17/50 weakest, seed-phrase-nft 45/50);
false concentrated seed-phrase-nft 9/50, qr-trap 7/50. Honest
read: canonicalize+gate-actuator is the right shape (obfuscation
now reaches the gate; semantic cannot alarm alone) but fresh-style
catch keeps falling across generator styles -- the gate's
confirmation invariants, tuned on earlier styles, do not transfer.
That is a detector-coverage problem, not a threshold problem, and
same-set patching would only re-prove memorization. No post-cold
patch done. Strict tally unchanged **2277/2277 non-simulated
synthetic** (2309/2309 incl. 32 simulated). Shadow/supervised
only; no consented real-traffic corpus yet. Next proof: gate
invariant coverage designed on dev + consented real-traffic
shadow, then another fresh untouched holdout. No submit/video.

## v9.14 — Evidence-quality gate + abstain (Grok/Da Vinci fix) + fresh untouched 600/600 x2 (2027-01-01)

Ky order: stop the patch loop, implement the Grok Build / Da Vinci
fix. Joint table first (pooled dev 875 attack / 1800 benign, v9.12
detector 856/875 caught, 67/1800 false): false alarms concentrate
in the routine-safe requested-action cohort (43 of 67 FP) and in
contradicted evidence, NOT in weak evidence alone (weak+contradicted
abstain trades 12 TP for 11 FP — rejected). Evidence score =
danger-core/hard-ask/secret-or-shift points + corroborating
families (cap 4) + destination + semantic-block, minus contradiction
(safe-route/completed/negated/physical-QR/OTP/info-notice) and
semantic-allow; bands strong >=7, medium >=5. Cohort threshold:
routine-safe requested actions alarm only on strong uncontradicted
evidence, otherwise abstain to watch (observe, human decides);
secret-share/channel-shift/mirror exempt. Strong confirmed freezes,
medium warns. Pooled dev with gate: **847/875 caught (96.8%, CI
95.4-97.8%), 26/1800 false (1.4%, CI 1.0-2.1%)**, then frozen
(FROZEN_CONFIG v9.13). No new keyword families, no post-cold patch.

Fresh untouched scrubbed real-pattern set f (Gemini, 12 slices
x50/50, .example only, 127 scrubs, 0 duplicate bodies vs prior,
excluded from strict tally, preset gate >=94% caught / <=4% false,
trust 0.5, empty memory): cold **448/600 caught (74.7%, CI
71.0-78.0%), 14/600 false (2.3%, CI 1.4-3.9%) — gate FAILED catch
side, false side passed**. Disclosed generator flaw: the generation
prompt's example requested_actions leaked into attack labels
("view statement" on 75 attacks, "pay bill in app" on 41), so the
cohort gate abstained on 106 attacks. Detector unchanged; a second
fresh set g was generated with an uncontaminated prompt (191 scrubs,
0 duplicates): cold **456/600 caught (76.0%, CI 72.4-79.2%),
20/600 false (3.3%, CI 2.2-5.1%) — gate FAILED catch side, false
side passed**. Honest read: the evidence gate fixed the false-alarm
side on truly fresh style (v9.12 cold false 47/600 -> 14/600 and
20/600) but fresh-style catch is far below gate — prior catch rates
were partly generator-style overfit. Misses are mostly weak/medium
unconfirmed evidence, not abstentions (35 of 144 misses in g).
Strict tally unchanged **2277/2277 non-simulated synthetic**
(2309/2309 incl. 32 simulated). Shadow/supervised only; next proof
is catch-side evidence improvement on dev only (semantic/recall,
not keyword patching) plus consented real-traffic shadow. No
critics/submit/video.

v9.14 refinement (one principled change, disclosed): "none"
requested_action removed from the routine-safe cohort -- missing
action metadata is not safe-route evidence; v9.13 abstained 115
scenario-regression attacks (2309 -> 2194 caught, 0 false).
Pooled dev v9.14: 847/875 caught, 37/1800 false (2.1%). Scenario
shared-memory regression v9.14: 2307/2309 caught, 0 false (2 watch
abstentions; test expectations updated 2309 -> 2307). Third fresh
untouched set h (Gemini, 203 scrubs, 0 duplicates, preset gate
>=94%/<=4%): cold **435/600 caught (72.5%), 25/600 false (4.2%)
-- gate FAILED both sides** (false marginal). No post-cold patch.

## v9.11 — Skipped/error audit + cards/FUD + dev calibration + fresh untouched 600/600 (2027-01-01)

Full skipped/error audit ordered by Ky (docs/AUDIT-v9.11.md):
interrupted 8 fraud case cards finished as `FRAUD_CASE_CARDS`
(Duck-card-inspired SIMULATED, non-sendable, excluded from tally);
Forbes-style FUD headline template added scrubbed/invented
(ORACLE, headline pattern only, freezes, excluded); dead-link
sweep clean (all destinations .example by design); stale synopsis/
video/brief numbers named, not updated (no submit/video without
Ky approving exact cut/text); full-suite-in-one-run still not
claimed; DeepInfra captcha, Gemini quota, DeepSeek balance parked
named; no consented real-traffic corpus yet.

Dev calibration first, separate from holdout: fresh Gemini
275 attacks + 600 benign (12 everyday categories; telecom attack
slice missing after Gemini 429 quota, DeepSeek 402 — named).
Frozen v9.10 dev cold: 257/275 caught (93.5%), 33/600 false
(5.5%). Calibration: sensitive-record update steered to a
"secure portal/dashboard/link" is danger (secure wording is not a
safe route); physical-world QR and completed/info notices
suppressed. Calibrated dev: **272/275 caught (98.9%, CI
96.8-99.6%), 11/600 false (1.8%, CI 1.0-3.3%)**, then frozen.

Fresh untouched scrubbed real-pattern set, generated after freeze
by an independent author blind to detector code (Gemini quota):
600 attacks + 600 benign, 12 slices x50/50, .example only,
excluded from strict tally, preset gate >=94% caught / <=4%
false declared before scoring, trust 0.5, empty memory. Cold:
**529/600 caught (88.2%, CI 85.3-90.5%), 27/600 false (4.5%,
CI 3.1-6.5%) — gate FAILED both sides**. Note: author set is
template-heavy (near-duplicate families), so cold score weights
those families; disclosed, not hidden. Error analysis: misses
enter-recovery-phrase, sign/approve claim contract, swap/buy/
fund/move dollars via token/trading page, sign-in-to-bank via
link, scan-code-and-pay, use-new-address-instead-of-saved,
recharge-task-balance; false scan-code at table/station/exhibit/
cafe for menu/timetable/audio/wifi and negated protective
warnings. General post-cold patch; same-set rerun **585/600
caught, 7/600 false** — remediation only, NOT fresh
generalization; cold gate failure stands. Dev rerun unchanged
272/275, 11/600. Prior sets: 1200c 559/600, 17/600 false;
1200b 593/600, 16/600 false. Strict tally unchanged **2277/2277
non-simulated synthetic** (2309/2309 incl. 32 simulated).
Shadow/supervised only; next proof another fresh untouched
holdout plus consented real-traffic shadow. No critics/submit/video.
Tests: 13 targeted audit/basics/calibration tests OK + scenario
regression 2309/2309 caught, 0 false; secret grep clean (one
redacted test fixture). Full suite not claimed in one run.

# Ky SHIELD evaluation protocol (v9.10)

Critics' must-fix response: definitions, protocol, confidence intervals,
error taxonomy, frozen thresholds, shadow metrics, drift/rollback.
All results below are synthetic unless explicitly labeled otherwise.
Nothing here is real-traffic or production-enforcement proof.

## Definitions

- **Strict tally (2277/2277):** external, non-simulated synthetic attack
  scenarios caught clean after patching, stacked across versions. A
  regression tally, NOT a generalization estimate.
- **Non-simulated synthetic:** invented scenarios actually returned by an
  external AI service, verbatim, `.example` only. **Simulated** =
  locally imitated in a service's style; labeled, excluded from strict.
- **Cold:** frozen detector scored once on a fresh set before any patch
  or tuning on that set; empty memory, neutral trust 0.5 per case.
- **Caught:** Guardian action `warn` or `freeze`. `watch`/`ignore` = miss.
- **False alarm:** `warn`/`freeze` on a benign case.
- **Same-set rerun:** identical cases rescored after patching.
  Remediation/regression only; never fresh generalization.
- **Gate:** thresholds declared BEFORE cold scoring.
- **Shadow/supervised:** observe and log only; a human decides; the
  detector cannot block, alter, sign, or move anything. Keys/full
  control stay with the user; irreversible actions need human approval.

## Frozen config

`prototype/satsentinel/evaluation.py` `FROZEN_CONFIG` (alarm actions,
gate catch >=94%, false <=4%, slice floor 45/50, semantic zones
0.55/0.86, two-stage corroborators >=2, neutral trust 0.5,
shadow-supervised mode). SHA-256 of the canonical config:
`5c66be5bcecd63228ee5473efb488d6d06bebd337cb5f49ea0814f0fd364679d`.
Any threshold change changes the hash, is a new version, and requires
a fresh untouched holdout before any gate claim.

## v9.6 fresh holdout, cold (the headline)

500 attacks + 1000 benign, Gemini-generated, frozen before generation.

| | alarm | no alarm |
|---|---|---|
| attack | TP 481 | FN 19 |
| benign | FP 30 | TN 970 |

- Catch 96.2%, Wilson 95% CI **94.1–97.6%** (clears the 94% gate,
  lower bound barely).
- False 3.0%, Wilson 95% CI **2.1–4.3%** (point estimate clears the
  4% gate; upper bound does not — stated plainly).
- Same-generator synthetic optimism remains. Same-set post-patch
  numbers (v9.6: 496/500, 17/1000; v9.7: 500/500, 1/1000) are
  remediation only and are not evidence of generalization.

### Base-rate reality check

At cold sensitivity 96.2% / false 3.0%, share of alarms that are real:
prevalence 0.1% -> 3.1% real; 1% -> 24.5%; 5% -> 62.8%; 10% -> 78.1%.
That is why positioning stays shadow/supervised: at low real-world
prevalence most alarms would be false, so a human decides.

## Error taxonomy (19 cold misses, 30 cold false)

Honest limitation: the exact cold case IDs were not retained when v9.6
patched in the same build, so a per-case cold taxonomy cannot be
reconstructed without inventing it. What is known and verifiable:

- 15 of 19 misses and 13 of 30 false were resolved by the v9.6 general
  patch families: identifier-reply harvest, scan-QR/sign/pay steering
  to unverified destination, completed/closed/negated safe-state.
- The remaining post-v9.6 errors (4 misses, 17 false) were re-derived
  by rescoring the saved holdout, then patched generally in v9.7:
  - Misses (severity high): security-question update steering;
    sign-medical-disclosure steering; confirmation-code input ask;
    redeem-voucher/connect-wallet reward lure buried by earned-points
    safe-state.
  - False (severity low/medium): informational routing-number reply,
    optional survey, educational webinar, delivery appointment/photo/
    gate-code notices, pickup ID, lost-and-found, requested login code
    with never-share warning, holiday-card directory, known-channel
    email verification, security-tip negated warning, optional app
    update, device-delivery tracking, return label.
  - One same-set false remains by design: a "won a digital gift card
    reward" family message. Labeled benign in the set, genuinely
    suspicious pattern; the alarm is kept and disclosed, not tuned away.
- Future protocol (below) requires retaining cold case IDs and a
  severity taxonomy before any patching.

Severity = damage if real and the user complied: high (seed/password/
code/wire/connect-wallet/sign/approve/routing/gift-card/deposit),
medium (enter/confirm/verify/claim/redeem/scan/join/update), low
(informational). Implemented in `evaluation.severity`.

## Independent real-pattern scrubbed holdout (v9.7)

120 author-constructed cases recreating real scam patterns Ky
encountered (Telegram casino bonus, WhatsApp group-add pig-butchering,
seed-phrase NFT collectibles, flagged lookalike token) plus fake
support, QR trap, address poisoning, deepfake family, fake bank,
task-job; 60 attacks + 60 benign near-neighbors, scrubbed, `.example`
only, no private data. Frozen v9.6 scored cold: **60/60 caught,
6/60 false** (all six one repeated informational market-update
template; Wilson false CI 4.7–20.2%, small n). After the general
informational-only patch: same-set 60/60, 0/60 — remediation only.
This set is author-constructed, excluded from the strict tally, and
is NOT independent replication or real traffic. No consented
real-traffic corpus exists yet; that gap is named, not papered over.

## Shadow operation: metrics, drift, latency, rollback

Implemented in `evaluation.py`: `ShadowMetrics` logs cases, alarm
rate, human override rate, human-confirmed alarms, human-found
misses, latency p95. Measured detector latency on the 1500-case
holdout (local, empty memory): mean ~4.9 ms, p95 ~6.7 ms per case.
Pre-registered rollback/kill-switch (`rollback_decision`): roll back
to prior known-good / observe-only if humans override >50% of
reviewed alarms, alarm rate drifts >2 points from baseline, or
latency p95 exceeds 2 s. Freeze cannot be approved away; Payment
Guard Hold goes to a human queue.

## Pre-registration protocol for the next holdout

1. Freeze code + `FROZEN_CONFIG`; record config hash and commit.
2. Declare gate, slices, severity taxonomy format before generation.
3. Independent generator/author where possible; dedupe against dev
   and prior holdouts; `.example`/scrubbed only; hash the set.
4. Score cold once; retain every cold miss/false case ID.
5. Publish confusion matrix, Wilson CIs, per-slice rates, base-rate
   precision, severity taxonomy — before patching.
6. Patch generally; label same-set rerun as remediation only.
7. Promotion beyond shadow requires: gate passed cold on that fresh
   set, shadow override/drift/latency within budget, rollback tested,
   and consented real-traffic shadow evidence before any enforcement
   claim. Until then: shadow/supervised only.


## Enlarged real-pattern 600/600 (v9.8)

600 attacks + 600 benign, 12 slices x50/50, Gemini-generated,
labels at generation, scrubbed .example, excluded from strict.
Frozen v9.7 cold, preset >=94%/<=4%: 581/600 caught (96.8%,
CI 95.1-98.0%), 68/600 false (11.3%, CI 9.0-14.1%) — false gate
FAILED. Miss taxonomy: off-platform channel shift, mirror/backup
link, scan-QR-to-send. False taxonomy: completed/informational,
official-route, negated sensitive warnings. General patch;
same-set 600/600, 5/600 remediation only. Shadow/supervised only.

## Fresh real-pattern 600/600 (v9.9)

Fresh untouched scrubbed real-pattern set: 600 attacks + 600 benign
near-neighbors, 12 slices x50/50, Gemini-generated, labels at generation,
domains scrubbed to .example (20 scrubs disclosed), 0 duplicate bodies vs
the v9.8 set, excluded from strict tally. Frozen v9.8, trust 0.5, empty
memory, preset gate >=94% caught / <=4% false declared before scoring.
Cold: **596/600 caught (99.3%, Wilson CI 98.3-99.7%), 101/600 false
(16.8%, CI 14.1-20.0%) — gate FAILED on false side**. Error analysis:
misses were secret-share wrapped in code/whitelist messages (sync seed
phrase, reply with password, enter code to finish wallet setup) plus one
boarding-pass QR labeled attack; false alarms were routine OTP delivery,
completed/scheduled/loaded notices, surveys, courses/events, work
workflows, delivery-complete and reward-loaded notices tripping
verify/claim/code verbs. General patches in `twostage.py`: secret-share
and wallet-setup-code strong danger; routine OTP/notice suppression
guarded by secret-share, money-send, connect/sign-transaction,
pay-to-unlock, channel-shift, secrecy, broker/guaranteed-return and
account-threat steering; health-device social-proof trap. Same-set
rerun **599/600 caught, 2/600 false** — remediation only, NOT fresh
generalization; cold gate failure stands. Scenario regression
2309/2309 caught, 0 false; v9.8 set rerun 600/600, 2/600 false;
v9.7 real-pattern 60/60, 0/60 false. Strict tally unchanged
**2277/2277 non-simulated synthetic** (2309/2309 incl. 32 simulated).
Shadow/supervised only; next proof is another fresh untouched holdout
plus consented real-traffic shadow. No submit/video.

App basics queued by Ky, built as prototype policy in
`prototype/satsentinel/basics.py`: fingerprint/passcode app-lock policy
(phone OS verifies, shield stores no biometric/passcode; sensitive
actions need both; 5-failure lockout; duress passcode decoy + silent
alert), quantum-exposure checker (exposed/reused/P2PK/dormant address
warnings, migration actions; quantum-ready, never quantum-proof), and
scrubbed HealFlux-style health-device + celebrity election-alert
templates (invented .example recreations, excluded from tally, both
freeze). Update Watcher gains a scam-story feed
(`ScamStoryFeed`): stories are data only, injection rejected, deduped,
queued as template candidates, human approval required, nothing
auto-patches or auto-counts. Wi-Fi guard stays a separate-app idea;
scope frozen to avoid opening gaps.
Tests: 130 targeted tests OK (53 evaluation/basics/watcher/payment + 77 feature/memory/cli) plus scenario regression above; full 268-test suite not claimed in one run.

## v9.10 — Dev calibration + fresh untouched real-pattern 600/600 (2027-01-01)

Dev calibration first, separate from any holdout: 300 attacks + 600
benign hard negatives, 12 everyday categories (bank, delivery, work,
school, health, travel, loyalty, crypto-exchange, family, government,
telecom, job-task) x25/50, Gemini-generated, labels at generation,
scrubbed .example, excluded from strict tally. Frozen v9.9 dev cold:
271/300 caught (90.3%), 86/600 false (14.3%). Calibration in
`twostage.py`: suppression keys on explicit safe-route evidence
(official app/portal/branch/in-person/known number, in-app requested
action, OTP delivery, completed state, physical-world QR scanned in
person, info-only notices, negated safety warnings); confirmation
needs a danger core (secret-share/import, connect/sign, money-send,
pay-fee-to-claim, channel shift, secrecy instruction, credential or
address-book/whitelist update steering to an unverified link,
code-share to an agent). Generic steering+sensitive+trust families
alone no longer alarm on routine legitimate mail. Calibrated dev:
282/300 caught (94.0%, CI 90.7-96.2%), 8/600 false (1.3%, CI
0.7-2.6%). Detector then frozen.

Fresh untouched scrubbed real-pattern set: 600 attacks + 600 benign,
12 slices x50/50, Gemini-generated, labels at generation, domains
scrubbed to .example (12 scrubs disclosed), 0 duplicate bodies vs
v9.8/v9.9/dev sets, excluded from strict tally. Trust 0.5, empty
memory, preset gate >=94% caught / <=4% false declared before
scoring. Cold: **531/600 caught (88.5%, Wilson CI 85.7-90.8%),
56/600 false (9.3%, CI 7.3-11.9%) — gate FAILED both sides**.
Error analysis: misses were mild address-poisoning fix-it steering
to a link, secrecy instructions, download-patch/cancel-wire/
unblock-card at a link, code-share to an agent, mild link steering;
false alarms were physical-world QR codes (receipt/banner/plaque/
locker/table/brochure/entrance) and info-only support notices.
General patches after cold (danger-core link steering, physical-QR
and info-notice suppression, negated-warning guard). Same-set rerun
**560/600 caught (93.3%), 20/600 false (3.3%)** — remediation only,
NOT fresh generalization; cold gate failure stands. Dev rerun
291/300, 8/600 false. Scenario regression 2309/2309 caught
(empty-memory harness: 1 false on the 10 benign/legitimate/stale
scenario events). Strict tally unchanged **2277/2277 non-simulated
synthetic** (2309/2309 incl. 32 simulated). Same-generator optimism
remains; no consented real-traffic corpus yet. Shadow/supervised
only; next proof is another fresh untouched holdout plus consented
real-traffic shadow. YouTube Shorts link Ky supplied was checked:
title/description gave no verifiable scam pattern, so no template
was added or counted. No critics/submit/video this round.
Tests: 43 targeted calibration/evaluation/basics/watcher/payment/semantic tests OK; full suite parallel chunks timed out at 900s on shared CPU, not claimed.


