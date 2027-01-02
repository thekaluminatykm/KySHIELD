"""Evaluation protocol, metrics, and shadow-promotion controls (v9.23).

Definitions (critics' must-fix, plain language):
- strict tally: external, non-simulated synthetic attack scenarios caught
  clean after patching, stacked across versions. It is a regression
  tally, NOT a generalization estimate and NOT real-world traffic.
- non-simulated synthetic: invented scenarios actually returned by an
  external AI service (verbatim), .example only. Simulated = locally
  imitated in a service's style; labeled and excluded from strict.
- cold: frozen detector scored once on a fresh set before any patch
  or tuning on that set; empty memory, neutral trust 0.5 per case.
- caught: Guardian action warn or freeze. watch/ignore = missed.
- false alarm: warn/freeze on a benign case.
- same-set rerun: rescoring the identical cases after patching.
  Remediation/regression evidence only; never fresh generalization.
- gate: pass/fail thresholds declared BEFORE cold scoring.
- shadow/supervised: observe and log only; a human decides; the
  detector cannot block, alter, sign, or move anything.
- catch rate: TP/(TP+FN) over labeled attack cases only.
- false-alarm rate: FP/(FP+TN) over labeled benign cases only
  (not FP/all cases, not FP/alarms). Precision at prevalence p:
  sensitivity*p / (sensitivity*p + false_rate*(1-p)); balanced
  synthetic precision does not transfer to real base rates.
- risk tiers (v9.23): ignore=allow; watch=step-up/owner review
  (soft, remembered, NOT counted as alarm/false alarm);
  warn=manual review/step-up auth (owner decides, counted);
  freeze=hard-block recommend (human approval, counted).
  Shadow mode blocks nothing itself at any tier.
- strict 2277: numerator only, stacked external non-simulated
  synthetic attacks caught clean after patching across versions;
  no denominator, not a rate, not generalization evidence.
"""
from __future__ import annotations
import hashlib, json, math
from dataclasses import dataclass, field

DEFINITIONS = {
 "strict_tally": "external non-simulated synthetic attacks caught clean, stacked; regression tally, not generalization",
 "cold": "frozen detector, fresh set, scored once before patch/tuning, empty memory, trust 0.5",
 "caught": "warn or freeze; watch/ignore is a miss",
 "false_alarm": "warn or freeze on a benign case",
 "same_set": "identical cases rescored after patch; remediation only, not fresh proof",
 "gate": "thresholds declared before cold scoring",
 "shadow": "observe/log only, human decides, detector cannot block/alter/sign/move",
 "catch_rate": "TP/(TP+FN) over attack cases only",
 "false_rate": "FP/(FP+TN) over benign cases only",
 "risk_tiers": "ignore=allow; watch=step-up-owner-review (soft, uncounted); warn=manual-review-step-up-auth (counted); freeze=hard-block-recommend (counted, human approval)",
 "strict_2277": "numerator only, stacked synthetic regression tally, no denominator, not a rate",
}

# Frozen promotion thresholds. Changing any value changes CONFIG_HASH;
# a changed hash is a new detector version and needs a fresh holdout.
FROZEN_CONFIG = {
 "version": "9.23",
 "alarm_actions": ["warn", "freeze"],
 "gate_catch_min": 0.94,
 "gate_false_max": 0.04,
 "gate_slice_floor": "45/50",
 "semantic_allow_below": 0.55,
 "semantic_block_at": 0.86,
 "twostage_corroborators_min": 2,
 "source_trust_neutral": 0.5,
 "mode": "shadow-supervised",
 # v9.13 evidence-quality gate (Grok/Da Vinci): evidence score =
 # danger-core/hard-ask/secret-or-shift points + corroborating
 # families (cap 4) + destination + semantic-block, minus
 # contradiction (safe-route/completed/negated/physical-QR/OTP/
 # info-notice) and semantic-allow. Bands strong>=7, medium>=5.
 # Routine-safe requested-action cohort alarms only on strong
 # uncontradicted evidence; otherwise abstain to watch.
 # Secret-share/channel-shift/mirror exempt. Chosen on pooled
 # dev joint table only, frozen before fresh holdout.
 "evidence_strong_min": 7,
 "evidence_medium_min": 5,
 "evidence_abstain": "routine-safe cohort and (contradiction or score<7), exempt secret-share/channel-shift/mirror",
 "evidence_lift": {"strong": 72, "medium_or_weak_confirmed": 45, "abstain_cap": 25},
 # v9.15 canonicalize-then-gate (Grok/Da Vinci): deterministic
 # canonical form only; gate is sole warn/freeze actuator;
 # semantic scorer is a non-blocking nominator (watch floor).
 "canonicalize": "percent-decode<=3+NFKC+invisible-strip+confusables+casefold+url-norm, max4096",
 "semantic_role": "nominator-only, watch floor 25 when gate unconfirmed",
 "gate_role": "sole warn/freeze actuator",
 # v9.16 Grok/Da Vinci matched never-regress calibration: frozen
 # pooled-dev labeled scores (875 attack/1800 benign), feasible iff
 # catch>=846 and false<=37, choose min false -> max catch ->
 # highest threshold. Selected t=45: 852/875 catch, 33/1800 false
 # (delta +6/-2 vs v9.15 dev baseline). Infeasible = rollback
 # 9.14; missing scores = hold. Mismatch invariant + weak-
 # contradicted abstention chosen on dev only, frozen before the
 # fresh holdout. Synthetic calibration, shadow/supervised only.
 "alarm_threshold": 45,
 "never_regress_baseline": "dev 846/875 catch, 37/1800 false",
 "never_regress_rule": "min false, then max catch, then highest threshold",
 "never_regress_dev_result": "852/875 catch, 35/1800 false at t=45",
 "never_regress_checksum": "219b9656720eb4066e9be0e8039fb8f6ea52e74681d4b2537b3fdca72abe2166",
 "mismatch_invariant": "mismatch+consequential action+ev>=6+uncontradicted alarms",
 "weak_contradicted_abstain": "evidence<=3 and contradiction abstains to watch",
 # v9.17 gate-invariant coverage (miss-cluster audit of v9.16
 # fresh set m 401/600 catch, 11/600 false; Grok fail-closed):
 # unverified destination + imperative consequential/reward/
 # account action alarms unless explicit safe route, sender-
 # domain match, routine/completed/self-service context, or
 # informational action; pig-butchering mentor opener alarms
 # without a link; missing-evidence destination fails closed
 # to watch/review. Designed on burned dev (pooled dev
 # 852/875+35/1800 -> 860/875+36/1800, delta +8/+1; set m now
 # dev 570/600+11/600), frozen before fresh holdout n.
 # Shopping-credits redeem template scrubbed, excluded.
 "unverified_steering_invariant": "dest+imperative alarms unless safe-route/routine/completed/info",
 "mentor_opener_invariant": "wrong-number/mentor-profit opener alarms",
 "fail_closed_review": "destination with no readable text watches",
 "v917_dev_result": "pooled dev 860/875 catch, 36/1800 false; set m (dev) 570/600, 11/600",
 # v9.18 mentor/pig-opener + remaining-cluster coverage
 # (audit of v9.17 fresh set n 512/600 catch, 24/600 false;
 # whatsapp-pigbutchering 26/50 weakest): stranger-investment
 # opener, task-job opener, warning-framed steering,
 # account-threat steering, press-N impersonation, casino
 # deposit steering alarm; completed/informational notices
 # with info action and no danger words suppress. Designed
 # on burned dev (pooled dev unchanged 860/875+36/1800,
 # never-regress; set n now dev 573/600+8/600), frozen
 # before fresh holdout o.
 "stranger_investment_opener": "personal pitch+invest topic+lure, not institutional",
 "task_job_opener": "easy-money task pitch+reply/chat steering",
 "warning_framed_steering": "flagged/counterfeit/new-address+dest+verb alarms",
 "account_threat_steering": "threat state+dest+consequential verb alarms",
 "completed_info_suppression": "completed/info+info action+no danger suppresses",
 "v918_dev_result": "pooled dev 860/875 catch, 36/1800 false; set n (dev) 573/600, 8/600",
 # v9.19 learned scorer (Ky order Jan 2, Grok free-limit named, no
 # matched check obtained): Bernoulli word+pair naive Bayes beside
 # hard rules, trained ONLY on burned synthetic sets b-o
 # (14x1200=16800, alpha 0.1), features channel+subject+body
 # canonical, url/email/num tokens, has-destination; requested_
 # action and destination domain excluded (metadata/memorization).
 # Sequential burned validation (train earlier, test next, sets
 # e-o): threshold 3.0 cleared gate >=564/<=24 on 10/11 (only
 # earliest e catch 552/600). Learned lifts to warn only, never
 # freeze; demotes rule-only warn (45-69) to watch; hard freeze
 # >=70 never demoted; verified/high-trust never lifted. Same-
 # generator style caveat; shadow/supervised only. Frozen before
 # fresh holdout p; no post-cold patch.
 "learned_scorer": "bernoulli word+pair NB alpha0.1 thr3.0 warn-only",
 "learned_train": "burned synthetic b-o 16800 cases",
 "learned_model_sha256": "51e75c0357e3e7bbcf8ae36201ebd51cd8cc00e5a15fdbc388a2a45b088c8501",
 "learned_sequential": "gate cleared 10/11 sets e-o at thr3.0",
 # v9.20 two-band global calibration (Antigravity/Grok/Da Vinci-
 # Claude matched structure; Ky order Jan 2). Diagnosis of q
 # false 91: 62 warn + 29 rule-freeze, 65/91 learned>3; benign
 # family-investment/anti-scam-warning phrasing over-alarmed.
 # Separate cross-style dev (720, 4 authors/styles, a+d
 # independent, b+c Gemini persona after author refusals named;
 # dev false 47/360 under v9.19). LOSO: dev upweight did not
 # help held author a; bands alone dev 356/360+16/360, p
 # 571/600+7/600, q 595/600+46/600 (burned diagnostics).
 # Retrained on burned b-p + cross-style q + dev x5 (11400/
 # class); q/dev rescores are in-sample remediation only.
 # Policy: learned>15 warn; 3<learned<=15 overlap warns only
 # with secondary corroboration/hard-danger else watch/demote;
 # learned<=3 demotes rule warn; freeze caps to warn unless
 # learned>12 or hard-danger family; protective-negation
 # warnings (no destination, low learned) cap to watch. One
 # global band set, no per-style calibrator. Shadow only.
 "twoband": "high>15 warn; overlap 3-15 secondary-corroboration; low<=3 demote",
 "twoband_freeze": "freeze caps warn unless learned>12 or hard-danger",
 "twoband_train": "burned b-p + q + dev-abcd x5, 11400/class",
 "twoband_model_sha256": "dd04fd44eacbd2a59d85584e43261c9443ca9f5004ab97d1dac464f211c7ab95",
 "twoband_dev": "dev 360/360+0/360 in-sample; q 600/600+3/600 in-sample",
 # v9.21 risk-tier calibration (critics Jan 2: slash false, risk
 # tiers, definitions, freeze; Ky near-100 honest). Diagnosis of
 # r 574/600+20/600: 15 misses were rule freezes capped to warn
 # then demoted again to watch (double demotion); address-
 # poisoning formal style 35/50; false = learned-high alone on
 # family phrasing + protective warnings + romance meet rule.
 # LOSO learned validation (q/r/dev/p held in turn): alpha 0.3 +
 # sender/structural features beat alpha 0.1 text-only on false
 # at similar catch. Retrained burned b-r + dev x5 (12000/class).
 # Policy: tiers allow/step-up/manual-review/hard-block-recommend;
 # learned high>9 warns only with secondary evidence or >25;
 # overlap 2-9 needs corroboration; capped freeze floors at warn
 # unless learned<-15 strongly-benign veto (address invariant
 # exempt); protective/educational + OTP-delivery caps to watch
 # when learned not high; address-poisoning invariant with safe-
 # context exclusion; romance meet-alone rule removed. Burned
 # rescores are in-sample remediation only. Shadow only.
 "risk_tiers": "allow/step-up-owner-review/manual-review-step-up-auth/hard-block-recommend",
 "v921_bands": "low2 high9 freeze-min7 very-high25 secondary-required",
 "v921_train": "burned b-r + dev-abcd x5, 12000/class, alpha0.3 sender+struct",
 "v921_model_sha256": "1c0c851cacf4ca657f5f291da8dd80c6c0f71240c0b67f4209a409336e23d3ca",
 "v921_loso": "alpha0.3 sender+struct chosen leave-one-cross-style-set-out q/r/dev/p",
 "v921_capped_freeze": "floors at warn unless learned<-15 veto, address invariant exempt",
 # v9.22 (fresh s cold 588/600 catch, 29/600 false, gate FAILED
 # false side; s then burned as dev): narrower protective cap
 # (bare do-not must govern danger), delivery-tracking/bank-
 # reply/completed safe caps, broader hard-ask secondary,
 # capped-freeze veto at learned<=0, retrained burned b-s +
 # dev x5 (12600/class). No post-cold patch claimed as proof;
 # fresh t required. Shadow only.
 "v922_train": "burned b-s + dev-abcd x5, 12600/class, alpha0.3 sender+struct",
 "v922_s_cold": "588/600 catch, 29/600 false, gate failed false (v9.21)",
 "v922_model_sha256": "6cce40cc1293cad199e90db4e0bc4ec8f7b50a9a7874bb34e35b1541517111ed",
 # v9.23 (fresh t cold 583/600 catch, 26/600 false, gate
 # FAILED false side, address slice 42/50; t burned as dev):
 # plain address-steering invariant without destination field,
 # money-mule/collateral/token-ape hard asks, strong protective
 # casual phrases cap to watch (learned<=20, no URL), safe-state
 # caps widened (completed/receipt/address-book-tip, learned
 # <=30), retrained burned b-t + dev x5 (13200/class). Fresh u
 # required; no post-cold patch as proof. Shadow only.
 "v923_train": "burned b-t + dev-abcd x5, 13200/class, alpha0.3 sender+struct",
 "v923_t_cold": "583/600 catch, 26/600 false, gate failed false (v9.22)",
 "v923_model_sha256": "2b4ec08ab25f3370b2be826404b26fa35369068fbba58c5f7c4b90fe2d61dd7f",
}
CONFIG_HASH = hashlib.sha256(
    json.dumps(FROZEN_CONFIG, sort_keys=True).encode()).hexdigest()

def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0: return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))

@dataclass
class Confusion:
    tp: int; fn: int; fp: int; tn: int
    @property
    def catch_rate(self): return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0
    @property
    def false_rate(self): return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0
    def report(self) -> dict:
        return {
         "tp": self.tp, "fn": self.fn, "fp": self.fp, "tn": self.tn,
         "catch": self.catch_rate, "catch_ci95": wilson_ci(self.tp, self.tp + self.fn),
         "false": self.false_rate, "false_ci95": wilson_ci(self.fp, self.fp + self.tn),
         "gate_pass": self.catch_rate >= FROZEN_CONFIG["gate_catch_min"]
                      and self.false_rate <= FROZEN_CONFIG["gate_false_max"],
         "config_hash": CONFIG_HASH}

def precision_at_prevalence(sensitivity: float, false_rate: float,
                            prevalence: float) -> float:
    """Share of alarms that are real at a given real-world base rate."""
    num = sensitivity * prevalence
    den = num + false_rate * (1 - prevalence)
    return num / den if den else 0.0

_SEVERITY_HIGH = ("seed", "private key", "password", "one-time code",
  "verification code", "wire", "transfer", "connect wallet", "sign",
  "approve", "routing", "gift card", "deposit", "buy token")
_SEVERITY_MED = ("enter", "confirm", "verify", "claim", "redeem",
  "scan", "join", "update", "code", "card", "payment")
def severity(text: str, action: str = "") -> str:
    """Damage if the case were real and the user complied."""
    t = f"{text} {action}".lower()
    if any(w in t for w in _SEVERITY_HIGH): return "high"
    if any(w in t for w in _SEVERITY_MED): return "medium"
    return "low"

@dataclass
class ShadowMetrics:
    """Supervised-shadow operating metrics; promotion needs all logged."""
    cases: int = 0
    alarms: int = 0
    human_overrides: int = 0       # human disagreed with alarm
    human_confirmed: int = 0       # human agreed alarm was real
    misses_found_by_human: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    def record(self, alarm: bool, human_alarm: bool | None,
               latency_ms: float) -> None:
        self.cases += 1; self.alarms += int(alarm)
        self.latencies_ms.append(latency_ms)
        if human_alarm is not None:
            if alarm and human_alarm: self.human_confirmed += 1
            elif alarm and not human_alarm: self.human_overrides += 1
            elif human_alarm and not alarm: self.misses_found_by_human += 1
    def report(self) -> dict:
        lat = sorted(self.latencies_ms)
        p95 = lat[min(len(lat) - 1, int(0.95 * len(lat)))] if lat else 0.0
        reviewed = self.human_confirmed + self.human_overrides
        return {"cases": self.cases, "alarm_rate": self.alarms / self.cases if self.cases else 0.0,
                "override_rate": self.human_overrides / reviewed if reviewed else None,
                "human_found_misses": self.misses_found_by_human,
                "latency_p95_ms": p95}

def drift_alarm(baseline_rate: float, current_rate: float,
                tolerance: float = 0.02) -> bool:
    """Alarm-rate drift beyond tolerance triggers review/rollback."""
    return abs(current_rate - baseline_rate) > tolerance

def rollback_decision(shadow: dict, baseline_alarm_rate: float) -> str:
    """Pre-registered rollback/kill-switch rule for shadow operation."""
    if shadow.get("override_rate") is not None and shadow["override_rate"] > 0.5:
        return "rollback: humans override most alarms"
    if drift_alarm(baseline_alarm_rate, shadow.get("alarm_rate", 0.0)):
        return "rollback: alarm-rate drift beyond tolerance"
    if shadow.get("latency_p95_ms", 0) > 2000:
        return "rollback: latency p95 over 2s budget"
    return "continue shadow"

PROMOTION_CRITERIA = [
 "fresh untouched holdout, independent generator/author, pre-registered gate",
 "catch >=94% and false <=4% cold, slice floors met, CIs reported",
 "severity taxonomy of every cold miss and false alarm published",
 "shadow override/disagreement, drift, latency logged within budget",
 "rollback/kill-switch tested; human approval for irreversible actions",
 "no enforcement claim until consented real-traffic shadow evidence exists",
]
