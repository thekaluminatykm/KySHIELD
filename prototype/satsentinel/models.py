"""Core data models for the Ky SHIELD prototype.

All demo records are synthetic. Ground-truth fields (`label`, `campaign_id`)
exist only for scoring the demo; agents do not use them to make decisions.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .canonicalize import canonical_text


@dataclass(frozen=True)
class Event:
    id: str
    timestamp: str
    received_at: str
    channel: str
    sender: str
    subject: str
    body: str
    requested_action: str = "none"
    destination: str = ""
    sender_country: str = "US"
    user_country: str = "US"
    asset: str = ""
    amount_usd: float | None = None
    source_trust: float = 0.5  # 0..1, assigned by the ingestion channel
    verified_source: bool = False
    tags: tuple[str, ...] = ()
    # Scoring-only metadata. Never read by agents.
    label: str = "benign"  # attack | benign | legitimate | stale | opinion
    campaign_id: str = ""

    @property
    def text(self) -> str:
        # v9.15 canonicalize-then-gate: every decision reads only the
        # deterministic canonical form (percent-decode, NFKC,
        # confusables, invisible/bidi strip, case-fold, URL norm).
        return canonical_text(
            f"{self.sender} {self.subject} {self.body} "
            f"{self.requested_action} {self.destination}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class WatcherSignal:
    event_id: str
    indicators: list[str] = field(default_factory=list)
    extracted: dict[str, Any] = field(default_factory=dict)


@dataclass
class AegisAssessment:
    threat_score: int  # 0..100
    tactic: str
    fingerprint: list[str]
    hardening: list[str]
    rationale: list[str]
    skills: list[str] = field(default_factory=list)  # matched skill ids
    ai_security_flags: list[str] = field(default_factory=list)
    crypto_flags: list[str] = field(default_factory=list)


@dataclass
class MemoryHit:
    record_id: str
    kind: str
    summary: str
    matched_on: list[str]
    score: float


@dataclass
class HunterAssessment:
    hits: list[MemoryHit]
    campaign_confidence: float
    summary: str


@dataclass
class VerifierAssessment:
    evidence_rank: float  # 0..1
    verdict: str
    rationale: list[str]
    superseded_by: str = ""


@dataclass
class LexAssessment:
    jurisdictions: list[str]
    risk_flags: list[str]
    escalation: list[str]
    veto: str = ""
    skills: list[str] = field(default_factory=list)  # matched skill ids
    compliance_flags: list[str] = field(default_factory=list)
    disclaimer: str = "Legal information and issue-spotting only — not legal advice."


@dataclass
class SpecialistAssessment:
    unit: str  # VAULT-7 | CITADEL | MIRROR | ORACLE | ANVIL (internal units, not commanders)
    commander: str  # AEGIS-9 | LEX | shared
    status: str  # engaged | monitoring | clear | opinion-not-attack | coordinated-deception
    summary: str
    findings: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    skills: list[str] = field(default_factory=list)


@dataclass
class AuditAssessment:
    complete: bool
    checks: list[str] = field(default_factory=list)
    permission_tier: str = "observe"
    human_approval_required: bool = False


RISK_TIERS = {
    "ignore": "allow",
    "watch": "step-up-owner-review",
    "warn": "manual-review-step-up-auth",
    "freeze": "hard-block-recommend",
}


@dataclass
class GuardianDecision:
    action: str  # ignore | watch | warn | freeze
    confidence: float
    headline: str
    rationale: list[str]
    permission_tier: str = "observe"  # observe | recommend | freeze-recommend | human-approve
    human_approval_required: bool = False
    # v9.21 risk tier (critics): allow / step-up owner review /
    # manual review + step-up auth / hard-block recommend. Shadow
    # mode only: freeze recommends, a human approves; nothing is
    # blocked, signed, or moved by the detector itself.
    risk_tier: str = ""

    def __post_init__(self) -> None:
        if not self.risk_tier:
            self.risk_tier = RISK_TIERS.get(self.action, "allow")


@dataclass
class DecisionTrace:
    event: Event
    watcher: WatcherSignal
    aegis: AegisAssessment
    hunter: HunterAssessment
    verifier: VerifierAssessment
    lex: LexAssessment
    guardian: GuardianDecision
    specialists: list[SpecialistAssessment] = field(default_factory=list)
    audit: AuditAssessment | None = None
    scribe_record_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
