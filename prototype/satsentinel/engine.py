"""Orchestration: Watcher -> AEGIS-9 -> Hunter -> Verifier -> specialists
(VAULT-7/CITADEL/MIRROR/ORACLE/ANVIL) -> LEX -> Guardian -> Scribe -> Audit."""

from __future__ import annotations

from dataclasses import dataclass

from .agents import Aegis9, Guardian, Hunter, Lex, Scribe, Verifier, Watcher
from .data import SCENARIO, seed_shared_memory
from .memory import LocalJsonMemoryStore, MemoryStore, NullMemoryStore
from .models import AuditAssessment, DecisionTrace, Event
from .skills import SPECIALIST_UNITS
from .specialists import HARD_RULES, run_specialists

ALARM_ACTIONS = {"warn", "freeze"}


@dataclass
class Metrics:
    mode: str
    events: int
    attacks_caught: int
    attacks_total: int
    attacks_connected: int  # attack events linked to a prior incident via memory
    repeat_recognized: int  # attack events after the first in a campaign that memory linked
    false_alarms: int  # warn/freeze on benign, legitimate, or stale events
    decisions: dict[str, int]


class SentinelEngine:
    def __init__(self, memory: MemoryStore):
        self.memory = memory
        self.watcher = Watcher()
        self.aegis = Aegis9()
        self.hunter = Hunter(memory)
        self.verifier = Verifier(memory)
        self.lex = Lex()
        self.guardian = Guardian()
        self.scribe = Scribe(memory)

    def process(self, event: Event) -> DecisionTrace:
        signal = self.watcher.observe(event)
        aegis = self.aegis.assess(event, signal)
        hunter = self.hunter.hunt(signal, aegis)
        verifier = self.verifier.verify(event, hunter)
        lex = self.lex.assess(event, aegis, hunter)
        specialists = run_specialists(event, signal, aegis, hunter, verifier, lex)
        guardian = self.guardian.decide(event, aegis, hunter, verifier, lex, specialists)
        trace = DecisionTrace(
            event=event,
            watcher=signal,
            aegis=aegis,
            hunter=hunter,
            verifier=verifier,
            lex=lex,
            guardian=guardian,
            specialists=specialists,
        )
        trace.scribe_record_id = self.scribe.record(trace)
        trace.audit = audit_trace(trace)
        return trace

    def run_scenario(self, events: list[Event] | None = None) -> list[DecisionTrace]:
        # Ingestion order is delivery order, not event-timestamp order. That
        # gap is exactly how stale alerts arrive after newer evidence.
        ordered = sorted(events or SCENARIO, key=lambda e: e.received_at)
        return [self.process(event) for event in ordered]


def score(traces: list[DecisionTrace], mode: str) -> Metrics:
    decisions: dict[str, int] = {}
    for trace in traces:
        decisions[trace.guardian.action] = decisions.get(trace.guardian.action, 0) + 1
    attacks = [t for t in traces if t.event.label == "attack"]
    connected = [t for t in attacks if t.hunter.campaign_confidence >= 0.35]
    seen_campaigns: set[str] = set()
    repeat = 0
    for trace in attacks:
        if trace.event.campaign_id in seen_campaigns and trace.hunter.campaign_confidence >= 0.35:
            repeat += 1
        seen_campaigns.add(trace.event.campaign_id)
    return Metrics(
        mode=mode,
        events=len(traces),
        attacks_caught=sum(1 for t in attacks if t.guardian.action in ALARM_ACTIONS),
        attacks_total=len(attacks),
        attacks_connected=len(connected),
        repeat_recognized=repeat,
        false_alarms=sum(
            1 for t in traces if t.event.label != "attack" and t.guardian.action in ALARM_ACTIONS
        ),
        decisions=decisions,
    )


def run_shared(memory: MemoryStore | None = None) -> tuple[list[DecisionTrace], Metrics]:
    store = memory or LocalJsonMemoryStore()
    seed_shared_memory(store)
    traces = SentinelEngine(store).run_scenario()
    return traces, score(traces, "shared-memory")


def run_baseline() -> tuple[list[DecisionTrace], Metrics]:
    traces = SentinelEngine(NullMemoryStore()).run_scenario()
    return traces, score(traces, "baseline-no-memory")


def compare() -> dict[str, Metrics]:
    _, shared = run_shared()
    _, baseline = run_baseline()
    return {"shared": shared, "baseline": baseline}


def audit_trace(trace: DecisionTrace) -> AuditAssessment:
    """Audit-trace completeness + hard-rule check on every decision."""
    checks: list[str] = []
    units = {x.unit for x in trace.specialists}
    checks.append("specialists present: " + ",".join(sorted(units)) if units == set(SPECIALIST_UNITS) else "MISSING specialist units")
    checks.append(f"scribe record: {trace.scribe_record_id or 'MISSING'}")
    checks.append(f"permission tier: {trace.guardian.permission_tier}")
    if trace.guardian.action in {"warn", "freeze"}:
        checks.append("human approval required before irreversible action: "
                      + ("yes" if trace.guardian.human_approval_required else "MISSING"))
    checks.append("hard rules: " + "; ".join(HARD_RULES))
    complete = (
        units == set(SPECIALIST_UNITS)
        and bool(trace.scribe_record_id)
        and (trace.guardian.action not in {"warn", "freeze"} or trace.guardian.human_approval_required)
    )
    return AuditAssessment(
        complete=complete, checks=checks,
        permission_tier=trace.guardian.permission_tier,
        human_approval_required=trace.guardian.human_approval_required,
    )
