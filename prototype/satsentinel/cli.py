"""CLI demo: python3 -m satsentinel.cli [--mode shared|baseline|compare] [--json]"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from .engine import Metrics, compare, run_baseline, run_shared
from .models import DecisionTrace


def _print_trace(trace: DecisionTrace) -> None:
    e = trace.event
    print(f"\n[{e.received_at}] {e.id} ({e.channel}) — {e.subject}")
    print(f"  Watcher   indicators: {', '.join(trace.watcher.indicators) or 'none'}")
    print(
        f"  AEGIS-9   threat {trace.aegis.threat_score}/100 · {trace.aegis.tactic}"
    )
    for line in trace.aegis.rationale:
        print(f"            {line}")
    if trace.aegis.skills:
        print(f"            skills: {', '.join(trace.aegis.skills)}")
    for flag in trace.aegis.ai_security_flags:
        print(f"            ai-security: {flag}")
    for flag in trace.aegis.crypto_flags:
        print(f"            crypto: {flag}")
    if trace.aegis.hardening:
        print(f"            hardening: {trace.aegis.hardening[0]}")
    print(f"  Hunter    {trace.hunter.summary} (campaign confidence {trace.hunter.campaign_confidence:.2f})")
    for hit in trace.hunter.hits[:3]:
        print(f"            memory[{hit.kind}] {hit.summary}  matched: {', '.join(hit.matched_on)}")
    print(f"  Verifier  {trace.verifier.verdict} (evidence rank {trace.verifier.evidence_rank:.2f})")
    for line in trace.verifier.rationale:
        print(f"            {line}")
    if trace.verifier.superseded_by:
        print(f"            superseded by: {trace.verifier.superseded_by}")
    print(f"  LEX       jurisdictions: {'; '.join(trace.lex.jurisdictions)}")
    if trace.lex.skills:
        print(f"            skills: {', '.join(trace.lex.skills)}")
    for flag in trace.lex.risk_flags:
        print(f"            flag: {flag}")
    for flag in trace.lex.compliance_flags:
        print(f"            compliance: {flag}")
    for step in trace.lex.escalation[:2]:
        print(f"            escalation: {step}")
    if trace.lex.veto:
        print(f"            veto: {trace.lex.veto}")
    if trace.lex.compliance_flags:
        print(f"            note: {trace.lex.disclaimer}")
    for spec in trace.specialists:
        print(f"  {spec.unit:9} [{spec.commander}] {spec.status} — {spec.summary}")
        if spec.skills:
            print(f"            skills: {', '.join(spec.skills)}")
        for finding in spec.findings[:3]:
            print(f"            finding: {finding}")
        if spec.actions:
            print(f"            action: {spec.actions[0]}")
    print(
        f"  Guardian  {trace.guardian.action.upper()} ({trace.guardian.confidence:.2f}) — {trace.guardian.headline}"
        f" [tier={trace.guardian.permission_tier}, human-approval={trace.guardian.human_approval_required}]"
    )
    print(f"  Scribe    wrote {trace.scribe_record_id} to shared memory")
    if trace.audit:
        print(f"  Audit     complete={trace.audit.complete} · tier={trace.audit.permission_tier}")


def _print_metrics(metrics: Metrics) -> None:
    print(
        f"{metrics.mode:20} attacks caught {metrics.attacks_caught}/{metrics.attacks_total} · "
        f"connected {metrics.attacks_connected} · repeat recognized {metrics.repeat_recognized} · "
        f"false alarms {metrics.false_alarms} · decisions {metrics.decisions}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ky SHIELD synthetic demo")
    parser.add_argument("--mode", choices=["shared", "baseline", "compare"], default="compare")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of the readable trace")
    args = parser.parse_args(argv)

    if args.mode == "compare":
        shared_traces, shared = run_shared()
        _, baseline = run_baseline()
        if args.json:
            print(json.dumps({"shared": asdict(shared), "baseline": asdict(baseline)}, indent=2))
            return 0
        print("KY SENTINEL — Ky SHIELD demo v0.5 (pronounced 'Key Shield by Ky'; synthetic data only; commanders: AEGIS-9 + LEX; specialists: VAULT-7/CITADEL/MIRROR/ORACLE/ANVIL)")
        print("Shared-memory run: Watcher -> AEGIS-9 -> Hunter -> Verifier -> specialists -> LEX -> Guardian -> Scribe -> Audit")
        for trace in shared_traces:
            _print_trace(trace)
        print("\n=== Baseline vs shared memory ===")
        _print_metrics(baseline)
        _print_metrics(shared)
        print(
            f"False alarms avoided by shared memory: {baseline.false_alarms - shared.false_alarms} · "
            f"repeat attacks recognized only with memory: {shared.repeat_recognized - baseline.repeat_recognized}"
        )
        return 0

    traces, metrics = run_shared() if args.mode == "shared" else run_baseline()
    if args.json:
        print(json.dumps({"metrics": asdict(metrics), "traces": [t.to_dict() for t in traces]}, indent=2))
        return 0
    print(f"KY SENTINEL — Ky SHIELD demo ({args.mode}, synthetic data only)")
    for trace in traces:
        _print_trace(trace)
    print()
    _print_metrics(metrics)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
