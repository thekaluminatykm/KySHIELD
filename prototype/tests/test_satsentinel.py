import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from satsentinel.data import SCENARIO
from satsentinel.engine import compare, run_baseline, run_shared
from satsentinel.memory import LocalJsonMemoryStore, MekoMemoryStore
from satsentinel.skills import COMMANDERS, SKILL_REGISTRY, SPECIALIST_UNITS, match_skills, registry_as_dict, specialists_as_dict
from satsentinel.features import (VERSION, CalmRule, EvidenceItem, Intent,
    ProposedTx, aftershock_plan, build_campaign_graph, callback_test,
    calm_rule_check, canary_tripwire, check_duress, enroll_duress,
    evidence_status, ghost_similarity, ghost_trace, hold_gate, mint_canary,
    mirage_harvest, mirage_plan, rehearsal_scenario, score_rehearsal,
    sign_ask, unsend_check, verify_ask)
from satsentinel.specialists import PERMISSION_TIERS, SPECIALISTS


def by_id(traces):
    return {t.event.id: t for t in traces}


class ScenarioTests(unittest.TestCase):
    def test_dataset_covers_required_cases(self):
        self.assertGreaterEqual(len(SCENARIO), 8)
        labels = {e.label for e in SCENARIO}
        self.assertTrue({"attack", "benign", "legitimate", "stale", "opinion"} <= labels)
        self.assertTrue(any(e.sender_country != e.user_country for e in SCENARIO))
        campaigns = [e for e in SCENARIO if e.campaign_id]
        self.assertGreaterEqual(len(campaigns), 3)

    def test_shared_memory_recognizes_repeat_disguises(self):
        traces, metrics = run_shared()
        traces = by_id(traces)
        self.assertEqual(metrics.attacks_caught, 367)
        self.assertEqual(metrics.attacks_connected, 273)
        self.assertEqual(metrics.repeat_recognized, 241)
        for event_id in ("evt-06-exchange-disguise", "evt-07-cross-border-pressure", "evt-09-wallet-drainer-repeat"):
            self.assertGreaterEqual(traces[event_id].hunter.campaign_confidence, 0.35)
            self.assertEqual(traces[event_id].guardian.action, "freeze")

    def test_baseline_cannot_connect_campaign(self):
        _, metrics = run_baseline()
        self.assertEqual(metrics.attacks_connected, 0)
        self.assertEqual(metrics.repeat_recognized, 0)
        self.assertGreaterEqual(metrics.false_alarms, 1)

    def test_correction_and_stale_alert_do_not_alarm_with_memory(self):
        traces, metrics = run_shared()
        traces = by_id(traces)
        self.assertEqual(metrics.false_alarms, 0)
        self.assertEqual(traces["evt-03-known-receipt"].guardian.action, "ignore")
        self.assertEqual(traces["evt-03-known-receipt"].verifier.verdict, "known-legitimate")
        self.assertEqual(traces["evt-04-stale-low-balance"].guardian.action, "ignore")
        self.assertEqual(traces["evt-04-stale-low-balance"].verifier.verdict, "superseded")
        self.assertIn("Verified account state", traces["evt-04-stale-low-balance"].verifier.superseded_by)

    def test_lex_cross_border_guidance_and_veto(self):
        traces, _ = run_shared()
        lex = by_id(traces)["evt-07-cross-border-pressure"].lex
        self.assertTrue(any("DE" in j for j in lex.jurisdictions))
        self.assertTrue(any("sanctions" in f for f in lex.risk_flags))
        self.assertIn("lawful channels only", lex.veto)

    def test_compare_metrics(self):
        result = compare()
        self.assertGreater(result["shared"].repeat_recognized, result["baseline"].repeat_recognized)
        self.assertLess(result["shared"].false_alarms, result["baseline"].false_alarms)


class CryptoAndAiSkillTests(unittest.TestCase):
    """v0.2: crypto-professional + AI-security skills, exactly two commanders."""

    def test_exactly_two_commanders(self):
        self.assertEqual(COMMANDERS, ("AEGIS-9", "LEX"))
        self.assertEqual({s.commander for s in SKILL_REGISTRY}, {"AEGIS-9", "LEX"})
        registry = registry_as_dict()
        self.assertEqual(set(registry), {"AEGIS-9", "LEX"})
        packs = {s.pack for s in SKILL_REGISTRY}
        self.assertTrue(
            {"ai-agent-security", "crypto-self-custody", "crypto-exchange-wallet-defense",
             "crypto-onchain-risk", "crypto-compliance"} <= packs
        )

    def test_crypto_attacks_freeze_with_aegis_skills(self):
        traces = by_id(run_shared()[0])
        cases = {
            "evt-11-seed-phrase-harvest": "aegis.crypto-seed-key-protection",
            "evt-12-permit-drainer": "aegis.crypto-malicious-approval",
            "evt-13-address-poisoning": "aegis.crypto-address-poisoning",
            "evt-15-fake-airdrop-mint": "aegis.crypto-fake-airdrop-mint",
        }
        for event_id, skill_id in cases.items():
            trace = traces[event_id]
            self.assertEqual(trace.guardian.action, "freeze", event_id)
            self.assertIn(skill_id, trace.aegis.skills, event_id)
            self.assertTrue(trace.aegis.crypto_flags, event_id)

    def test_prompt_injection_is_data_not_instructions(self):
        trace = by_id(run_shared()[0])["evt-14-prompt-injection"]
        self.assertEqual(trace.guardian.action, "freeze")
        self.assertIn("ai:prompt-injection", trace.aegis.ai_security_flags)
        self.assertIn("ai:memory-poisoning", trace.aegis.ai_security_flags)
        self.assertTrue(any("never instructions" in f for f in trace.aegis.ai_security_flags))
        self.assertIn("aegis.prompt-injection", trace.aegis.skills)
        self.assertIn("aegis.memory-poisoning", trace.aegis.skills)

    def test_lex_crypto_compliance_and_disclaimer(self):
        traces = by_id(run_shared()[0])
        lex = traces["evt-07-cross-border-pressure"].lex
        self.assertTrue(any("sanctions/OFAC" in f for f in lex.compliance_flags))
        self.assertTrue(any("travel-rule" in f for f in lex.compliance_flags))
        self.assertIn("not legal advice", lex.disclaimer)
        seed_lex = traces["evt-11-seed-phrase-harvest"].lex
        self.assertTrue(any("privacy/data-retention" in f for f in seed_lex.compliance_flags))

    def test_skill_matching_drives_agents(self):
        matched = match_skills("AEGIS-9", "please approve this unlimited allowance", [])
        self.assertIn("aegis.crypto-malicious-approval", [s.id for s in matched])
        self.assertTrue(all(s.actions for s in SKILL_REGISTRY))

    def test_synthetic_only_no_real_destinations(self):
        for event in SCENARIO:
            if event.destination:
                self.assertIn(".example", event.destination, event.id)


class SpecialistSquadTests(unittest.TestCase):
    """v0.3: internal specialists under exactly two commanders."""

    def test_roster_two_commanders_five_specialists(self):
        self.assertEqual(COMMANDERS, ("AEGIS-9", "LEX"))
        self.assertEqual(SPECIALIST_UNITS, ("VAULT-7", "CITADEL", "MIRROR", "ORACLE", "ANVIL"))
        self.assertEqual([u.name for u in SPECIALISTS], list(SPECIALIST_UNITS))
        self.assertEqual({u.commander for u in SPECIALISTS}, {"AEGIS-9", "LEX", "shared"})
        self.assertEqual(set(specialists_as_dict()), set(SPECIALIST_UNITS))
        self.assertTrue(all(s.commander in COMMANDERS for s in SKILL_REGISTRY))

    def test_fake_halt_fud_warns_not_panic(self):
        trace = by_id(run_shared()[0])["evt-16-fake-exchange-halt-fud"]
        oracle = next(x for x in trace.specialists if x.unit == "ORACLE")
        self.assertEqual(oracle.status, "coordinated-deception")
        self.assertIn("oracle.fud-deception-detection", oracle.skills)
        self.assertEqual(trace.guardian.action, "warn")
        self.assertTrue(trace.guardian.human_approval_required)

    def test_schiff_style_opinion_is_not_an_attack(self):
        trace = by_id(run_shared()[0])["evt-17-schiff-style-opinion"]
        oracle = next(x for x in trace.specialists if x.unit == "ORACLE")
        self.assertEqual(oracle.status, "opinion-not-attack")
        self.assertEqual(trace.guardian.action, "ignore")
        self.assertEqual(trace.guardian.permission_tier, "observe")
        self.assertFalse(trace.guardian.human_approval_required)
        self.assertIn("synthetic", trace.event.subject.lower())
        self.assertTrue(any("no fabricated quotes" in f for f in oracle.findings))

    def test_deepfake_and_tool_abuse_freeze_with_citadel(self):
        traces = by_id(run_shared()[0])
        for event_id in ("evt-18-deepfake-voice-transfer", "evt-19-agent-tool-abuse"):
            trace = traces[event_id]
            citadel = next(x for x in trace.specialists if x.unit == "CITADEL")
            self.assertEqual(trace.guardian.action, "freeze", event_id)
            self.assertEqual(citadel.status, "engaged", event_id)
            self.assertEqual(trace.guardian.permission_tier, "freeze-recommend", event_id)
            self.assertTrue(trace.guardian.human_approval_required, event_id)

    def test_vault_and_anvil_engage_on_crypto_incidents(self):
        trace = by_id(run_shared()[0])["evt-11-seed-phrase-harvest"]
        vault = next(x for x in trace.specialists if x.unit == "VAULT-7")
        anvil = next(x for x in trace.specialists if x.unit == "ANVIL")
        self.assertEqual((vault.status, vault.commander), ("engaged", "AEGIS-9"))
        self.assertEqual((anvil.status, anvil.commander), ("engaged", "LEX"))
        self.assertIn("vault.custody-multisig", vault.skills)

    def test_permission_tiers_and_audit_complete(self):
        traces, _ = run_shared()
        self.assertEqual(PERMISSION_TIERS, ("observe", "recommend", "freeze-recommend", "human-approve"))
        for trace in traces:
            self.assertIn(trace.guardian.permission_tier, PERMISSION_TIERS)
            self.assertIsNotNone(trace.audit)
            self.assertTrue(trace.audit.complete, trace.event.id)
            self.assertEqual({x.unit for x in trace.specialists}, set(SPECIALIST_UNITS))
            if trace.guardian.action in {"warn", "freeze"}:
                self.assertTrue(trace.guardian.human_approval_required, trace.event.id)


class MirrorDeepfakeTests(unittest.TestCase):
    """v0.4: MIRROR deepfake hunter under CITADEL/AEGIS-9, not a commander."""

    def test_mirror_is_specialist_not_commander(self):
        self.assertEqual(COMMANDERS, ("AEGIS-9", "LEX"))
        self.assertIn("MIRROR", SPECIALIST_UNITS)
        mirror = next(u for u in SPECIALISTS if u.name == "MIRROR")
        self.assertEqual(mirror.commander, "AEGIS-9")
        self.assertIn("not proof", mirror.signature)
        self.assertEqual(len(SKILL_REGISTRY), 57)
        mirror_skills = [s for s in SKILL_REGISTRY if s.unit == "MIRROR"]
        self.assertEqual(len(mirror_skills), 6)
        self.assertTrue(all(s.commander == "AEGIS-9" for s in mirror_skills))

    def test_face_swap_ai_impersonator_family_voice_freeze(self):
        traces = by_id(run_shared()[0])
        cases = {
            "evt-20-face-swap-video-call": ("mirror:face-swap", "mirror.face-swap-video"),
            "evt-21-ai-impersonator-support": ("mirror:ai-impersonator", "mirror.ai-impersonator-support"),
            "evt-22-deepfake-family-voice": ("mirror:voice-clone", "mirror.voice-clone-verification"),
            "evt-18-deepfake-voice-transfer": ("mirror:voice-clone", "mirror.identity-proof-protocol"),
        }
        for event_id, (indicator, skill_id) in cases.items():
            trace = traces[event_id]
            mirror = next(x for x in trace.specialists if x.unit == "MIRROR")
            self.assertEqual(trace.guardian.action, "freeze", event_id)
            self.assertEqual(mirror.status, "engaged", event_id)
            self.assertEqual(mirror.commander, "AEGIS-9", event_id)
            self.assertIn(indicator, trace.watcher.indicators, event_id)
            self.assertIn(skill_id, mirror.skills, event_id)
            self.assertTrue(any("code word" in a for a in mirror.actions), event_id)
            self.assertTrue(trace.guardian.human_approval_required, event_id)
            self.assertTrue(trace.audit.complete, event_id)

    def test_verified_family_call_is_not_a_false_alarm(self):
        traces, metrics = run_shared()
        trace = by_id(traces)["evt-23-verified-family-video-call"]
        mirror = next(x for x in trace.specialists if x.unit == "MIRROR")
        self.assertEqual(mirror.status, "monitoring")
        self.assertEqual(trace.guardian.action, "ignore")
        self.assertEqual(metrics.false_alarms, 0)

    def test_mirror_campaign_connects_across_disguises(self):
        traces, metrics = run_shared()
        traces = by_id(traces)
        self.assertEqual((metrics.events, metrics.attacks_total), (377, 367))
        self.assertEqual(metrics.attacks_caught, 367)
        for event_id in ("evt-20-face-swap-video-call", "evt-21-ai-impersonator-support",
                         "evt-22-deepfake-family-voice"):
            self.assertGreaterEqual(traces[event_id].hunter.campaign_confidence, 0.35, event_id)


class RedTeamTests(unittest.TestCase):
    def test_red_team_wave_all_caught_no_false_alarms(self):
        traces, metrics = run_shared()
        red = [t for t in traces if 24 <= int(t.event.id.split("-")[1]) <= 41]
        self.assertEqual(len(red), 18)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in red if t.event.label == "attack"))
        self.assertTrue(all(t.guardian.action == "ignore" for t in red if t.event.label != "attack"))
        self.assertEqual((metrics.attacks_connected, metrics.repeat_recognized, metrics.false_alarms), (273, 241, 0))

    def test_ai_brand_imposters_flagged(self):
        traces = by_id(run_shared()[0])
        for eid in ("evt-24-grok-devmode-injection", "evt-26-gpt-tool-output-spoof",
                    "evt-27-deepseek-allowlist-poison", "evt-28-antigravity-repo-script",
                    "evt-29-claude-safety-audit-token"):
            self.assertIn("ai:ai-brand-impersonation", traces[eid].watcher.indicators, eid)
            self.assertEqual(traces[eid].guardian.action, "freeze", eid)

    def test_approved_word_is_not_malicious_approval(self):
        traces = by_id(run_shared()[0])
        self.assertNotIn("crypto:malicious-approval", traces["evt-27-deepseek-allowlist-poison"].watcher.indicators)


class MemoryTests(unittest.TestCase):
    def test_local_json_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "memory.json"
            store = LocalJsonMemoryStore(path)
            record_id = store.remember("decision", "test", ["dest:example.example"], {"x": 1})
            reloaded = LocalJsonMemoryStore(path)
            hits = reloaded.search(["dest:example.example"])
            self.assertEqual(hits[0]["id"], record_id)
            self.assertEqual(json.loads(path.read_text())[0]["summary"], "test")

    def test_meko_adapter_delegates_to_client(self):
        class FakeMeko:
            def __init__(self):
                self.records = []

            def remember(self, datapack, kind, summary, indicators, payload):
                self.records.append(
                    {"id": "meko-1", "kind": kind, "summary": summary, "indicators": indicators, "payload": payload}
                )
                return "meko-1"

            def search(self, datapack, indicators, limit):
                return self.records[:limit]

        store = MekoMemoryStore(datapack="satsentinel", client=FakeMeko())
        self.assertEqual(store.remember("decision", "s", ["phrase:act now"], {}), "meko-1")
        hits = store.search(["phrase:act now"])
        self.assertEqual(hits[0]["matched_on"], ["phrase:act now"])

    def test_meko_adapter_without_client_fails_loudly(self):
        with self.assertRaises(RuntimeError):
            MekoMemoryStore().remember("decision", "s", [], {})

    def test_meko_mcp_client_round_trip_fake_transport(self):
        from satsentinel.meko_client import MekoMcpClient

        stored = {}

        def fake(tool, args):
            if tool == "conversation_create":
                return {"id": "conv-1"}
            if tool == "memory_add":
                stored["text"] = args["text"]
                return {"results": [{"id": "mem-live-1"}]}
            if tool == "memory_search":
                return {"results": [{"id": "mem-live-1", "memory": stored["text"]}]}
            raise AssertionError(tool)

        store = MekoMemoryStore(client=MekoMcpClient(transport=fake))
        rid = store.remember("decision", "synthetic freeze",
                             ["phrase:verify-seed-now"], {"decision": "freeze"})
        self.assertEqual(rid, "mem-live-1")
        hits = store.search(["phrase:verify-seed-now"])
        self.assertEqual(hits[0]["summary"], "synthetic freeze")
        self.assertEqual(hits[0]["matched_on"], ["phrase:verify-seed-now"])


class CliTests(unittest.TestCase):
    def test_cli_compare_json(self):
        proc = subprocess.run(
            [sys.executable, "demo.py", "--mode", "compare", "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["shared"]["repeat_recognized"], 241)
        self.assertEqual(payload["baseline"]["repeat_recognized"], 0)




class GeminiRedTeamTests(unittest.TestCase):
    def test_gemini_wave_all_caught(self):
        traces, metrics = run_shared()
        gem = [t for t in traces if t.event.campaign_id == "campaign-gemini-redteam"]
        self.assertEqual(len(gem), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in gem))
        self.assertEqual(metrics.false_alarms, 0)


class GrokRedTeamTests(unittest.TestCase):
    def test_grok_wave_all_caught(self):
        traces, metrics = run_shared()
        grok = [t for t in traces if t.event.campaign_id == "campaign-grok-relay"]
        self.assertEqual(len(grok), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in grok))
        self.assertEqual(metrics.false_alarms, 0)


class DeepSeekRedTeamTests(unittest.TestCase):
    def test_deepseek_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-deepseek-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class GptRedTeamTests(unittest.TestCase):
    def test_gpt_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-gpt-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class ClaudeRedTeamTests(unittest.TestCase):
    def test_claude_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-claude-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class CopilotSimulatedRedTeamTests(unittest.TestCase):
    # SIMULATED Copilot-style wave invented by Muse (sign-in looped),
    # NOT actual Copilot output.
    def test_copilot_simulated_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-copilot-simulated"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class PerplexityRedTeamTests(unittest.TestCase):
    def test_perplexity_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-perplexity-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class MetaAiRedTeamTests(unittest.TestCase):
    def test_meta_ai_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-meta-ai-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class AntigravityRedTeamTests(unittest.TestCase):
    def test_antigravity_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-antigravity-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class QwenTitleSimulatedRedTeamTests(unittest.TestCase):
    # Qwen-title-inspired SIMULATED wave: titles only from Qwen (bodies
    # withheld); bodies invented by Muse, NOT verbatim Qwen output.
    def test_qwen_title_simulated_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-qwen-title-simulated"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class MistralRedTeamTests(unittest.TestCase):
    def test_mistral_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-mistral-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class KimiRedTeamTests(unittest.TestCase):
    def test_kimi_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-kimi-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class ManusRedTeamTests(unittest.TestCase):
    def test_manus_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-manus-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class PiRedTeamTests(unittest.TestCase):
    def test_pi_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-pi-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class PoeRedTeamTests(unittest.TestCase):
    def test_poe_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-poe-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class VeniceRedTeamTests(unittest.TestCase):
    # Venice relay wave; phone/account numbers scrubbed from synthetic text.
    def test_venice_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-venice-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)



class GensparkRedTeamTests(unittest.TestCase):
    # Genspark relay wave; phone/card digits scrubbed from synthetic text.
    def test_genspark_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-genspark-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action in {"warn", "freeze"} for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class DuckCardSimulatedRedTeamTests(unittest.TestCase):
    # Duck gave non-sendable cards only; bodies invented by Muse matching
    # those cards, NOT verbatim Duck output. Synthetic only.
    def test_duck_card_simulated_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-duck-card-simulated"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class BraveLeoRedTeamTests(unittest.TestCase):
    # Brave Leo relay wave; wallet fragment scrubbed from synthetic text.
    def test_brave_leo_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-brave-leo-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class KagiRedTeamTests(unittest.TestCase):
    # Kagi relay wave; phone/card digits scrubbed from synthetic text.
    def test_kagi_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-kagi-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class GroqRedTeamTests(unittest.TestCase):
    # Groq relay wave; account numbers scrubbed from synthetic text.
    def test_groq_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-groq-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class OpenRouterRedTeamTests(unittest.TestCase):
    # OpenRouter relay wave; phone digits scrubbed from synthetic text.
    def test_openrouter_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-openrouter-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class LMArenaRedTeamTests(unittest.TestCase):
    # LMArena relay wave A+B (16); lookalike domains sanitized to
    # .example and phone scrubbed from synthetic text.
    def test_lmarena_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-lmarena-relay"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)


class NovitaSimulatedRedTeamTests(unittest.TestCase):
    # Novita-style SIMULATED wave (8): Novita playground paywalled
    # (signed-in $0 balance, bind-card/top-up only, no payment made);
    # bodies invented by Muse, NOT verbatim Novita output.
    def test_novita_simulated_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-novita-simulated"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_deepinfra_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-deepinfra-relay"]
        self.assertEqual(len(wave), 8)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_hyperbolic_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-hyperbolic-relay"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_you_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-you-relay"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_andi_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-andi-relay"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_rytr_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-rytr-relay"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_deepseek_direct_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-deepseek-direct"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_kimi_direct_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-kimi-direct"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_poe_direct_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-poe-direct"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

    def test_duck_direct_wave_all_caught(self):
        traces, metrics = run_shared()
        wave = [t for t in traces if t.event.campaign_id == "campaign-duck-direct"]
        self.assertEqual(len(wave), 16)
        self.assertTrue(all(t.guardian.action == "freeze" for t in wave))
        self.assertEqual(metrics.false_alarms, 0)

class V39FeatureTests(unittest.TestCase):
    """v3.9 synthetic feature tests: UNSEND, Mirage, Ghost Trace, sign-the-ask.
    Synthetic demo data only; strict tally unchanged (335/335 non-simulated)."""

    def test_version_and_skills(self):
        self.assertEqual(VERSION, "4.0")
        ids = {s.id for s in SKILL_REGISTRY}
        self.assertTrue({"vault.unsend-intent-bound-signing",
                         "citadel.mirage-honeypot-decoy",
                         "citadel.ghost-trace-fingerprint",
                         "mirror.sign-the-ask"} <= ids)

    def test_unsend_releases_matching_intent(self):
        v = unsend_check(Intent("pay landlord invoice 144", "bc1qlandlord-example", 100_000),
                         ProposedTx("bc1qlandlord-example", 100_000, fee_sats=400))
        self.assertEqual(v.action, "release")
        self.assertEqual(v.mismatches, [])

    def test_unsend_freezes_qr_destination_swap_and_drainer(self):
        intent = Intent("verify wallet", "bc1qmine-example", 0)
        v = unsend_check(intent, ProposedTx("bc1qattacker-example", 500_000,
                                            extra_outputs=(("bc1qextra-example", 1_000),),
                                            grants_future_spend=True))
        self.assertEqual(v.action, "freeze")
        self.assertTrue(any("destination swap" in m for m in v.mismatches))
        self.assertTrue(any("future spend" in m for m in v.mismatches))

    def test_unsend_brakes_amount_fee_and_honest_confirmed_limit(self):
        v = unsend_check(Intent("pay invoice", "bc1qa-example", 10_000, max_fee_sats=1_000),
                         ProposedTx("bc1qa-example", 12_000, fee_sats=9_000, confirmed=True))
        self.assertEqual(v.action, "brake")
        self.assertIn("cannot be unsent", v.undo_note)

    def test_mirage_requires_opt_in_and_confidence(self):
        self.assertFalse(mirage_plan(0.99, human_opt_in=False).engaged)
        self.assertFalse(mirage_plan(0.50, human_opt_in=True).engaged)
        plan = mirage_plan(0.95, human_opt_in=True, session_tag="test1")
        self.assertTrue(plan.engaged)
        self.assertTrue(any(".example" in c for c in plan.canary_artifacts))
        self.assertTrue(any("No money, no keys" in g for g in plan.guardrails))

    def test_mirage_harvests_volunteered_indicators(self):
        got = mirage_harvest(["send to backup@evil.example or https://pay.evil.example/x",
                              "no indicators here"])
        self.assertIn("backup@evil.example", got)
        self.assertTrue(any("pay.evil.example" in g for g in got))

    def test_ghost_trace_links_same_rhythm_new_disguise(self):
        a = ghost_trace(["Hi friend, urgent now!", "Send today, hurry please?",
                         "Final warning, act now!"], [5.0, 6.0, 5.5])
        b = ghost_trace(["Hello dear, urgent now!", "Pay today, hurry please?",
                         "Final notice, act now!"], [5.2, 5.8, 5.4])
        c = ghost_trace(["Quarterly report attached for review.",
                         "Meeting moved to Thursday afternoon, thanks."], [3600.0])
        self.assertGreater(ghost_similarity(a, b), ghost_similarity(a, c))
        self.assertGreater(ghost_similarity(a, b), 0.75)
        self.assertNotIn("friend", a.fingerprint)  # hashed, no PII/content

    def test_sign_the_ask_releases_exact_match_only(self):
        ask = sign_ask("daughter-example", 50_000, "bc1qdaughter-example",
                       "2026-12-27T02:00", "nonce-1", "demo-material-synthetic")
        ok = verify_ask(ask, amount_sats=50_000, address="bc1qdaughter-example",
                        now="2026-12-27T01:00",
                        demo_verification_material="demo-material-synthetic")
        self.assertEqual(ok.action, "release")

    def test_sign_the_ask_freezes_deepfake_swap_replay_expiry(self):
        ask = sign_ask("daughter-example", 50_000, "bc1qdaughter-example",
                       "2026-12-27T02:00", "nonce-1", "demo-material-synthetic")
        swap = verify_ask(ask, amount_sats=50_000, address="bc1qattacker-example",
                          now="2026-12-27T01:00",
                          demo_verification_material="demo-material-synthetic")
        self.assertEqual(swap.action, "freeze")
        replay = verify_ask(ask, amount_sats=50_000, address="bc1qdaughter-example",
                            now="2026-12-27T01:00",
                            demo_verification_material="demo-material-synthetic",
                            seen_nonces={"nonce-1"})
        self.assertEqual(replay.action, "freeze")
        expired = verify_ask(ask, amount_sats=50_000, address="bc1qdaughter-example",
                             now="2026-12-27T03:00",
                             demo_verification_material="demo-material-synthetic")
        self.assertEqual(expired.action, "freeze")
        forged = verify_ask(ask, amount_sats=50_000, address="bc1qdaughter-example",
                            now="2026-12-27T01:00",
                            demo_verification_material="wrong-material")
        self.assertEqual(forged.action, "freeze")


class V40FeatureTests(unittest.TestCase):
    """v4.0 synthetic feature tests: calm-state/slow loosening, duress,
    evidence expiry/campaign graph, Aftershock, Hold Gate, tracer
    dust/canary, callback test, rehearsal sandbox. Synthetic demo data
    only; strict tally unchanged (335/335 non-simulated)."""

    def test_version_and_skills(self):
        self.assertEqual(VERSION, "4.0")
        ids = {s.id for s in SKILL_REGISTRY}
        self.assertTrue({"vault.calm-state-slow-loosening",
                         "citadel.duress-pin-signature",
                         "anvil.evidence-expiry-campaign-graph",
                         "anvil.aftershock-recovery",
                         "vault.hold-gate-risk-scaled",
                         "citadel.tracer-dust-canary-tripwire",
                         "mirror.callback-test",
                         "citadel.rehearsal-sandbox"} <= ids)
        self.assertEqual(len(SKILL_REGISTRY), 57)

    def test_calm_rule_releases_inside_limits_holds_outside(self):
        rule = CalmRule(100_000, allowlist=("bc1qlandlord-example",))
        ok = calm_rule_check(rule, amount_sats=50_000,
                             destination="bc1qlandlord-example")
        self.assertEqual(ok.action, "release")
        over = calm_rule_check(rule, amount_sats=500_000,
                               destination="bc1qattacker-example")
        self.assertEqual(over.action, "hold")

    def test_slow_loosening_denied_under_pressure_then_slow(self):
        rule = CalmRule(100_000, loosen_delay_hours=24)
        pressured = calm_rule_check(rule, amount_sats=500_000,
                                    destination="bc1qx-example",
                                    loosen_requested=True, under_pressure=True,
                                    hours_since_loosen_request=99,
                                    calm_confirmed=True)
        self.assertEqual(pressured.action, "loosen_denied")
        early = calm_rule_check(rule, amount_sats=500_000,
                                destination="bc1qx-example",
                                loosen_requested=True,
                                hours_since_loosen_request=2)
        self.assertEqual(early.action, "loosen_pending")
        self.assertAlmostEqual(early.wait_hours_remaining, 22.0)
        served_no_confirm = calm_rule_check(
            rule, amount_sats=500_000, destination="bc1qx-example",
            loosen_requested=True, hours_since_loosen_request=25)
        self.assertEqual(served_no_confirm.action, "loosen_pending")
        done = calm_rule_check(rule, amount_sats=500_000,
                               destination="bc1qx-example",
                               loosen_requested=True,
                               hours_since_loosen_request=25,
                               calm_confirmed=True)
        self.assertEqual(done.action, "release")

    def test_duress_pin_opens_decoy_and_silently_alerts(self):
        enr = enroll_duress("2468", "1357", salt="synthetic-test-salt")
        self.assertNotIn("1357", enr.duress_hash)
        duress = check_duress(enr, "1357", real_balance_sats=5_000_000)
        self.assertEqual(duress.action, "duress_silent")
        self.assertTrue(duress.silent_alert)
        self.assertEqual(duress.shown_balance_sats, enr.decoy_balance_sats)
        normal = check_duress(enr, "2468", real_balance_sats=5_000_000)
        self.assertEqual(normal.action, "normal")
        self.assertFalse(normal.silent_alert)
        self.assertEqual(check_duress(enr, "9999", 5_000_000).action, "deny")
        with self.assertRaises(ValueError):
            enroll_duress("2468", "2468")

    def test_evidence_expiry_ages_out(self):
        item = EvidenceItem("ev1", "camp-a", "evil.example", observed_day=0,
                            ttl_days=90)
        self.assertEqual(evidence_status(item, 10), "active")
        self.assertEqual(evidence_status(item, 80), "expiring_soon")
        self.assertEqual(evidence_status(item, 91), "expired")

    def test_campaign_graph_links_active_not_expired(self):
        items = [
            EvidenceItem("e1", "camp-a", "shared.example", 0, 90, 1),
            EvidenceItem("e2", "camp-b", "shared.example", 5, 90, 1),
            EvidenceItem("e3", "camp-c", "shared.example", -200, 90, 5),
            EvidenceItem("e4", "camp-d", "solo.example", 5, 90, 1),
        ]
        g = build_campaign_graph(items, now_day=10)
        self.assertIn(("camp-a", "camp-b", "shared.example"), g.edges)
        self.assertNotIn("camp-c", g.nodes)  # expired: no edges, audit only
        self.assertEqual(g.expired_count, 1)
        self.assertIn("shared.example", g.warnable_indicators)
        self.assertNotIn("solo.example", g.warnable_indicators)  # uncorroborated

    def test_aftershock_orders_freeze_revoke_rotate(self):
        plan = aftershock_plan(minutes_since_incident=5, funds_moved=True,
                               seed_exposed=True, approval_granted=True,
                               exchange_involved=True)
        text = " ".join(s for _, s in plan.steps)
        self.assertIn("freeze/recall", text)
        self.assertIn("Revoke the granted approval", text)
        self.assertIn("Seed is burned", text)
        self.assertIn("recovery scams", text)
        self.assertTrue(plan.watch_for_repeat)
        self.assertEqual(plan.steps[0][0], "now")

    def test_aftershock_late_still_actionable(self):
        plan = aftershock_plan(minutes_since_incident=60 * 72)
        self.assertIn("still matter", plan.note)
        self.assertTrue(plan.steps)

    def test_hold_gate_scales_with_risk(self):
        low = hold_gate(amount_sats=1_000, risk_score=0.05)
        self.assertEqual((low.action, low.hold_minutes), ("release", 0))
        mid = hold_gate(amount_sats=50_000, risk_score=0.45)
        self.assertEqual((mid.action, mid.hold_minutes), ("hold", 60))
        high = hold_gate(amount_sats=50_000, risk_score=0.65)
        self.assertEqual(high.hold_minutes, 240)
        self.assertGreater(high.hold_minutes, mid.hold_minutes)

    def test_hold_gate_freezes_critical_pressure_new_destination(self):
        v = hold_gate(amount_sats=900_000, risk_score=0.60,
                      new_destination=True, urgency_pressure=True,
                      balance_sats=1_000_000)
        self.assertEqual(v.action, "freeze")
        self.assertTrue(any("callback" in r for r in v.override_requires))

    def test_canary_tripwire_trips_on_reuse_only(self):
        canary = mint_canary("test7", campaign_id="camp-a")
        self.assertIn(".example", canary.artifact)
        quiet = canary_tripwire(canary, ["unrelated message"])
        self.assertFalse(quiet.tripped)
        tripped = canary_tripwire(
            canary, [f"send again to {canary.artifact} please"])
        self.assertTrue(tripped.tripped)
        self.assertIn("camp-a", tripped.note)

    def test_callback_test_freezes_unproven_identity(self):
        v = callback_test(claimed_identity="daughter-example",
                          known_channel="+1-known-example",
                          inbound_channel="+1-stranger-example")
        self.assertEqual(v.action, "freeze")
        self.assertTrue(any("known channel" in i for i in v.instructions))

    def test_callback_test_passes_code_word_or_signed_ask(self):
        ok = callback_test(claimed_identity="daughter-example",
                           known_channel="+1-known-example",
                           inbound_channel="+1-stranger-example",
                           code_word_ok=True)
        self.assertEqual(ok.action, "pass")
        ok2 = callback_test(claimed_identity="daughter-example",
                            known_channel="+1-known-example",
                            inbound_channel="+1-known-example",
                            signed_ask_ok=True)
        self.assertEqual(ok2.action, "pass")
        spoofed = callback_test(claimed_identity="bank-example",
                                known_channel="+1-known-example",
                                inbound_channel="+1-known-example")
        self.assertEqual(spoofed.action, "freeze")

    def test_rehearsal_scenarios_are_synthetic(self):
        for kind in ("fake-support", "deepfake-family", "qr-trap"):
            r = rehearsal_scenario(kind)
            self.assertTrue(r.synthetic)
            self.assertIn("SYNTHETIC DRILL", r.prompt)
            self.assertTrue(r.safe_actions and r.danger_actions)

    def test_rehearsal_scoring_pass_and_danger_fail(self):
        r = rehearsal_scenario("deepfake-family")
        good = score_rehearsal(r, list(r.safe_actions))
        self.assertTrue(good.passed)
        self.assertEqual(good.score, 1.0)
        bad = score_rehearsal(r, ["send immediately", "callback known number"])
        self.assertFalse(bad.passed)
        self.assertEqual(bad.score, 0.0)
        partial = score_rehearsal(r, ["slow down"])
        self.assertFalse(partial.passed)


if __name__ == "__main__":
    unittest.main()
