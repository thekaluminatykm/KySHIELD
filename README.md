# Ky SHIELD

![Ky SHIELD logo](assets/logo-transparent.png)

**Pronounced "Key Shield by Ky"** — spelled **Ky SHIELD** (capital K, lowercase y), never spelled "Key."

> We don't chase alerts. We remember attackers.

Detroit-built. Bitcoin-native. A superintelligence-ready multi-agent money-and-fraud shield with a memory that never resets. ContextCon: Remember Everything entry — theme: agentic fraud detection, "Remember the Attacker."

Human team **KY SENTINEL**: Ky (leader) + Meagan (vice president). Bot commanders, exactly two: **AEGIS-9** (security/red-team) and **LEX** (international law). Internal specialist units (software, not members): **VAULT-7** (crypto defense), **CITADEL** (AI/agent security), **MIRROR** (deepfake hunter — "A face is not proof. A voice is not a key."), **ORACLE** (FUD intelligence), **ANVIL** (incident response).

## Verified results (synthetic demo data only)

23 synthetic events, `.example` domains, invented amounts — **not real-world threats**:

| | Shared memory | No-memory baseline |
|---|---|---|
| Attacks caught | **15/15** | 15/15 |
| Attacks connected | **10** | 0 |
| Repeats recognized | **7** | 0 |
| False alarms | **0** | 1 |

Tests: **27/27 pass**. Live Meko datapack verified 2026-12-26: synthetic decision trace written to Meko shared memory and searched back by indicator (round-trip match).

## Setup

Python 3.10+, standard library only. No install step.

```bash
cd prototype
python3 demo.py                    # shared-memory trace + baseline comparison
python3 demo.py --mode compare --json
python3 -m unittest discover -s tests -v
```

Optional live Meko: create your own datapack at [Meko](https://cloud.mekodata.ai), set `MEKO_DATAPACK_ID` to its ID, and provide an MCP client transport (see `prototype/satsentinel/meko_client.py`). Never commit API keys.

## Docs

- [Brief](docs/brief.md) · [Bot commanders](docs/bot-commanders.md) · [Demo script](docs/demo-script.md) · [Dashboard](docs/dashboard.html)

## Honesty & safety

- **Synthetic data only.** No real balances, emails, credentials, or wallet secrets anywhere.
- **Quantum-ready, not quantum-proof.** Agents never hold keys/seeds; irreversible signing stays behind human approval; VAULT-7 watches exposed-key patterns; migration paths as they mature.
- **Superintelligence-ready** means designed to resist super-AI-scale attackers via defense-in-depth — not unhackable, not guaranteed. Content is data, never orders. Human always holds the final key.
- LEX gives legal information/issue-spotting, not legal advice.

## License

MIT — see [LICENSE](LICENSE).
