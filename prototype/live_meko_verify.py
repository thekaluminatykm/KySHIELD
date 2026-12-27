#!/usr/bin/env python3
"""Live Meko write/read verification with synthetic data only.

Writes one synthetic decision trace through MekoMemoryStore +
MekoMcpClient into the Ky SHIELD datapack, then searches it back by
indicator and prints the round-trip. No real data, no raw key.
"""
import json
import uuid

from satsentinel.meko_client import MekoMcpClient
from satsentinel.memory import MekoMemoryStore

marker = f"phrase:synthetic-live-{uuid.uuid4().hex[:8]}"
store = MekoMemoryStore(datapack="Ky SHIELD", client=MekoMcpClient(
    session_id="ky-shield-v04-live-verify-20261226"))
record_id = store.remember(
    "decision",
    "Synthetic live verification: disguised seed-phrase alert frozen by MIRROR/CITADEL.",
    [marker, "dest:seed-verify.example"],
    {"decision": "freeze", "synthetic": True, "specialists": ["MIRROR", "CITADEL"]},
)
hits = store.search([marker, "dest:seed-verify.example"], limit=5)
match = [h for h in hits if h["id"] == record_id]
print(json.dumps({"written_id": record_id, "marker": marker,
                  "hits": len(hits), "round_trip_match": bool(match),
                  "matched_on": match[0]["matched_on"] if match else []}, indent=2))
raise SystemExit(0 if match else 1)
