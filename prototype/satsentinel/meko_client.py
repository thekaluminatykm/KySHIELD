"""Live Meko MCP client for Ky SHIELD (synthetic data only).

Memory add/search exist only on Meko's MCP server
(https://mcp.mekodata.ai/mcp), not the REST datapack API. This client
calls the registered custom.meko connector helper, which attaches the
credential as a surrogate; no raw API key ever enters this code, its
arguments, or its logs.

Verified live 2026-12-26 against datapack
<set MEKO_DATAPACK_ID env var> ("Ky SHIELD"): conversation_create,
memory_add and memory_search round-tripped a synthetic trace record.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

DATAPACK_ID = os.environ.get("MEKO_DATAPACK_ID", "")  # set your own datapack ID
DEFAULT_HELPER = Path.home() / "workspace/custom-connectors/custom.meko/bin/client.py"
RECORD_PREFIX = "KYSHIELD-RECORD "

Transport = Callable[[str, dict[str, Any]], dict[str, Any]]


def _subprocess_transport(helper: Path) -> Transport:
    def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(arguments, fh)
            args_path = fh.name
        try:
            proc = subprocess.run(
                [sys.executable, str(helper), "call-tool", "--name", tool,
                 "--arguments-file", args_path],
                capture_output=True, text=True, timeout=90,
            )
        finally:
            Path(args_path).unlink(missing_ok=True)
        if proc.returncode != 0:
            raise RuntimeError(f"Meko MCP {tool} failed: {proc.stderr.strip()[:500]}")
        envelope = json.loads(proc.stdout)
        if envelope.get("isError"):
            raise RuntimeError(f"Meko MCP {tool} returned isError: {str(envelope)[:500]}")
        for item in envelope.get("content", []):
            if item.get("type") == "text":
                return json.loads(item["text"])
        raise RuntimeError(f"Meko MCP {tool} returned no text content")

    return call


class MekoMcpClient:
    """Implements the MekoClient protocol used by MekoMemoryStore."""

    def __init__(
        self,
        datapack_id: str = DATAPACK_ID,
        agent_id: str = "ky-shield",
        session_id: str = "ky-shield-v04-live",
        helper: Path | None = None,
        transport: Transport | None = None,
    ):
        self.datapack_id = datapack_id
        self.agent_id = agent_id
        self.session_id = session_id
        self._call = transport or _subprocess_transport(helper or DEFAULT_HELPER)
        self._conversation_id: str | None = None

    def _conversation(self) -> str:
        if self._conversation_id is None:
            result = self._call("conversation_create", {
                "agent_id": self.agent_id,
                "session_id": self.session_id,
                "title": "Ky SHIELD shared memory (synthetic demo data only)",
                "datapack_id": self.datapack_id,
            })
            self._conversation_id = result["id"]
        return self._conversation_id

    def remember(self, datapack: str, kind: str, summary: str,
                 indicators: list[str], payload: dict[str, Any]) -> str:
        record = {"kind": kind, "summary": summary,
                  "indicators": indicators, "payload": payload}
        result = self._call("memory_add", {
            "text": RECORD_PREFIX + json.dumps(record, sort_keys=True),
            "conversation_id": self._conversation(),
            "agent_id": self.agent_id,
            "datapack_id": self.datapack_id,
            "metadata": json.dumps({"kind": kind, "indicators": indicators,
                                    "synthetic": True}),
        })
        return result["results"][0]["id"]

    def search(self, datapack: str, indicators: list[str],
               limit: int) -> list[dict[str, Any]]:
        query = "KYSHIELD-RECORD " + " ".join(indicators)
        result = self._call("memory_search", {
            "query": query,
            "conversation_id": self._conversation(),
            "agent_id": self.agent_id,
            "datapack_id": self.datapack_id,
            "limit": limit,
        })
        records = []
        for hit in result.get("results", []):
            text = hit.get("memory", "")
            if text.startswith(RECORD_PREFIX):
                try:
                    record = json.loads(text[len(RECORD_PREFIX):])
                except json.JSONDecodeError:
                    continue
                record["id"] = hit.get("id", "")
                records.append(record)
            else:
                meta = hit.get("metadata") or {}
                records.append({
                    "id": hit.get("id", ""),
                    "kind": meta.get("kind", ""),
                    "summary": text,
                    "indicators": meta.get("indicators", []),
                    "payload": {},
                })
        return records
