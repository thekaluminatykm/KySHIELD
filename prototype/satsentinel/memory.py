"""Shared-memory stores.

The engine talks to a small MemoryStore interface. Today that can be a local
JSON file (demo fallback) or no memory at all (baseline). The Meko adapter
implements the same interface against a client object with `remember` and
`search` methods, so wiring the real Meko MCP/REST client later is a
one-class change, not an engine rewrite.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from pathlib import Path
from typing import Any, Protocol


class MemoryStore(Protocol):
    name: str

    def remember(self, kind: str, summary: str, indicators: list[str], payload: dict[str, Any]) -> str:
        """Persist a memory record and return its id."""
        ...

    def search(self, indicators: list[str], limit: int = 8) -> list[dict[str, Any]]:
        """Return records sharing at least one indicator, best match first.

        Each record: {id, kind, summary, indicators, payload, matched_on, score}
        """
        ...

    def all_records(self) -> list[dict[str, Any]]:
        ...


def _score(record_indicators: list[str], query: list[str]) -> tuple[list[str], float]:
    matched = sorted(set(record_indicators) & set(query))
    if not matched:
        return [], 0.0
    # Fingerprint-grade indicators (phrase/destination) outweigh generic tags.
    weight = sum(2.0 if m.startswith(("phrase:", "dest:")) else 1.0 for m in matched)
    return matched, weight


class LocalJsonMemoryStore:
    """JSON-file backed shared memory. In-memory when path is None."""

    name = "local-json"

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._records: list[dict[str, Any]] = []
        if self.path and self.path.exists():
            self._records = json.loads(self.path.read_text(encoding="utf-8"))

    def remember(self, kind: str, summary: str, indicators: list[str], payload: dict[str, Any]) -> str:
        record_id = f"mem-{uuid.uuid4().hex[:10]}"
        self._records.append(
            {
                "id": record_id,
                "kind": kind,
                "summary": summary,
                "indicators": sorted(set(indicators)),
                "payload": payload,
            }
        )
        self._flush()
        return record_id

    def search(self, indicators: list[str], limit: int = 8) -> list[dict[str, Any]]:
        hits = []
        for record in self._records:
            matched, score = _score(record["indicators"], indicators)
            if matched:
                hits.append({**record, "matched_on": matched, "score": score})
        hits.sort(key=lambda h: h["score"], reverse=True)
        return hits[:limit]

    def all_records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def _flush(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._records, fh, indent=2)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


class NullMemoryStore:
    """Baseline mode: agents see each event in isolation. Nothing persists."""

    name = "none-baseline"

    def remember(self, kind: str, summary: str, indicators: list[str], payload: dict[str, Any]) -> str:
        return "not-stored"

    def search(self, indicators: list[str], limit: int = 8) -> list[dict[str, Any]]:
        return []

    def all_records(self) -> list[dict[str, Any]]:
        return []


class MekoClient(Protocol):
    """Minimal surface the real Meko MCP/REST client must provide."""

    def remember(self, datapack: str, kind: str, summary: str, indicators: list[str], payload: dict[str, Any]) -> str:
        ...

    def search(self, datapack: str, indicators: list[str], limit: int) -> list[dict[str, Any]]:
        ...


class MekoMemoryStore:
    """Adapter: same MemoryStore interface, backed by a Meko datapack.

    Construct with a connected client once Meko signup/datapack creation is
    done. Without a client it fails loudly instead of silently pretending
    memory was shared.
    """

    name = "meko"

    def __init__(self, datapack: str = "Ky SHIELD", client: MekoClient | None = None):
        self.datapack = datapack
        self.client = client

    def _require_client(self) -> MekoClient:
        if self.client is None:
            raise RuntimeError(
                "Meko client not connected yet. Sign up for Meko, create the "
                f"'{self.datapack}' datapack, and pass its MCP/REST client to "
                "MekoMemoryStore(client=...). Use LocalJsonMemoryStore until then."
            )
        return self.client

    def remember(self, kind: str, summary: str, indicators: list[str], payload: dict[str, Any]) -> str:
        return self._require_client().remember(self.datapack, kind, summary, sorted(set(indicators)), payload)

    def search(self, indicators: list[str], limit: int = 8) -> list[dict[str, Any]]:
        results = self._require_client().search(self.datapack, indicators, limit)
        normalized = []
        for record in results:
            matched, score = _score(record.get("indicators", []), indicators)
            normalized.append(
                {
                    "id": record.get("id", ""),
                    "kind": record.get("kind", ""),
                    "summary": record.get("summary", ""),
                    "indicators": record.get("indicators", []),
                    "payload": record.get("payload", {}),
                    "matched_on": record.get("matched_on", matched),
                    "score": record.get("score", score),
                }
            )
        return normalized

    def all_records(self) -> list[dict[str, Any]]:
        return self.search([], limit=1000)
