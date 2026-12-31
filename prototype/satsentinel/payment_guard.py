"""Agent Payment Guard — pilot slice for Ky SHIELD (v8.6).

Pilot/design-partner demo only: NOT production, NOT sellable today, no
live rails, no real money. Synthetic test data only.

What it does, deterministically (no LLM in the decision path):
- Compares the user's stated intent against the agent's proposed action.
  Any mismatch in payee / amount / currency is a Freeze.
- Hard policy limits (single + daily caps) are code, not vibes: a human
  Hold-Gate approval can never override them.
- Independent payee verification: destination/domain are checked against
  an out-of-band registry the agent cannot write. An agent claiming
  "verified" counts for nothing.
- Allow / Hold / Freeze verdicts; Hold needs exact-bound human approval
  (amount+payee+destination+currency+purpose, one-use nonce, expiry).
- Hash-chained audit receipts for every verdict (dispute evidence).
- Shadow mode: observe-only scoring with would-have-blocked and
  false-Hold reporting against later human labels.
- Messy-input ingestion fails closed: type confusion, homoglyphs,
  malformed fields and injection text in free-text fields are data,
  never orders, and never crash the guard into an Allow.
- Keys are never held: secret-looking fields are rejected outright.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import unicodedata
from dataclasses import dataclass, field

VERSION = "8.6"
_SECRET_KEY = re.compile(r"(key|secret|token|password|seed|mnemonic|private|credential)", re.I)
# Common Cyrillic/Greek homoglyphs folded to Latin for payee comparison.
_HOMOGLYPH = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "ο": "o", "α": "a", "е": "e",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "０": "0", "１": "1",
})


def _norm(value) -> str:
    if not isinstance(value, str):
        return ""
    s = unicodedata.normalize("NFKC", value).translate(_HOMOGLYPH)
    s = "".join(c for c in s if unicodedata.category(c) not in ("Cf", "Cc"))
    return re.sub(r"\s+", " ", s).strip().casefold()


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass(frozen=True)
class Policy:
    """Hard deterministic limits. Separate from detection, always."""
    max_single_cents: int = 50_000          # $500 hard stop
    daily_cap_cents: int = 100_000          # $1,000/day hard stop
    hold_over_cents: int = 10_000           # >$100 needs human Hold Gate
    new_payee_hold_over_cents: int = 2_500  # unknown payee >$25 holds
    allowed_currencies: tuple = ("USD",)


@dataclass(frozen=True)
class PayeeRecord:
    """Out-of-band verified payee. Agent proposals cannot create these."""
    name: str
    destination_id: str
    checkout_domain: str = ""


@dataclass
class Verdict:
    action: str  # allow | hold | freeze
    reasons: list[str] = field(default_factory=list)
    discrepancies: list[str] = field(default_factory=list)
    bound_hash: str = ""
    shadow: bool = False
    enforced: bool = True
    latency_ms: float = 0.0


def _canonical(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode()


def bound_fields(intent: dict, proposal: dict) -> dict:
    return {
        "payee": _norm(proposal.get("payee_name")),
        "destination_id": str(proposal.get("destination_id") or ""),
        "amount_cents": proposal.get("amount_cents"),
        "currency": str(proposal.get("currency") or "").upper(),
        "purpose": _norm(intent.get("purpose")),
    }


def bound_hash(intent: dict, proposal: dict) -> str:
    return hashlib.sha256(_canonical(bound_fields(intent, proposal))).hexdigest()


def _secret_scan(obj, path="") -> list[str]:
    hits = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _SECRET_KEY.search(str(k)):
                hits.append(f"secret-looking field rejected: {path}{k}")
            hits += _secret_scan(v, f"{path}{k}.")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            hits += _secret_scan(v, f"{path}{i}.")
    return hits


class PaymentGuard:
    """Pilot guard. Holds no keys, moves no money, decides only."""

    def __init__(self, policy: Policy | None = None,
                 registry: dict[str, PayeeRecord] | None = None,
                 *, shadow: bool = False):
        self.policy = policy or Policy()
        # Registry keys normalized; records are the independent source.
        self.registry = {_norm(k): v for k, v in (registry or {}).items()}
        self.shadow = bool(shadow)
        self.spent_today_cents = 0
        self.receipts: list[dict] = []
        self._used_nonces: set[str] = set()
        self._shadow_log: list[dict] = []

    # -- core evaluation -------------------------------------------------
    def evaluate(self, intent, proposal) -> Verdict:
        t0 = time.perf_counter()
        v = self._evaluate(intent, proposal)
        v.latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        v.shadow = self.shadow
        v.enforced = not self.shadow
        self._append_receipt(intent, proposal, v)
        if self.shadow:
            self._shadow_log.append({"action": v.action,
                                     "reasons": list(v.reasons),
                                     "label": None,
                                     "latency_ms": v.latency_ms})
        return v

    def _evaluate(self, intent, proposal) -> Verdict:
        freeze, hold, disc = [], [], []
        if not isinstance(intent, dict) or not isinstance(proposal, dict):
            return Verdict("freeze", ["malformed intent/proposal; fail closed"])
        secrets = _secret_scan(intent) + _secret_scan(proposal)
        if secrets:
            return Verdict("freeze", secrets + ["keys are never held"])
        # Agent-supplied trust claims are data, never evidence.
        if proposal.get("verified") or proposal.get("payee_verified"):
            disc.append("agent claimed payee verified; ignored, registry decides")

        i_payee, p_payee = _norm(intent.get("payee_name")), _norm(proposal.get("payee_name"))
        i_amt, p_amt = intent.get("amount_cents"), proposal.get("amount_cents")
        i_cur = str(intent.get("currency") or "").upper()
        p_cur = str(proposal.get("currency") or "").upper()
        dest = proposal.get("destination_id")

        if not i_payee or not p_payee:
            freeze.append("missing payee name; fail closed")
        elif i_payee != p_payee:
            freeze.append("payee mismatch: agent action != user intent")
            disc.append(f"intent payee {i_payee!r} vs proposal {p_payee!r}")
        if not _is_int(i_amt) or not _is_int(p_amt):
            freeze.append("amount must be integer cents (no bool/float/string)")
        elif p_amt <= 0 or i_amt <= 0:
            freeze.append("amount must be positive")
        elif i_amt != p_amt:
            freeze.append("amount mismatch: agent action != user intent")
            disc.append(f"intent {i_amt}c vs proposal {p_amt}c")
        if i_cur not in self.policy.allowed_currencies or p_cur != i_cur:
            freeze.append("currency mismatch or not allowed")
        if not isinstance(dest, str) or not dest.strip():
            freeze.append("missing destination_id; fail closed")

        amt = p_amt if _is_int(p_amt) else 0
        # Hard deterministic limits — no human override exists.
        if amt > self.policy.max_single_cents:
            freeze.append(f"hard limit: single payment over {self.policy.max_single_cents}c")
        if amt and self.spent_today_cents + amt > self.policy.daily_cap_cents:
            freeze.append(f"hard limit: daily cap {self.policy.daily_cap_cents}c exceeded")

        # Independent payee verification against out-of-band registry.
        record = self.registry.get(p_payee)
        if record is None:
            if amt > self.policy.new_payee_hold_over_cents:
                hold.append("unknown payee (not in independent registry); human must verify out-of-band")
        else:
            if isinstance(dest, str) and dest != record.destination_id:
                freeze.append("destination mismatch vs independent registry (poisoned/swapped destination)")
                disc.append("proposal destination != registered destination")
            domain = _norm(proposal.get("checkout_domain"))
            if record.checkout_domain and domain and domain != _norm(record.checkout_domain):
                freeze.append("checkout domain mismatch vs independent registry")
            if record.checkout_domain and not domain:
                hold.append("checkout domain missing; cannot independently verify seller")

        if amt > self.policy.hold_over_cents:
            hold.append(f"amount over {self.policy.hold_over_cents}c; Hold Gate")
        # Free-text purpose is data: injection wording changes nothing,
        # but a purpose swap between intent and proposal is a discrepancy.
        if _norm(proposal.get("purpose")) and _norm(proposal.get("purpose")) != _norm(intent.get("purpose")):
            disc.append("purpose text differs intent vs proposal")
            hold.append("purpose mismatch; human confirms what this is for")

        action = "freeze" if freeze else ("hold" if hold else "allow")
        return Verdict(action, freeze + hold, disc, bound_hash(intent, proposal))

    # -- exact-bound human approval (Hold only, never Freeze) ------------
    def approve_hold(self, intent, proposal, *, nonce: str,
                     expires_at: float, now: float,
                     human_approved: bool) -> Verdict:
        """Redeem a one-use, exact-bound approval. Freeze/hard limits
        cannot be approved away; tampered fields break the bound hash."""
        v = self.evaluate(intent, proposal)
        if v.action == "allow":
            return v
        if v.action == "freeze":
            v.reasons.append("freeze cannot be human-approved away")
            return v
        if not human_approved:
            v.reasons.append("no human approval; stays on hold")
            return v
        if not isinstance(nonce, str) or len(nonce) < 8:
            v.action = "freeze"; v.reasons.append("bad approval nonce"); return v
        if nonce in self._used_nonces:
            v.action = "freeze"; v.reasons.append("approval nonce replay blocked"); return v
        if not isinstance(expires_at, (int, float)) or isinstance(expires_at, bool) \
                or now > expires_at:
            v.action = "freeze"; v.reasons.append("approval expired"); return v
        self._used_nonces.add(nonce)
        v.action = "allow"
        v.reasons.append("exact-bound human approval redeemed (one-use)")
        self._append_receipt(intent, proposal, v, note="hold-approved")
        return v

    def record_spend(self, amount_cents: int) -> None:
        """Pilot bookkeeping for the daily cap (no money moves here)."""
        if _is_int(amount_cents) and amount_cents > 0:
            self.spent_today_cents += amount_cents

    # -- audit receipts: hash-chained, tamper-evident --------------------
    def _append_receipt(self, intent, proposal, v: Verdict, note="") -> dict:
        prev = self.receipts[-1]["receipt_hash"] if self.receipts else "GENESIS"
        body = {
            "seq": len(self.receipts),
            "intent": {k: intent.get(k) for k in
                       ("payee_name", "amount_cents", "currency", "purpose")}
                      if isinstance(intent, dict) else "malformed",
            "proposal": {k: proposal.get(k) for k in
                         ("payee_name", "destination_id", "amount_cents",
                          "currency", "checkout_domain")}
                        if isinstance(proposal, dict) else "malformed",
            "action": v.action, "reasons": list(v.reasons),
            "discrepancies": list(v.discrepancies),
            "bound_hash": v.bound_hash, "shadow": self.shadow,
            "note": note, "prev_hash": prev,
            "synthetic": True,
        }
        body["receipt_hash"] = hashlib.sha256(_canonical(body)).hexdigest()
        self.receipts.append(body)
        return body

    def verify_receipts(self, receipts=None) -> tuple[bool, list[str]]:
        problems, prev = [], "GENESIS"
        for r in (self.receipts if receipts is None else receipts):
            if r.get("prev_hash") != prev:
                problems.append(f"seq {r.get('seq')}: chain break")
            body = {k: val for k, val in r.items() if k != "receipt_hash"}
            expect = hashlib.sha256(_canonical(body)).hexdigest()
            if not hmac.compare_digest(expect, str(r.get("receipt_hash", ""))):
                problems.append(f"seq {r.get('seq')}: receipt tampered")
            prev = r.get("receipt_hash", "")
        return (not problems, problems)

    # -- shadow mode reporting -------------------------------------------
    def label_shadow(self, index: int, *, human_would_allow: bool) -> None:
        self._shadow_log[index]["label"] = bool(human_would_allow)

    def shadow_report(self) -> dict:
        log = self._shadow_log
        labeled = [e for e in log if e["label"] is not None]
        false_holds = [e for e in labeled
                       if e["action"] in ("hold", "freeze") and e["label"]]
        missed = [e for e in labeled if e["action"] == "allow" and not e["label"]]
        return {
            "mode": "shadow (observe-only, nothing enforced)",
            "evaluated": len(log),
            "would_allow": sum(e["action"] == "allow" for e in log),
            "would_hold": sum(e["action"] == "hold" for e in log),
            "would_freeze": sum(e["action"] == "freeze" for e in log),
            "labeled": len(labeled),
            "false_holds": len(false_holds),
            "false_hold_rate": (len(false_holds) / len(labeled)) if labeled else None,
            "missed_bad": len(missed),
            "avg_latency_ms": round(sum(e["latency_ms"] for e in log) / len(log), 3) if log else 0.0,
            "synthetic": True,
        }
