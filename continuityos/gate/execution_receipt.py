"""Read-only consumer for GateBroker v2. No broker, persistence or retry logic."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ExpectedPreflight:
    """Keep this snapshot per trusted broker and intended action across reconnects."""

    request_id: str
    preflight_hash: str
    decision: str

    def __post_init__(self):
        if (type(self.request_id) is not str or not 1 <= len(self.request_id) <= 256
                or type(self.preflight_hash) is not str
                or not re.fullmatch("[0-9a-f]{64}", self.preflight_hash)
                or self.preflight_hash == "0" * 64
                or self.decision not in ("ALLOW", "WARN", "REQUIRE_CONFIRMATION")):
            raise ValueError("invalid preflight identity or decision")
        self.request_id.encode("utf-8")

    @property
    def request_key(self) -> str:
        return hashlib.sha256(self.request_id.encode("utf-8")).hexdigest()

    @classmethod
    def capture(cls, request_id: str, preflight: dict, *, previous=None) -> ExpectedPreflight:
        """Capture only a trusted preflight_exec reply. This grants no permission."""
        if (type(preflight) is not dict or preflight.get("request_id") != request_id
                or preflight.get("state") not in ("PREFLIGHTED", "REUSED")
                or preflight.get("reused") is not (preflight["state"] == "REUSED")
                or "execution_receipt_schema" in preflight):
            raise ValueError("no usable preflight")
        pin = cls(request_id, preflight.get("preflight_hash"), preflight.get("decision"))
        if preflight.get("request_key") != pin.request_key or (
                previous is not None and previous != pin):
            raise ValueError("preflight identity changed")
        return pin


@dataclass(frozen=True)
class Observation:
    """A process outcome alone never closes a downstream task."""

    outcome: str
    source: str | None = None
    exit_code: int | None = None
    effect_state: str = field(default="UNKNOWN_EFFECT", init=False)
    effect_receipt_verified: bool = field(default=False, init=False)
    automatic_replay_authorized: bool = field(default=False, init=False)
    transport_idempotency_verified: bool = field(default=False, init=False)

    def __bool__(self):
        raise TypeError("inspect outcome and source explicitly")


def classify(expected: ExpectedPreflight | None, receipt: object) -> Observation:
    """Classify a decoded execute_preflight reply, retaining cache provenance."""
    r = receipt
    if type(r) is not dict or r.get("execution_receipt_schema") != (
            "continuityos.gate.execution-receipt.v2"):
        return Observation("UNKNOWN_SCHEMA")
    invalid = Observation("INVALID")
    if (r.get("effect_state") != "UNKNOWN_EFFECT"
            or r.get("effect_receipt_verified") is not False
            or r.get("automatic_replay_authorized") is not False
            or r.get("transport_idempotency_verified") is not False):
        return invalid
    bound = (isinstance(expected, ExpectedPreflight)
             and r.get("request_id") == expected.request_id
             and r.get("request_key") == expected.request_key
             and r.get("preflight_hash") == expected.preflight_hash)
    state = r.get("state")
    if state == "HELD":
        if (r.get("decision") != "HELD"
                or r.get("execution_evidence") != "NO_VERIFIED_TERMINAL_RECEIPT"
                or any(k not in r or r[k] is not None for k in (
                    "executed_basis", "execution_started_marker_present",
                    "process_exit_receipt_confirmed"))
                or any(k in r for k in ("executed", "cached", "exit_code", "terminal_kind"))):
            return invalid
        return Observation("HELD" if bound else "HELD_UNBOUND")
    if not bound:
        return Observation("UNKNOWN_BINDING")
    marker = r.get("execution_started_marker_present")
    code = r.get("exit_code")
    if (state not in ("TERMINAL", "CACHED") or r.get("cached") is not (state == "CACHED")
            or r.get("decision") != expected.decision
            or r.get("executed_basis") != "VALIDATED_TERMINAL_EXIT_RECEIPT"
            or type(marker) is not bool or "exit_code" not in r
            or (code is not None and type(code) is not int)):
        return invalid
    confirmed = code is not None
    if (r.get("executed") is not confirmed
            or r.get("process_exit_receipt_confirmed") is not confirmed
            or (confirmed and not marker)
            or r.get("terminal_kind") != (
                "execution_completed" if code == 0 else "execution_failed")):
        return invalid
    if confirmed:
        grade = "PROCESS_EXIT_RECEIPT"
        outcome = "EXIT_ZERO" if code == 0 else "EXIT_NONZERO"
    elif marker:
        grade, outcome = "START_MARKER_WITHOUT_PROCESS_EXIT", "MARKER_NO_EXIT"
    else:
        grade, outcome = "TERMINAL_WITHOUT_START_MARKER", "NO_MARKER_NO_EXIT"
    if r.get("execution_evidence") != grade:
        return invalid
    return Observation(outcome, state, code)


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def read_mcp(expected: ExpectedPreflight | None, rpc_id: int | str, reply: object) -> Observation:
    """Read the single text block emitted by the local and full remote MCP servers."""
    unknown = Observation("UNKNOWN_TRANSPORT")
    if (type(reply) is not dict or reply.get("jsonrpc") != "2.0" or "error" in reply
            or type(rpc_id) not in (int, str) or type(reply.get("id")) is not type(rpc_id)
            or reply["id"] != rpc_id):
        return unknown
    result = reply.get("result")
    if type(result) is not dict or result.get("isError", False) is not False:
        return unknown
    content = result.get("content")
    if (type(content) is not list or len(content) != 1 or type(content[0]) is not dict
            or content[0].get("type") != "text" or type(content[0].get("text")) is not str):
        return unknown
    try:
        body = json.loads(content[0]["text"], object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return unknown
    return classify(expected, body)
