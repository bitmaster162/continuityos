"""Synthetic consumer cases only. No process, ledger, network or broker."""

import json
import unittest
from dataclasses import FrozenInstanceError

from continuityos.gate.execution_receipt import ExpectedPreflight, classify, read_mcp


PREFLIGHT = {
    "request_id": "abc",
    "request_key": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "preflight_hash": "a" * 64,
    "decision": "ALLOW", "state": "PREFLIGHTED", "reused": False,
}
BASE = {
    **PREFLIGHT, "execution_receipt_schema": "continuityos.gate.execution-receipt.v2",
    "effect_state": "UNKNOWN_EFFECT", "effect_receipt_verified": False,
    "automatic_replay_authorized": False, "transport_idempotency_verified": False,
}
HELD = {
    **BASE, "state": "HELD", "decision": "HELD", "executed_basis": None,
    "execution_started_marker_present": None, "process_exit_receipt_confirmed": None,
    "execution_evidence": "NO_VERIFIED_TERMINAL_RECEIPT",
}
OK = {
    **BASE, "state": "TERMINAL", "cached": False, "executed": True,
    "executed_basis": "VALIDATED_TERMINAL_EXIT_RECEIPT",
    "execution_started_marker_present": True, "process_exit_receipt_confirmed": True,
    "execution_evidence": "PROCESS_EXIT_RECEIPT",
    "exit_code": 0, "terminal_kind": "execution_completed",
}
FAILED = {**OK, "exit_code": 7, "terminal_kind": "execution_failed"}
MARKER = {
    **FAILED, "exit_code": None, "executed": False, "process_exit_receipt_confirmed": False,
    "execution_evidence": "START_MARKER_WITHOUT_PROCESS_EXIT",
}
NO_START = {
    **MARKER, "execution_started_marker_present": False,
    "execution_evidence": "TERMINAL_WITHOUT_START_MARKER",
}


def wire(body):
    return {"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": json.dumps(body)}],
    }}


class TestConsumer(unittest.TestCase):
    def setUp(self):
        self.pin = ExpectedPreflight.capture("abc", PREFLIGHT)

    def check(self, value, outcome, source=None, code=None):
        self.assertEqual((value.outcome, value.source, value.exit_code), (outcome, source, code))
        self.assertEqual(value.effect_state, "UNKNOWN_EFFECT")
        self.assertIs(value.effect_receipt_verified, False)
        self.assertIs(value.automatic_replay_authorized, False)
        self.assertIs(value.transport_idempotency_verified, False)
        with self.assertRaises(TypeError):
            bool(value)

    def test_snapshot_survives_reconnect_and_conflict(self):
        original = PREFLIGHT.copy()
        saved = ExpectedPreflight.capture("abc", original)
        original["preflight_hash"] = "b" * 64
        self.assertEqual(saved, self.pin)
        with self.assertRaises(FrozenInstanceError):
            saved.preflight_hash = "b" * 64
        reuse = dict(PREFLIGHT, state="REUSED", reused=True)
        self.assertEqual(ExpectedPreflight.capture("abc", reuse, previous=saved), saved)
        for bad in (OK, HELD, dict(PREFLIGHT, state="HELD", decision="HELD"),
                    dict(reuse, preflight_hash="b" * 64), dict(reuse, decision="WARN"),
                    dict(PREFLIGHT, request_key="b" * 64), dict(PREFLIGHT, request_id="other"),
                    dict(PREFLIGHT, decision="HOLD"), dict(PREFLIGHT, reused=0),
                    dict(PREFLIGHT, preflight_hash="0" * 64),
                    dict(PREFLIGHT, preflight_hash="A" * 64), dict(PREFLIGHT, preflight_hash=None)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ExpectedPreflight.capture("abc", bad, previous=saved)

    def test_first_and_cached_keep_original_outcome(self):
        for body, label in ((OK, "EXIT_ZERO"), (FAILED, "EXIT_NONZERO"),
                            (dict(FAILED, exit_code=-9), "EXIT_NONZERO"),
                            (MARKER, "MARKER_NO_EXIT"), (NO_START, "NO_MARKER_NO_EXIT")):
            for state in ("TERMINAL", "CACHED"):
                sample = dict(body, state=state, cached=state == "CACHED")
                with self.subTest(label=label, state=state, code=body["exit_code"]):
                    self.check(classify(self.pin, sample), label, state, body["exit_code"])
                    self.check(read_mcp(self.pin, 1, wire(sample)), label, state, body["exit_code"])
                    self.check(classify(None, sample), "UNKNOWN_BINDING")
                    for field in ("request_id", "request_key", "preflight_hash"):
                        bad = dict(sample, **{field: "b" * 64})
                        self.check(read_mcp(self.pin, 1, wire(bad)), "UNKNOWN_BINDING")
                        del bad[field]
                        self.check(classify(self.pin, bad), "UNKNOWN_BINDING")

    def test_unconfirmed_does_not_mean_false_or_safe_to_repeat(self):
        self.check(read_mcp(self.pin, 1, wire(HELD)), "HELD")
        for digest in (None, "b" * 64):
            self.check(classify(self.pin, dict(HELD, preflight_hash=digest)), "HELD_UNBOUND")
        self.check(classify(None, HELD), "HELD_UNBOUND")
        for key in ("executed", "cached", "exit_code", "terminal_kind"):
            self.check(classify(self.pin, dict(HELD, **{key: False})), "INVALID")
        for key in ("executed_basis", "execution_started_marker_present", "process_exit_receipt_confirmed"):
            bad = HELD.copy()
            del bad[key]
            self.check(classify(self.pin, bad), "INVALID")

    def test_contradictions_and_untrusted_effect_claims(self):
        for key, value in (
            ("executed", 1), ("executed", False), ("process_exit_receipt_confirmed", False),
            ("execution_started_marker_present", False), ("executed_basis", None),
            ("cached", 0), ("cached", True), ("state", "CACHED"), ("decision", "WARN"),
            ("exit_code", False), ("exit_code", 0.0), ("exit_code", "0"), ("exit_code", 7),
            ("terminal_kind", "execution_failed"), ("execution_evidence", "unknown"),
            ("effect_state", "SUCCESS"), ("effect_receipt_verified", True),
            ("automatic_replay_authorized", True), ("transport_idempotency_verified", True),
        ):
            with self.subTest(key=key, value=value):
                self.check(read_mcp(self.pin, 1, wire(dict(OK, **{key: value}))), "INVALID")
        self.check(classify(self.pin, dict(MARKER, executed=True)), "INVALID")
        self.check(classify(self.pin, dict(FAILED, exit_code=0)), "INVALID")
        self.check(classify(self.pin, dict(OK, execution_receipt_schema="v1")), "UNKNOWN_SCHEMA")
        self.check(classify(self.pin, PREFLIGHT), "UNKNOWN_SCHEMA")
        for key in ("exit_code", "effect_receipt_verified", "automatic_replay_authorized"):
            bad = MARKER.copy()
            del bad[key]
            self.check(classify(self.pin, bad), "INVALID")

    def test_transport_never_implies_success(self):
        rpc = wire(OK)
        for bad in (None, {}, dict(rpc, id=True), dict(rpc, id=2), dict(rpc, error={}),
                    dict(rpc, result=dict(rpc["result"], isError=True)),
                    dict(rpc, result={"content": []}),
                    dict(rpc, result={"content": rpc["result"]["content"] * 2})):
            self.check(read_mcp(self.pin, 1, bad), "UNKNOWN_TRANSPORT")
        for text in ("oops", '{"executed":true,"executed":false}'):
            bad = wire(OK)
            bad["result"]["content"][0]["text"] = text
            self.check(read_mcp(self.pin, 1, bad), "UNKNOWN_TRANSPORT")
