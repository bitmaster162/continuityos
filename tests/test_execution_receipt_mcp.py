"""Exercise both MCP transports with in-memory frames and no executor or state store."""

import io
import json
from dataclasses import asdict
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from continuityos import mcp_server as local, remote_mcp_server as remote
from continuityos.gate.broker import GateBroker, _execution_receipt_v2
from continuityos.gate.execution_receipt import ExpectedPreflight, read_mcp


REQUEST = "receipt-✓"
DIGEST = "a" * 64
ROUTES = (local, remote)


def frame(route, provider, *, profile="full", extra=None, rpc_id=31):
    """Only the server dispatch and JSON-RPC loop are live. All I/O is in memory."""
    name = "Server" if route is local else "RemoteServer"
    cls = getattr(route, name)
    server = object.__new__(cls)
    server.turns = 0
    server.tool_profile = profile
    server._gate_broker = provider
    request = {
        "jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
        "params": {"name": "execute_preflight", "arguments": {"request_id": REQUEST, **(extra or {})}},
    }
    output = io.StringIO()
    streams = SimpleNamespace(stdin=io.StringIO(json.dumps(request) + "\n"), stdout=output)
    with patch.object(route, name, return_value=server), patch.object(route, "sys", streams), \
            patch("sys.argv", ["receipt-test"]):
        route.main()
    return json.loads(output.getvalue())


def terminal(marker, code, cached, digest=DIGEST):
    attempt = {
        "phase": "TERMINAL",
        "execution_started_hash": "1" * 64 if marker else None,
        "terminal_kind": "execution_completed" if code == 0 else "execution_failed",
        "terminal_exit_code": code,
    }
    return GateBroker._terminal_result(
        REQUEST, GateBroker._key(REQUEST), digest, "ALLOW", attempt, cached,
    )


class TestReceiptMCP(TestCase):
    def setUp(self):
        self.pin = ExpectedPreflight.capture(REQUEST, {
            "state": "PREFLIGHTED", "reused": False, "decision": "ALLOW",
            "request_id": REQUEST, "request_key": GateBroker._key(REQUEST),
            "preflight_hash": DIGEST,
        })

    def transmit(self, route, body, expected, rpc_id=31):
        handle = Mock(return_value=body)
        provider = Mock(return_value=SimpleNamespace(execute_preflight=handle))
        reply = frame(route, provider, rpc_id=rpc_id)
        provider.assert_called_once_with()
        handle.assert_called_once_with(REQUEST)
        self.assertIs(reply["result"].get("isError", False), False)
        result = read_mcp(expected, rpc_id, reply)
        self.assertEqual(result.effect_state, "UNKNOWN_EFFECT")
        self.assertIs(result.effect_receipt_verified, False)
        self.assertIs(result.automatic_replay_authorized, False)
        self.assertIs(result.transport_idempotency_verified, False)
        return result

    def test_projected_process_results_survive_both_transports(self):
        for route in ROUTES:
            for marker, code, label in (
                (False, None, "NO_MARKER_NO_EXIT"), (True, None, "MARKER_NO_EXIT"),
                (True, 0, "EXIT_ZERO"), (True, 7, "EXIT_NONZERO"), (True, -9, "EXIT_NONZERO"),
            ):
                for cached in (False, True):
                    with self.subTest(route=route.__name__, marker=marker, code=code, cached=cached):
                        result = self.transmit(route, terminal(marker, code, cached), self.pin)
                        self.assertEqual(result.outcome, label)
                        self.assertEqual(result.source, "CACHED" if cached else "TERMINAL")
                        self.assertEqual(result.exit_code, code)

    def test_restart_uses_saved_expectation_even_when_rpc_id_changes(self):
        saved = json.dumps(asdict(self.pin))
        for route in ROUTES:
            with self.subTest(route=route.__name__):
                restored = ExpectedPreflight(**json.loads(saved))
                cached = terminal(True, 7, True)
                result = self.transmit(route, cached, restored, "after-restart")
                self.assertEqual((result.source, result.outcome, result.exit_code),
                                 ("CACHED", "EXIT_NONZERO", 7))
                wrong = terminal(True, 0, True, digest="b" * 64)
                for body, expected in ((wrong, restored), (cached, None)):
                    unknown = self.transmit(route, body, expected)
                    self.assertEqual(unknown.outcome, "UNKNOWN_BINDING")
                    self.assertIsNone(unknown.source)

    def test_known_request_can_be_held_without_a_confirmed_exit(self):
        body = {
            **GateBroker._held(REQUEST, GateBroker._key(REQUEST), ["pending"], DIGEST),
            **_execution_receipt_v2(),
            "stdout": "OK",
        }
        for route in ROUTES:
            with self.subTest(route=route.__name__):
                held = self.transmit(route, body, self.pin)
                self.assertEqual(held.outcome, "HELD")
                self.assertIsNone(held.source)
                self.assertIsNone(held.exit_code)
                wrong = dict(body, preflight_hash="b" * 64)
                self.assertEqual(self.transmit(route, wrong, self.pin).outcome, "HELD_UNBOUND")

    def test_lost_reply_or_late_frame_never_authorizes_replay(self):
        for route in ROUTES:
            with self.subTest(route=route.__name__):
                handle = Mock(return_value=terminal(True, 0, False))
                provider = Mock(return_value=SimpleNamespace(execute_preflight=handle))
                late = frame(route, provider, rpc_id=30)
                for reply in (None, late):
                    unknown = read_mcp(self.pin, 31, reply)
                    self.assertEqual(unknown.outcome, "UNKNOWN_TRANSPORT")
                    self.assertIsNone(unknown.source)
                    self.assertIs(unknown.automatic_replay_authorized, False)
                handle.assert_called_once_with(REQUEST)

    def test_unbound_initialization_hold_is_not_a_tool_error(self):
        for route in ROUTES:
            with self.subTest(route=route.__name__):
                provider = Mock(side_effect=RuntimeError("synthetic hold"))
                reply = frame(route, provider)
                provider.assert_called_once_with()
                self.assertIs(reply["result"].get("isError", False), False)
                held = read_mcp(self.pin, 31, reply)
                self.assertEqual(held.outcome, "HELD_UNBOUND")
                self.assertIsNone(held.source)
                self.assertIs(held.automatic_replay_authorized, False)

    def test_caller_cannot_supply_the_expected_hash(self):
        for route in ROUTES:
            with self.subTest(route=route.__name__):
                provider = Mock()
                reply = frame(route, provider, extra={"preflight_hash": DIGEST})
                provider.assert_not_called()
                self.assertIs(reply["result"]["isError"], True)
                self.assertIn("unexpected arguments", reply["result"]["content"][0]["text"])
                self.assertEqual(read_mcp(self.pin, 31, reply).outcome, "UNKNOWN_TRANSPORT")

    def test_readonly_route_does_not_reach_provider(self):
        provider = Mock()
        reply = frame(remote, provider, profile="chatgpt-pro-readonly")
        provider.assert_not_called()
        self.assertIs(reply["result"]["isError"], True)
        self.assertIn("hidden by remote tool profile", reply["result"]["content"][0]["text"])
        self.assertEqual(read_mcp(self.pin, 31, reply).outcome, "UNKNOWN_TRANSPORT")
