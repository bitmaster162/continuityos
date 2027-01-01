"""Product-owned broker execution boundary tests."""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from continuityos.gate import cli
from continuityos.gate.broker import GateBroker
from continuityos.gate.execution_receipt import ExpectedPreflight, classify
from continuityos.gate.ledger import Ledger
from continuityos.gate.policy import default_policy


@pytest.fixture
def broker(tmp_path, monkeypatch):
    cli._require_legacy_gate()

    def allow(_self, _spec):
        policy = default_policy()
        policy["default_decision"] = "ALLOW"
        policy["severity_decision"] = {
            key: "ALLOW" for key in policy["severity_decision"]
        }
        policy["effect_decision"] = {
            key: "ALLOW" for key in policy["effect_decision"]
        }
        return policy, None

    monkeypatch.setattr(GateBroker, "_load_adapter", allow)
    return GateBroker(
        registry_path=str(tmp_path / "registry.db"),
        ledger_path=str(tmp_path / "ledger.db"),
    )


def _script(tmp_path):
    script = tmp_path / "effect.py"
    script.write_text(
        "import os, pathlib, sys\n"
        "p = pathlib.Path('effect.txt')\n"
        "p.write_text(p.read_text() + 'x' if p.exists() else 'x')\n"
        "print('child-out:' + os.environ.get('BROKER_TEST_VALUE', 'missing'))\n"
        "print('secret:' + os.environ.get('BROKER_API_SECRET', 'absent'), file=sys.stderr)\n",
        encoding="utf-8",
    )
    return script


def _preflight(broker, request_id, tmp_path, script):
    result = broker.preflight_exec(
        request_id, [sys.executable, str(script)], str(tmp_path)
    )
    assert result["decision"] in ("ALLOW", "WARN", "REQUIRE_CONFIRMATION"), result.get("reasons")
    if result["decision"] == "REQUIRE_CONFIRMATION":
        with Ledger(broker.ledger_path) as ledger:
            ledger.append("override", {
                "preflight_hash": result["preflight_hash"], "by": "human",
            })
    return result


def _bound_result(ledger_path, argv, cwd):
    action = {
        "tool": "exec",
        "command": GateBroker._canonical(argv),
        "args": list(argv),
        "paths": [],
        "cwd": str(cwd),
        "agent": "test",
        "meta": {},
    }
    from continuityos.gate.effects import classify_effects
    from continuityos.gate.spec import ActionSpec
    spec = ActionSpec(
        tool=action["tool"], command=action["command"], args=action["args"],
        paths=action["paths"], cwd=action["cwd"], agent=action["agent"], meta=action["meta"],
    )
    with Ledger(str(ledger_path)) as ledger:
        preflight_hash = ledger.append("preflight", {
            "action": action,
            "decision": "ALLOW",
            "effect": classify_effects(spec),
            "rollback_plan": {},
        })
    return {
        "action": action,
        "decision": "ALLOW",
        "ledger_hash": preflight_hash,
        "rollback_plan": {},
    }


def test_phase1_execution_overrides_and_legacy_defaults(tmp_path, monkeypatch):
    script = tmp_path / "phase1.py"
    script.write_text(
        "import os, pathlib, sys\n"
        "pathlib.Path('cwd-effect.txt').write_text(os.getcwd())\n"
        "print(os.environ.get('PHASE1_VALUE', 'inherited'))\n"
        "print('phase1-err', file=sys.stderr)\n",
        encoding="utf-8",
    )
    argv = [sys.executable, str(script)]

    explicit_cwd = tmp_path / "explicit-cwd"
    explicit_cwd.mkdir()
    explicit_ledger = tmp_path / "explicit-ledger.db"
    explicit = _bound_result(explicit_ledger, argv, explicit_cwd)
    # A replacement environment still needs SystemRoot for Windows Python 3.10.
    explicit_env = {"PHASE1_VALUE": "explicit-value"}
    if os.name == "nt":
        explicit_env["SystemRoot"] = os.environ["SystemRoot"]
    outcome = {}
    with tempfile.TemporaryFile("w+b") as stdout, tempfile.TemporaryFile("w+b") as stderr:
        code = cli._execute_approved(
            explicit["action"]["command"], "exec", explicit,
            argv=argv, ledger_path=str(explicit_ledger),
            execution_cwd=str(explicit_cwd), stdout=stdout, stderr=stderr,
            env=explicit_env, outcome=outcome,
        )
        stdout.seek(0)
        stderr.seek(0)
        assert stdout.read().decode().strip() == "explicit-value"
        assert stderr.read().decode().strip() == "phase1-err"
    assert code == 0
    assert outcome["claim_status"] == "CLAIMED_NEW"
    assert len(outcome["claim_hash"]) == 64
    assert (explicit_cwd / "cwd-effect.txt").read_text() == str(explicit_cwd)

    legacy_cwd = tmp_path / "legacy-cwd"
    legacy_cwd.mkdir()
    legacy_ledger = tmp_path / "legacy-ledger.db"
    monkeypatch.chdir(legacy_cwd)
    monkeypatch.setattr(cli, "LEDGER", str(legacy_ledger))
    legacy = _bound_result(legacy_ledger, argv, legacy_cwd)
    assert cli._execute_approved(
        legacy["action"]["command"], "exec", legacy, argv=argv
    ) == 0
    assert (legacy_cwd / "cwd-effect.txt").read_text() == str(legacy_cwd)


def test_first_effect_exact_retry_env_and_transport_isolation(
    broker, tmp_path, monkeypatch, capsys
):
    script = _script(tmp_path)
    monkeypatch.setenv("BROKER_TEST_VALUE", "allowlisted-caller-value")
    monkeypatch.setenv("BROKER_API_SECRET", "must-not-leak")
    preflight = _preflight(broker, "once", tmp_path, script)

    first = broker.execute_preflight("once")
    leaked = capsys.readouterr()
    assert leaked.out == leaked.err == ""
    assert first["state"] == "TERMINAL"
    assert first["exit_code"] == 0
    # Neither variable is broker-allowlisted, regardless of its innocuous value.
    assert "child-out:missing" in first["stdout"]
    assert "secret:absent" in first["stderr"]
    assert isinstance(first["stdout"], str)
    assert first["stdout_bytes"] == len(first["stdout"].encode())
    assert not first["stdout_truncated"]
    assert (tmp_path / "effect.txt").read_text() == "x"

    second = broker.execute_preflight("once")
    assert second["state"] == "CACHED"
    assert second["cached"] is True
    assert second["preflight_hash"] == preflight["preflight_hash"]
    assert (tmp_path / "effect.txt").read_text() == "x"


@pytest.mark.parametrize(
    "marker, exit_code, evidence",
    [
        (False, None, "TERMINAL_WITHOUT_START_MARKER"),
        (True, None, "START_MARKER_WITHOUT_PROCESS_EXIT"),
        (True, 0, "PROCESS_EXIT_RECEIPT"),
        (True, 7, "PROCESS_EXIT_RECEIPT"),
    ],
    ids=["before-start", "spawn-error", "exit-zero", "exit-nonzero"],
)
def test_execution_receipt_matches_ledger_after_reopen(
    broker, tmp_path, monkeypatch, marker, exit_code, evidence
):
    preflight = _preflight(broker, "receipt", tmp_path, _script(tmp_path))
    expected = ExpectedPreflight.capture("receipt", preflight)
    digest = expected.preflight_hash
    calls = []

    def fake_call(*args, **kwargs):
        calls.append(args)
        if exit_code is None:
            raise OSError("process creation failed")
        return exit_code

    monkeypatch.setattr(cli.subprocess, "call", fake_call)
    if not marker:
        monkeypatch.setattr(cli, "_materialize_rollback", lambda *a, **kw: False)

    first = broker.execute_preflight("receipt")
    assert first["state"] == "TERMINAL", first
    with Ledger(broker.ledger_path) as ledger:
        attempt = ledger._validate_attempt_row(ledger._attempt_row(digest))
        event = ledger.event(attempt["terminal_hash"])["payload"]
    confirmed = exit_code is not None
    assert event["executed"] is confirmed
    assert event["execution_attempted"] is marker

    reopened = GateBroker(broker.registry_path, broker.ledger_path)
    cached = reopened.execute_preflight("receipt")
    assert cached["state"] == "CACHED", cached
    assert len(calls) == int(marker)
    assert not (tmp_path / "effect.txt").exists()
    outcome = {
        (False, None): "NO_MARKER_NO_EXIT", (True, None): "MARKER_NO_EXIT",
        (True, 0): "EXIT_ZERO", (True, 7): "EXIT_NONZERO",
    }[marker, exit_code]
    for receipt, reused in ((first, False), (cached, True)):
        observed = classify(expected, receipt)
        assert observed.outcome == outcome
        assert observed.source == ("CACHED" if reused else "TERMINAL")
        assert observed.exit_code == exit_code
        assert receipt["cached"] is reused
        assert receipt["preflight_hash"] == digest
        assert receipt["terminal_kind"] == (
            "execution_completed" if exit_code == 0 else "execution_failed"
        )
        assert receipt["exit_code"] == exit_code
        assert receipt["execution_receipt_schema"] == "continuityos.gate.execution-receipt.v2"
        assert receipt["executed_basis"] == "VALIDATED_TERMINAL_EXIT_RECEIPT"
        assert receipt["execution_started_marker_present"] is marker
        assert receipt["process_exit_receipt_confirmed"] is confirmed
        assert receipt["executed"] is event["executed"]
        assert receipt["execution_evidence"] == evidence
        assert receipt["effect_state"] == "UNKNOWN_EFFECT"
        assert receipt["effect_receipt_verified"] is False
        assert receipt["automatic_replay_authorized"] is False
        assert receipt["transport_idempotency_verified"] is False


@pytest.mark.parametrize("override", [
    {"phase": "ATTEMPT_STARTED"},
    {"execution_started_hash": "0" * 64},
    {"execution_started_hash": None, "terminal_exit_code": 7},
    {"terminal_exit_code": True},
    {"terminal_exit_code": 0},
    {"terminal_kind": "execution_completed"},
])
def test_terminal_result_rejects_inconsistent_receipt(override):
    attempt = {
        "phase": "TERMINAL", "execution_started_hash": "1" * 64,
        "terminal_kind": "execution_failed", "terminal_exit_code": None,
        **override,
    }
    with pytest.raises(ValueError):
        GateBroker._terminal_result("receipt", "2" * 64, "3" * 64, "ALLOW", attempt, False)


def test_allowlisted_parent_value_is_available(broker, tmp_path, monkeypatch):
    script = tmp_path / "path.py"
    script.write_text("import os; print(os.environ.get('PATH', ''))\n", encoding="utf-8")
    monkeypatch.setenv("PATH", "broker-safe-path")
    _preflight(broker, "env", tmp_path, script)
    result = broker.execute_preflight("env")
    assert result["stdout"].strip() == "broker-safe-path"


def test_changed_action_is_held(broker, tmp_path):
    script = _script(tmp_path)
    original = _preflight(broker, "identity", tmp_path, script)
    changed = broker.preflight_exec(
        "identity", [sys.executable, str(script), "changed"], str(tmp_path)
    )
    assert changed["state"] == "HELD"
    assert changed["preflight_hash"] == original["preflight_hash"]
    assert not (tmp_path / "effect.txt").exists()


@pytest.mark.parametrize("tamper", ["registry", "preflight", "action", "cwd"])
def test_registry_preflight_action_and_cwd_tamper_fail_closed(
    broker, tmp_path, tamper, monkeypatch
):
    script = _script(tmp_path)
    preflight = _preflight(broker, "tamper", tmp_path, script)
    with sqlite3.connect(broker.registry_path) as con:
        if tamper == "registry":
            con.execute(
                "UPDATE broker_requests SET action_sha256=?",
                ("0" * 64,),
            )
        elif tamper == "preflight":
            con.execute(
                "UPDATE broker_requests SET preflight_hash=?",
                ("0" * 64,),
            )
        con.commit()
    if tamper in ("action", "cwd"):
        with sqlite3.connect(broker.ledger_path) as con:
            row = con.execute(
                "SELECT payload FROM events WHERE hash=?",
                (preflight["preflight_hash"],),
            ).fetchone()
            payload = json.loads(row[0])
            if tamper == "action":
                payload["action"]["args"].append("tampered")
            else:
                payload["action"]["cwd"] = str(tmp_path / "other-cwd")
            con.execute(
                "UPDATE events SET payload=? WHERE hash=?",
                (json.dumps(payload), preflight["preflight_hash"]),
            )
            con.commit()
    called = []
    monkeypatch.setattr(cli, "_execute_approved", lambda **kwargs: called.append(kwargs))
    assert broker.execute_preflight("tamper")["state"] == "HELD"
    assert called == []
    assert not (tmp_path / "effect.txt").exists()


def test_concurrent_calls_have_one_physical_effect(
    broker, tmp_path, monkeypatch
):
    script = _script(tmp_path)
    expected = ExpectedPreflight.capture("race", _preflight(broker, "race", tmp_path, script))
    calls = 0
    calls_lock = threading.Lock()
    execute = cli._execute_approved

    def counted(**kwargs):
        nonlocal calls
        with calls_lock:
            calls += 1
        return execute(**kwargs)

    monkeypatch.setattr(cli, "_execute_approved", counted)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: broker.execute_preflight("race"), range(2)))
    assert sorted(result["state"] for result in results) == ["CACHED", "TERMINAL"]
    for result in results:
        assert result["preflight_hash"] == expected.preflight_hash
        assert classify(expected, result).outcome == "EXIT_ZERO"
    assert calls == 1
    assert (tmp_path / "effect.txt").read_text() == "x"


def test_distinct_brokers_concurrent_execute_has_one_owner(broker, tmp_path):
    script = tmp_path / "slow-effect.py"
    script.write_text(
        "import pathlib, time\n"
        "time.sleep(0.2)\n"
        "p = pathlib.Path('effect.txt')\n"
        "p.write_text(p.read_text() + 'x' if p.exists() else 'x')\n",
        encoding="utf-8",
    )
    preflight = _preflight(broker, "distinct-race", tmp_path, script)
    expected = ExpectedPreflight.capture("distinct-race", preflight)
    other = GateBroker(broker.registry_path, broker.ledger_path)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(instance.execute_preflight, "distinct-race")
            for instance in (broker, other)
        ]
        results = [future.result() for future in futures]

    assert sorted(result["state"] for result in results) in (
        ["CACHED", "TERMINAL"], ["HELD", "TERMINAL"],
    )
    for result in results:
        assert result["preflight_hash"] == expected.preflight_hash
        observed = classify(expected, result)
        if result["state"] == "HELD":
            assert observed.outcome == "HELD"
        else:
            assert observed.outcome == "EXIT_ZERO"
            assert result["cached"] is (result["state"] == "CACHED")
            assert result["executed"] is result["process_exit_receipt_confirmed"] is True
            assert result["terminal_kind"] == "execution_completed"
            assert type(result["exit_code"]) is int and result["exit_code"] == 0
    assert (tmp_path / "effect.txt").read_text() == "x"


def test_distinct_brokers_serialize_global_stdio_redirects(
    broker, tmp_path, monkeypatch, capsys
):
    other = GateBroker(broker.registry_path, broker.ledger_path)
    expected = {}
    for index in range(2):
        script = tmp_path / f"output-{index}.py"
        script.write_text(
            f"import sys\nprint('child-out-{index}')\n"
            f"print('child-err-{index}', file=sys.stderr)\n",
            encoding="utf-8",
        )
        expected[index] = _preflight(broker, f"stdio-{index}", tmp_path, script)["preflight_hash"]

    original_stdout, original_stderr = sys.stdout, sys.stderr
    execute = cli._execute_approved

    def noisy(**kwargs):
        marker = kwargs["result"]["ledger_hash"]
        print("status-out-" + marker)
        print("status-err-" + marker, file=sys.stderr)
        time.sleep(0.1)
        return execute(**kwargs)

    monkeypatch.setattr(cli, "_execute_approved", noisy)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(instance.execute_preflight, f"stdio-{index}")
            for index, instance in enumerate((broker, other))
        ]
        results = [future.result() for future in futures]

    leaked = capsys.readouterr()
    assert leaked.out == leaked.err == ""
    assert sys.stdout is original_stdout
    assert sys.stderr is original_stderr
    for index, result in enumerate(results):
        assert result["state"] == "TERMINAL"
        assert result["preflight_hash"] == expected[index]
        assert result["stdout"].strip() == f"child-out-{index}"
        assert result["stderr"].strip() == f"child-err-{index}"
        assert result["status_stdout"].strip() == (
            "status-out-" + expected[index]
        )
        assert result["status_stderr"].strip() == (
            "status-err-" + expected[index]
        )


@pytest.mark.parametrize("losing_status", ["CLAIMED", "ATTEMPT_STARTED"])
def test_losing_claim_does_not_adopt_winners_terminal(
    broker, tmp_path, monkeypatch, losing_status
):
    script = _script(tmp_path)
    expected = _preflight(broker, "provenance-race", tmp_path, script)["preflight_hash"]
    execute = cli._execute_approved
    entered = threading.Event()
    release = threading.Event()
    captured_kwargs = {}

    def losing_core(**kwargs):
        captured_kwargs.update(kwargs)
        entered.set()
        assert release.wait(timeout=10)
        kwargs["outcome"]["claim_status"] = losing_status
        return 1

    monkeypatch.setattr(cli, "_execute_approved", losing_core)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(broker.execute_preflight, "provenance-race")
        assert entered.wait(timeout=10)
        owner_outcome = {}
        with tempfile.TemporaryFile("w+b") as owner_out:
            with tempfile.TemporaryFile("w+b") as owner_err:
                owner_kwargs = dict(captured_kwargs)
                owner_kwargs.update(
                    stdout=owner_out, stderr=owner_err, outcome=owner_outcome,
                )
                assert execute(**owner_kwargs) == 0
        release.set()
        result = future.result(timeout=10)

    assert owner_outcome["claim_status"] == "CLAIMED_NEW"
    assert len(owner_outcome["claim_hash"]) == 64
    assert result["state"] == "HELD"
    assert "this caller did not execute" in result["reasons"][0]
    assert result["preflight_hash"] == expected
    assert "executed" not in result
    assert result["process_exit_receipt_confirmed"] is None
    assert result["execution_started_marker_present"] is None
    assert result["execution_evidence"] == "NO_VERIFIED_TERMINAL_RECEIPT"
    assert "cached" not in result
    assert result["automatic_replay_authorized"] is False
    assert (tmp_path / "effect.txt").read_text() == "x"


def test_child_and_status_output_isolated_and_bounded(
    broker, tmp_path, monkeypatch, capsys
):
    script = tmp_path / "large-output.py"
    script.write_text(
        "import sys\n"
        "sys.stdout.buffer.write(b'o' * 70000 + b'\\xff')\n"
        "sys.stderr.buffer.write(b'e' * 70000 + b'\\xff')\n",
        encoding="utf-8",
    )
    _preflight(broker, "large-output", tmp_path, script)
    execute = cli._execute_approved

    def noisy(**kwargs):
        print("s" * 70000)
        print("t" * 70000, file=sys.stderr)
        return execute(**kwargs)

    monkeypatch.setattr(cli, "_execute_approved", noisy)
    result = broker.execute_preflight("large-output")
    leaked = capsys.readouterr()
    assert leaked.out == leaked.err == ""
    assert result["state"] == "TERMINAL"
    for field in ("stdout", "stderr", "status_stdout", "status_stderr"):
        assert isinstance(result[field], str)
        assert len(result[field].encode("utf-8")) <= 64 * 1024
        assert result[field + "_bytes"] > 64 * 1024
        assert result[field + "_truncated"] is True
    json.dumps(result)


def test_orphaned_claim_is_held_through_broker(broker, tmp_path):
    script = _script(tmp_path)
    preflight = _preflight(broker, "orphan", tmp_path, script)
    with Ledger(broker.ledger_path) as ledger:
        ledger.append("attempt_claimed", {
            "preflight_hash": preflight["preflight_hash"],
            "binding_sha256": "1" * 64,
            "phase": "CLAIMED",
        })
    result = broker.execute_preflight("orphan")
    assert result["state"] == "HELD"
    assert "no verified terminal state" in result["reasons"][0]
    assert "orphaned prior claim" in result["status_stdout"]
    assert result["preflight_hash"] == preflight["preflight_hash"]
    assert result["execution_evidence"] == "NO_VERIFIED_TERMINAL_RECEIPT"
    assert result["execution_started_marker_present"] is None
    assert result["process_exit_receipt_confirmed"] is None
    assert result["automatic_replay_authorized"] is False
    assert "executed" not in result
    assert not (tmp_path / "effect.txt").exists()


def test_legacy_preflight_without_broker_identity_does_not_block_new_request(
    broker, tmp_path
):
    with Ledger(broker.ledger_path) as ledger:
        legacy_hash = ledger.append("preflight", {
            "action": None,
            "decision": "ALLOW",
            "rollback_plan": {},
        })

    script = _script(tmp_path)
    result = broker.preflight_exec(
        "after-legacy", [sys.executable, str(script)], str(tmp_path)
    )

    assert result["state"] == "PREFLIGHTED"
    assert result["preflight_hash"] != legacy_hash
    assert result["decision"] in ("ALLOW", "WARN", "REQUIRE_CONFIRMATION")


def test_matching_broker_orphan_with_malformed_action_still_fails_closed(
    broker, tmp_path
):
    request_id = "matching-malformed"
    request_key = broker._key(request_id)
    with Ledger(broker.ledger_path) as ledger:
        malformed_hash = ledger.append("preflight", {
            "action": {
                "tool": "exec",
                "meta": {"broker_request_key": request_key},
            },
            "decision": "ALLOW",
            "rollback_plan": {},
        })

    script = _script(tmp_path)
    result = broker.preflight_exec(
        request_id, [sys.executable, str(script)], str(tmp_path)
    )

    assert result["state"] == "HELD"
    assert result["preflight_hash"] == malformed_hash
    assert result["reasons"] == ["action is incomplete"]
