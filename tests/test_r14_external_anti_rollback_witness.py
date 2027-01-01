"""R14 external anti-rollback witness acceptance and red-team tests."""
from __future__ import annotations

import gc
import inspect
import json
import os
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from continuityos.gate import cli, witness_migrate
from continuityos.gate.broker import GateBroker
from continuityos.gate.execution_receipt import ExpectedPreflight, classify
from continuityos.gate.ledger import GENESIS, Ledger
from continuityos.gate.policy import default_policy
from continuityos.gate.witness import (
    WitnessAuthority, WitnessError, _canonical, _document,
)
from continuityos.mcp_server import TOOLS
from continuityos.gate.witness_migrate import migrate


def _allow(_self, _spec):
    policy = default_policy()
    policy["default_decision"] = "ALLOW"
    policy["severity_decision"] = {
        key: "ALLOW" for key in policy["severity_decision"]
    }
    policy["effect_decision"] = {
        key: "ALLOW" for key in policy["effect_decision"]
    }
    return policy, None


@pytest.fixture
def authority_broker(tmp_path, monkeypatch):
    cli._require_legacy_gate()
    monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
    return GateBroker(
        registry_path=str(tmp_path / "registry.db"),
        ledger_path=str(tmp_path / "ledger.db"),
        witness_path=str(tmp_path / "outside" / "witness.json"),
    )


def _script(tmp_path):
    script = tmp_path / "effect.py"
    script.write_text(
        "from pathlib import Path\n"
        "p=Path('effect.txt')\n"
        "p.write_text((p.read_text() if p.exists() else '')+'x')\n",
        encoding="utf-8",
    )
    return script


def _preflight(broker, tmp_path, request_id="r14", argv=None):
    argv = argv or [sys.executable, str(_script(tmp_path))]
    result = broker.preflight_exec(request_id, argv, str(tmp_path), [])
    # The temporary folder may lie inside the home folder, which is protected.
    assert result["decision"] in ("ALLOW", "REQUIRE_CONFIRMATION"), result
    if result["decision"] == "REQUIRE_CONFIRMATION":
        with broker._ledger() as ledger:
            ledger.append("override", {
                "preflight_hash": result["preflight_hash"], "by": "human",
            })
    return result


def _checkpoint(path):
    with sqlite3.connect(path) as con:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def _backup(source, destination):
    with sqlite3.connect(source) as src, sqlite3.connect(destination) as dst:
        src.backup(dst)


def _restore(source, destination):
    _backup(source, destination)


def test_fresh_bootstrap_is_canonical_and_advances(authority_broker):
    broker = authority_broker
    doc = broker.witness.read()
    assert doc["event_count"] == 0 and doc["event_hash"] == GENESIS
    assert broker.witness.path != broker.ledger_path != broker.registry_path
    raw = open(broker.witness.path, "rb").read()
    assert raw == json.dumps(
        doc, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    with broker._ledger() as ledger:
        ledger.append("test", {"n": 1})
        assert ledger.state_id() == doc["state_id"]
    assert broker.witness.read()["event_count"] == 1
    with sqlite3.connect(broker.registry_path) as con:
        assert con.execute(
            "SELECT state_id FROM governance_metadata"
        ).fetchone()[0] == doc["state_id"]


@pytest.mark.parametrize("corrupt", [False, True])
def test_missing_or_corrupt_witness_with_state_fails_closed(
    authority_broker, corrupt
):
    broker = authority_broker
    if corrupt:
        open(broker.witness.path, "wb").write(b"{}")
    else:
        __import__("os").unlink(broker.witness.path)
    result = broker.preflight_exec("blocked", [sys.executable], broker.ledger_path)
    assert result["state"] == "HELD"
    with pytest.raises(WitnessError):
        GateBroker(
            broker.registry_path, broker.ledger_path,
            witness_path=broker.witness.path,
        )


def test_shorter_and_divergent_hash_valid_ledgers_are_held(
    authority_broker, tmp_path
):
    broker = authority_broker
    with broker._ledger() as ledger:
        ledger.append("one", {})
    _checkpoint(broker.ledger_path)
    old = tmp_path / "old.db"
    _backup(broker.ledger_path, old)
    with broker._ledger() as ledger:
        ledger.append("two", {"branch": "real"})
    _restore(old, broker.ledger_path)
    assert broker.preflight_exec("short", [sys.executable], str(tmp_path))["state"] == "HELD"

    # Build a coherent but different second event without witness authority.
    divergent = tmp_path / "divergent.db"
    _backup(old, divergent)
    with Ledger(str(divergent)) as ledger:
        ledger.append("two", {"branch": "other"})
        assert ledger.verify()["ok"]
    _restore(divergent, broker.ledger_path)
    assert broker.preflight_exec("diverge", [sys.executable], str(tmp_path))["state"] == "HELD"


def test_coherent_rollback_after_terminal_holds_but_exact_terminal_restore_caches(
    authority_broker, tmp_path
):
    broker = authority_broker
    expected = _preflight(broker, tmp_path)["preflight_hash"]
    _checkpoint(broker.ledger_path)
    pre_ledger, pre_registry = tmp_path / "pre-ledger", tmp_path / "pre-registry"
    _backup(broker.ledger_path, pre_ledger)
    _backup(broker.registry_path, pre_registry)
    first = broker.execute_preflight("r14")
    assert first["state"] == "TERMINAL"
    assert first["preflight_hash"] == expected
    _checkpoint(broker.ledger_path)
    terminal_ledger, terminal_registry = tmp_path / "term-ledger", tmp_path / "term-registry"
    _backup(broker.ledger_path, terminal_ledger)
    _backup(broker.registry_path, terminal_registry)

    _restore(pre_ledger, broker.ledger_path)
    _restore(pre_registry, broker.registry_path)
    assert broker.execute_preflight("r14")["state"] == "HELD"
    assert (tmp_path / "effect.txt").read_text() == "x"

    _restore(terminal_ledger, broker.ledger_path)
    _restore(terminal_registry, broker.registry_path)
    cached = broker.execute_preflight("r14")
    assert cached["state"] == "CACHED"
    assert cached["preflight_hash"] == expected
    assert cached["cached"] is True
    assert (tmp_path / "effect.txt").read_text() == "x"


def test_started_witness_failure_prevents_subprocess(
    authority_broker, tmp_path, monkeypatch
):
    broker = authority_broker
    _preflight(broker, tmp_path)
    before = broker.witness.read()["event_count"]
    import continuityos.gate.witness as witness_module
    real_write = witness_module.durable_atomic_write

    def fail_started(path, data):
        if json.loads(data)["event_count"] >= before + 2:
            raise OSError("injected witness failure")
        return real_write(path, data)

    calls = []
    monkeypatch.setattr(witness_module, "durable_atomic_write", fail_started)
    monkeypatch.setattr(cli.subprocess, "call", lambda *a, **k: calls.append((a, k)))
    result = broker.execute_preflight("r14")
    assert result["state"] == "HELD"
    assert calls == []


def test_terminal_commit_recovers_witness_and_retry_is_cached(
    authority_broker, tmp_path, monkeypatch
):
    broker = authority_broker
    _preflight(broker, tmp_path)
    before = broker.witness.read()["event_count"]
    import continuityos.gate.witness as witness_module
    real_write = witness_module.durable_atomic_write
    failed = {"done": False}

    def fail_terminal_once(path, data):
        if json.loads(data)["event_count"] >= before + 3 and not failed["done"]:
            failed["done"] = True
            raise OSError("injected terminal witness failure")
        return real_write(path, data)

    monkeypatch.setattr(witness_module, "durable_atomic_write", fail_terminal_once)
    broker.execute_preflight("r14")
    retry = broker.execute_preflight("r14")
    assert retry["state"] == "CACHED"
    assert (tmp_path / "effect.txt").read_text() == "x"


def test_state_id_mismatch_is_held(authority_broker, tmp_path):
    broker = authority_broker
    with sqlite3.connect(broker.registry_path) as con:
        con.execute("DROP TRIGGER governance_metadata_no_update")
        con.execute("UPDATE governance_metadata SET state_id='different'")
        con.commit()
    assert broker.preflight_exec("mismatch", [sys.executable], str(tmp_path))["state"] == "HELD"


def test_product_tools_do_not_widen_authority():
    forbidden = ("witness", "reset", "migrate", "advance", "approval")
    for tool in TOOLS:
        assert not any(token in tool["name"] for token in forbidden)
    by_name = {tool["name"]: tool["inputSchema"] for tool in TOOLS}
    assert set(by_name["execute_preflight"]["properties"]) == {"request_id"}
    assert set(by_name["preflight_exec"]["properties"]) == {
        "request_id", "argv", "cwd", "paths"
    }


def test_witness_mode_concurrency_has_one_effect(authority_broker, tmp_path):
    broker = authority_broker
    expected = ExpectedPreflight.capture("r14", _preflight(broker, tmp_path))
    other = GateBroker(
        broker.registry_path, broker.ledger_path,
        witness_path=broker.witness.path,
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(
            lambda b: b.execute_preflight("r14"), (broker, other)
        ))
    # The second client meets the running command or its finished result.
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


@pytest.mark.parametrize("position", [*range(8), None])
def test_appends_without_the_witness_lock_do_not_break_the_witness(authority_broker, tmp_path, position):
    """The hook and the CLI write to the same ledger, between any two reads, and know nothing of the witness."""
    witness, reads = authority_broker.witness, []
    with Ledger(authority_broker.ledger_path) as hook, authority_broker._ledger() as ledger:

        def append_before(statement):
            if statement.startswith("SELECT"):
                if position in (None, len(reads)):
                    hook.append("preflight", {"n": len(reads)})
                reads.append(statement)

        ledger.con.set_trace_callback(append_before)
        with witness.locked():
            document = witness.advance(ledger)
        frontier = ledger.frontier()
        ledger.con.set_trace_callback(None)
        hashes = [GENESIS] + [row["hash"] for row in ledger.con.execute("SELECT hash FROM events ORDER BY id")]
        for state in (document, frontier):
            assert state["event_hash"] == hashes[state["event_count"]]
    assert _preflight(authority_broker, tmp_path, "after")["state"] == "PREFLIGHTED"


def test_the_witness_is_read_under_its_lock(authority_broker, tmp_path, monkeypatch):
    """Another process replaces the file; a reader in between would see two files."""
    depths, read = [], WitnessAuthority.read

    def spy(self):
        depths.append(getattr(self._state.local, "depth", 0))
        return read(self)

    monkeypatch.setattr(WitnessAuthority, "read", spy)
    again = GateBroker(registry_path=authority_broker.registry_path, ledger_path=authority_broker.ledger_path,
                       witness_path=authority_broker.witness.path)
    assert _preflight(again, tmp_path)["state"] == "PREFLIGHTED"
    assert again.execute_preflight("r14")["state"] == "TERMINAL"
    assert depths and min(depths) > 0


def test_a_new_home_is_set_up_by_one_server_at_a_time(tmp_path, monkeypatch):
    held = []
    for owner, name in ((GateBroker, "_prepare_registry"), (Ledger, "_prepare")):
        def spy(self, *args, _prepare=getattr(owner, name)):
            held.append(self.witness._state.local.depth > 0)
            return _prepare(self, *args)
        monkeypatch.setattr(owner, name, spy)
    ledger_path, registry_path, witness_path = _state(tmp_path)
    GateBroker(registry_path, ledger_path, witness_path=witness_path)
    assert held == [True, True]


def test_a_failed_start_does_not_keep_the_ledger_locked(authority_broker, monkeypatch):
    def fail_inside_a_transaction(self, ledger):
        ledger.con.execute("INSERT INTO events(kind) VALUES('unfinished')")
        raise WitnessError("stop")

    monkeypatch.setattr(WitnessAuthority, "reconcile_ledger", fail_inside_a_transaction)
    with pytest.raises(WitnessError) as kept:  # a server keeps the error, and with it the failed object
        authority_broker._ledger()
    other = sqlite3.connect(authority_broker.ledger_path, timeout=0.2)
    try:
        other.execute("BEGIN IMMEDIATE")
        other.rollback()
    finally:
        other.close()
    assert "stop" in str(kept.value)


_CLIENT = (  # another client on the same home: python client.py <folder> <package>
    "import os, sys, time\n"
    "folder = sys.argv[1]\n"
    "sys.path.insert(0, sys.argv[2])\n"
    "from continuityos.gate.broker import GateBroker\n"
    "broker = GateBroker(os.path.join(folder, 'registry.db'), os.path.join(folder, 'ledger.db'),\n"
    "                    witness_path=os.path.join(folder, 'outside', 'witness.json'))\n"
)


def _package_folder():
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(cli.__file__))))


def test_a_running_command_does_not_hold_up_other_clients(authority_broker, tmp_path):
    (tmp_path / "waits.py").write_text(
        "import os, sys, time\n"
        "open('started.txt', 'w').close()\n"
        "end = time.time() + 30\n"
        "while not os.path.exists('answer.txt'):\n"
        "    if time.time() > end: sys.exit(3)\n"
        "    time.sleep(0.05)\n", encoding="utf-8")
    (tmp_path / "client.py").write_text(
        _CLIENT +
        "while not os.path.exists(os.path.join(folder, 'started.txt')): time.sleep(0.02)\n"
        "same = broker.execute_preflight('long')['reasons'][0]\n"
        "broker.preflight_exec('short', ['git', 'status'], folder)\n"
        "short = broker.execute_preflight('short')['state']\n"
        "with open(os.path.join(folder, 'new.txt'), 'w') as out: out.write(short + ' ' + same)\n"
        "os.replace(os.path.join(folder, 'new.txt'), os.path.join(folder, 'answer.txt'))\n", encoding="utf-8")
    _preflight(authority_broker, tmp_path, "long", [sys.executable, str(tmp_path / "waits.py")])
    client = subprocess.Popen([sys.executable, str(tmp_path / "client.py"), str(tmp_path), _package_folder()])
    try:
        result = authority_broker.execute_preflight("long")
    finally:
        client.wait(timeout=60)
    assert (result["state"], result["exit_code"]) == ("TERMINAL", 0)
    answer = (tmp_path / "answer.txt").read_text()
    assert answer.startswith("TERMINAL execution attempt is ATTEMPT_STARTED: another client runs it"), answer


def test_two_threads_of_one_broker_do_not_block_each_other(authority_broker, tmp_path):
    """One thread runs a command, the other prepares the next one."""
    (tmp_path / "sleep.py").write_text("import time; time.sleep(1.5)\n", encoding="utf-8")
    (tmp_path / "client.py").write_text(
        _CLIENT +
        "import threading\n"
        "from continuityos.gate.policy import default_policy\n"
        "policy = default_policy()\n"
        "policy['effect_decision'] = dict.fromkeys(policy['effect_decision'], 'ALLOW')\n"
        "policy['missing_paths_decision'] = 'ALLOW'\n"
        "policy['protected_paths'] = []\n"
        "broker._policy_snapshot = policy\n"
        "first = broker.preflight_exec('long', [sys.executable, os.path.join(folder, 'sleep.py')], folder)\n"
        "states = [first['decision']]\n"
        "run = threading.Thread(target=lambda: states.append(broker.execute_preflight('long')['state']))\n"
        "run.start()\n"
        "time.sleep(0.5)\n"
        "states.append(broker.preflight_exec('next', ['git', 'status'], folder)['state'])\n"
        "run.join()\n"
        "sys.exit(0 if states == ['ALLOW', 'PREFLIGHTED', 'TERMINAL'] else str(states))\n", encoding="utf-8")
    subprocess.run([sys.executable, str(tmp_path / "client.py"), str(tmp_path), _package_folder()],
                   check=True, timeout=60)


def test_a_command_may_use_the_gate_tools_itself(authority_broker, tmp_path):
    (tmp_path / "client.py").write_text(
        _CLIENT + "sys.exit(broker.preflight_exec('inner', ['git', 'status'], folder)['state'] != 'PREFLIGHTED')\n",
        encoding="utf-8")
    (tmp_path / "agent.py").write_text(
        "import subprocess, sys\n"
        "sys.exit(subprocess.run([sys.executable, *sys.argv[1:]], timeout=30).returncode)\n", encoding="utf-8")
    argv = [sys.executable, str(tmp_path / "agent.py"), str(tmp_path / "client.py"), str(tmp_path), _package_folder()]
    _preflight(authority_broker, tmp_path, "outer", argv)
    result = authority_broker.execute_preflight("outer")
    assert (result["state"], result["exit_code"]) == ("TERMINAL", 0), result


def test_brokers_of_several_processes_work_beside_a_hook(tmp_path):
    paths = [str(tmp_path / name) for name in ("registry.db", "ledger.db", "witness.json")]
    GateBroker(registry_path=paths[0], ledger_path=paths[1], witness_path=paths[2])
    client = (
        "import json, sys\n"
        "from continuityos.gate.broker import GateBroker\n"
        "held = []\n"
        "for n in range(10):\n"
        "    broker = GateBroker(registry_path=sys.argv[1], ledger_path=sys.argv[2], witness_path=sys.argv[3])\n"
        "    result = broker.preflight_exec(f'{sys.argv[5]}-{n}', ['git', 'status'], sys.argv[4])\n"
        "    held += [] if result['state'] == 'PREFLIGHTED' else [result['reasons']]\n"
        "print(json.dumps(held))\n"
    )
    hook = (
        "import sys\n"
        "from continuityos.gate.ledger import Ledger\n"
        "for n in range(150):\n"
        "    with Ledger(sys.argv[2]) as ledger:\n"
        "        ledger.append('preflight', {'n': n})\n"
        "print([])\n"
    )
    children = [
        subprocess.Popen([sys.executable, "-c", code, *paths, str(tmp_path), str(number)],
                         stdout=subprocess.PIPE, text=True, cwd=os.getcwd())
        for number, code in enumerate((client, client, client, hook))
    ]
    assert [json.loads(child.communicate(timeout=240)[0]) for child in children] == [[], [], [], []]


def test_explicit_offline_r13_migration(tmp_path):
    ledger_path = str(tmp_path / "legacy-ledger.db")
    registry_path = str(tmp_path / "legacy-registry.db")
    witness_path = str(tmp_path / "external" / "witness.json")
    legacy = GateBroker(registry_path, ledger_path)
    with Ledger(ledger_path) as ledger:
        ledger.append("legacy", {"valid": True})
    result = migrate(ledger_path, registry_path, witness_path)
    assert result["event_count"] == 1
    migrated = GateBroker(
        registry_path, ledger_path, witness_path=witness_path
    )
    assert migrated.witness.read()["state_id"] == result["state_id"]


@pytest.mark.parametrize("collision", ["ledger", "registry"])
def test_witness_authority_rejects_normalized_path_collisions_early(
    tmp_path, collision
):
    same = tmp_path / "authority.db"
    alias = tmp_path / "nested" / ".." / same.name
    ledger = alias if collision == "ledger" else tmp_path / "ledger.db"
    registry = alias if collision == "registry" else tmp_path / "registry.db"
    with pytest.raises(WitnessError, match="distinct"):
        WitnessAuthority(str(same), str(ledger), str(registry))
    assert not same.exists()


def test_witness_rejects_document_larger_than_4096_bytes(tmp_path):
    witness_path = tmp_path / "witness.json"
    raw = _canonical(_document("a" * 5000, 0, GENESIS))
    assert len(raw) == 5303
    witness_path.write_bytes(raw)
    authority = WitnessAuthority(
        str(witness_path), str(tmp_path / "ledger.db"),
        str(tmp_path / "registry.db"),
    )
    with pytest.raises(WitnessError, match="maximum size"):
        authority.read()


@pytest.mark.parametrize("state_id", ["a" * 63, "A" * 64, "0" * 64])
def test_witness_state_id_parser_requires_strong_lowercase_hex(
    tmp_path, state_id
):
    witness_path = tmp_path / "witness.json"
    witness_path.write_bytes(_canonical(_document(state_id, 0, GENESIS)))
    authority = WitnessAuthority(
        str(witness_path), str(tmp_path / "ledger.db"),
        str(tmp_path / "registry.db"),
    )
    with pytest.raises(WitnessError, match="fields are invalid"):
        authority.read()


def test_fresh_state_id_is_64_lowercase_hex(authority_broker):
    state_id = authority_broker.witness.read()["state_id"]
    assert len(state_id) == 64
    assert state_id != "0" * 64
    assert set(state_id) <= set("0123456789abcdef")


def test_offline_migration_rejects_registry_action_digest_mismatch(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
    ledger_path = str(tmp_path / "legacy-ledger.db")
    registry_path = str(tmp_path / "legacy-registry.db")
    witness_path = str(tmp_path / "witness.json")
    legacy = GateBroker(registry_path, ledger_path)
    _preflight(legacy, tmp_path, "migration-digest")
    with sqlite3.connect(registry_path) as con:
        con.execute("UPDATE broker_requests SET action_sha256=?", ("f" * 64,))
        con.commit()
    with pytest.raises(WitnessError, match="broker registry mapping"):
        migrate(ledger_path, registry_path, witness_path)
    assert not os.path.exists(witness_path)


def test_offline_migration_rejects_structurally_valid_wrong_attempt_binding(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
    ledger_path = str(tmp_path / "legacy-ledger.db")
    registry_path = str(tmp_path / "legacy-registry.db")
    witness_path = str(tmp_path / "witness.json")
    legacy = GateBroker(registry_path, ledger_path)
    preflight = _preflight(legacy, tmp_path, "migration-binding")
    with Ledger(ledger_path) as ledger:
        event = ledger.event(preflight["preflight_hash"])
        payload = event["payload"]
        ledger.claim_execution_attempt(
            preflight_hash=preflight["preflight_hash"],
            binding_sha256="2" * 64,
            expected_action=payload["action"],
            expected_rollback_plan=payload["rollback_plan"],
            expected_decision=payload["decision"],
        )
    with pytest.raises(WitnessError, match="binding differs from exact preflight"):
        migrate(ledger_path, registry_path, witness_path)
    assert not os.path.exists(witness_path)


def test_offline_migration_rejects_orphan_attempt_claim(tmp_path):
    ledger_path = str(tmp_path / "legacy-ledger.db")
    registry_path = str(tmp_path / "legacy-registry.db")
    witness_path = str(tmp_path / "witness.json")
    GateBroker(registry_path, ledger_path)
    with Ledger(ledger_path) as ledger:
        ledger.append("attempt_claimed", {
            "preflight_hash": "1" * 64,
            "binding_sha256": "2" * 64,
            "phase": "CLAIMED",
        })
    with pytest.raises(WitnessError, match="execution lifecycle"):
        migrate(ledger_path, registry_path, witness_path)
    assert not os.path.exists(witness_path)


def _execution_of_0_10_3(ledger, command):
    """The events of one `continuity run`: releases up to 0.10.3 claimed nothing."""
    action = {"tool": "shell", "command": command, "args": [command], "paths": [],
              "cwd": "/work", "agent": "cli-run", "meta": {}}
    preflight = ledger.append("preflight", {"action": action, "decision": "ALLOW"})
    body = {"action": action, "preflight_hash": preflight, "execution_attempted": True,
            "rollback_receipt": {"required": False, "status": "not_required"}}
    started = ledger.append("execution_started", {**body, "executed": False, "mode": "shell"})
    ledger.append("execution_completed", {
        **body, "executed": True, "exit_code": 0, "execution_started_hash": started})


def _state(tmp_path):
    return [str(tmp_path / name) for name in ("ledger.db", "registry.db", "witness.json")]


def test_offline_migration_of_a_ledger_that_never_had_a_broker(tmp_path, monkeypatch):
    monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
    ledger_path, registry_path, witness_path = _state(tmp_path)
    with Ledger(ledger_path) as ledger:
        _execution_of_0_10_3(ledger, "ls")
        _execution_of_0_10_3(ledger, "git status")
        events = ledger.export(100)
    with pytest.raises(WitnessError, match="witness_migrate"):
        GateBroker(registry_path, ledger_path, witness_path=witness_path)
    assert not os.path.exists(registry_path)

    result = migrate(ledger_path, registry_path, witness_path)

    assert result["event_count"] == len(events) == 6
    broker = GateBroker(registry_path, ledger_path, witness_path=witness_path)
    with broker._ledger() as ledger:
        assert ledger.export(100) == events
    _preflight(broker, tmp_path, "first-request")
    assert broker.execute_preflight("first-request")["state"] == "TERMINAL"
    assert (tmp_path / "effect.txt").read_text() == "x"


@pytest.mark.parametrize("interrupted", [False, True])
def test_offline_migration_beside_a_hook_that_keeps_writing(tmp_path, monkeypatch, interrupted):
    monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
    state = ledger_path, registry_path, witness_path = _state(tmp_path)
    hook = Ledger(ledger_path)
    for name in ("durable_atomic_write", "_commit_metadata"):
        def step(*args, _step=getattr(witness_migrate, name), _name=name):
            if interrupted and _name == "_commit_metadata":
                raise OSError("killed")
            hook.append("preflight", {"before": _name})
            _step(*args)
            hook.append("preflight", {"after": _name})
        monkeypatch.setattr(witness_migrate, name, step)
    try:
        hook.append("preflight", {"n": 1})
        if interrupted:
            with pytest.raises(OSError):
                migrate(*state)
            monkeypatch.undo()
            monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
            hook.append("preflight", {"n": 2})
        result = migrate(*state)
        assert (result["event_count"], result["event_hash"]) == tuple(hook.frontier().values())
    finally:
        hook.close()
    broker = GateBroker(registry_path, ledger_path, witness_path=witness_path)
    _preflight(broker, tmp_path)
    assert broker.execute_preflight("r14")["state"] == "TERMINAL"


def test_offline_migration_completes_a_first_start_that_was_killed(tmp_path):
    ledger_path, registry_path, witness_path = _state(tmp_path)
    WitnessAuthority(witness_path, ledger_path, registry_path).bootstrap()
    with Ledger(ledger_path) as hook:
        hook.append("preflight", {"n": 1})
    with pytest.raises(WitnessError, match="witness_migrate"):
        GateBroker(registry_path, ledger_path, witness_path=witness_path)
    assert migrate(ledger_path, registry_path, witness_path)["event_count"] == 1
    GateBroker(registry_path, ledger_path, witness_path=witness_path)


@pytest.mark.parametrize("count, event_hash", [(1, "5" * 64), (3, "5" * 64)])
def test_offline_migration_refuses_the_witness_of_another_ledger(tmp_path, count, event_hash):
    ledger_path, registry_path, witness_path = _state(tmp_path)
    with Ledger(ledger_path) as ledger:
        ledger.append("preflight", {"n": 1})
    (tmp_path / "witness.json").write_bytes(_canonical(_document("7" * 64, count, event_hash)))
    with pytest.raises(WitnessError, match="does not match the ledger"):
        migrate(ledger_path, registry_path, witness_path)


@pytest.mark.parametrize("trace", ["request", "state_id"])
def test_offline_migration_refuses_a_lost_registry(tmp_path, monkeypatch, trace):
    monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
    ledger_path, registry_path, witness_path = _state(tmp_path)
    if trace == "request":
        _preflight(GateBroker(registry_path, ledger_path), tmp_path)
    else:
        GateBroker(registry_path, ledger_path, witness_path=witness_path)
        os.unlink(witness_path)
    gc.collect()  # Windows cannot delete a file that a forgotten connection still holds
    os.unlink(registry_path)
    with pytest.raises(WitnessError, match="registry is missing"):
        migrate(ledger_path, registry_path, witness_path)
    assert not os.path.exists(registry_path) and not os.path.exists(witness_path)


def test_failed_offline_migration_leaves_no_state_behind(tmp_path):
    ledger_path, registry_path, witness_path = _state(tmp_path)
    with Ledger(ledger_path) as ledger:
        _execution_of_0_10_3(ledger, "ls")
        ledger.con.execute("UPDATE events SET payload='{}' WHERE id=1")
        ledger.con.commit()
    with pytest.raises(WitnessError, match="hash chain"):
        migrate(ledger_path, registry_path, witness_path)
    assert not os.path.exists(registry_path) and not os.path.exists(witness_path)


def test_an_unreferenced_start_of_a_claimed_execution_is_refused(tmp_path):
    ledger_path, registry_path, witness_path = _state(tmp_path)
    action = {"tool": "shell", "command": "ls", "args": ["ls"], "paths": [],
              "cwd": "/work", "agent": "cli-run", "meta": {}}
    with Ledger(ledger_path) as ledger:
        preflight = ledger.append(
            "preflight", {"action": action, "decision": "ALLOW", "rollback_plan": {}})
        ledger.claim_execution_attempt(
            preflight_hash=preflight, binding_sha256="2" * 64, expected_action=action,
            expected_rollback_plan={}, expected_decision="ALLOW")
        ledger.append("execution_started", {"action": action, "preflight_hash": preflight})
    with pytest.raises(WitnessError, match="execution lifecycle"):
        migrate(ledger_path, registry_path, witness_path)


def test_unclaimed_executions_still_fail_beside_broker_requests(tmp_path, monkeypatch):
    monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
    ledger_path, registry_path, witness_path = _state(tmp_path)
    _preflight(GateBroker(registry_path, ledger_path), tmp_path)
    with Ledger(ledger_path) as ledger:
        _execution_of_0_10_3(ledger, "ls")
    with pytest.raises(WitnessError, match="execution lifecycle"):
        migrate(ledger_path, registry_path, witness_path)


def test_db_commit_witness_write_failure_recovers_forward(
    authority_broker, monkeypatch
):
    broker = authority_broker
    before = broker.witness.read()["event_count"]
    import continuityos.gate.witness as witness_module
    real_write = witness_module.durable_atomic_write
    failed = {"done": False}

    def fail_once(path, data):
        if not failed["done"]:
            failed["done"] = True
            raise OSError("injected witness write failure after DB commit")
        return real_write(path, data)

    monkeypatch.setattr(witness_module, "durable_atomic_write", fail_once)
    with pytest.raises(OSError, match="after DB commit"):
        with broker._ledger() as ledger:
            ledger.append("generic-recovery", {"committed": True})

    assert broker.witness.read()["event_count"] == before
    with broker._ledger() as ledger:
        assert ledger.verify()["ok"]
        assert ledger.frontier()["event_count"] == before + 1
    assert broker.witness.read()["event_count"] == before + 1


@pytest.mark.skipif(os.name != "nt", reason="Windows locking contract")
def test_windows_witness_lock_uses_lockfileex_not_msvcrt():
    import continuityos.gate.witness as witness_module
    source = inspect.getsource(witness_module)
    assert "LockFileEx" in source
    assert "UnlockFileEx" in source
    assert "msvcrt.locking" not in source


@pytest.mark.skipif(os.name != "nt", reason="Windows cross-process locking contract")
def test_windows_witness_lock_blocks_across_processes(tmp_path):
    witness_path = str(tmp_path / "witness.json")
    ledger_path = str(tmp_path / "ledger.db")
    registry_path = str(tmp_path / "registry.db")
    ready_path = str(tmp_path / "locked.ready")
    code = (
        "import time\n"
        "from pathlib import Path\n"
        "from continuityos.gate.witness import WitnessAuthority\n"
        f"a=WitnessAuthority({witness_path!r},{ledger_path!r},{registry_path!r})\n"
        "with a.locked():\n"
        f" Path({ready_path!r}).write_text('ready', encoding='utf-8')\n"
        " time.sleep(0.8)\n"
    )
    child = subprocess.Popen([sys.executable, "-c", code], cwd=os.getcwd())
    try:
        deadline = time.monotonic() + 5
        while not os.path.exists(ready_path) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert os.path.exists(ready_path)
        authority = WitnessAuthority(witness_path, ledger_path, registry_path)
        started = time.monotonic()
        with authority.locked():
            elapsed = time.monotonic() - started
        assert elapsed >= 0.4
        assert child.wait(timeout=5) == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)


def test_witness_rejects_parent_identity_replacement_after_construction(tmp_path):
    root = tmp_path / "authority"
    root.mkdir()
    authority = WitnessAuthority(
        str(root / "witness.json"), str(root / "ledger.db"),
        str(root / "registry.db"),
    )
    moved = tmp_path / "authority-old"
    root.rename(moved)
    root.mkdir()
    with pytest.raises(WitnessError, match="parent identity changed"):
        with authority.locked():
            pass


def test_witness_rejects_lock_substitution_before_first_acquisition(tmp_path):
    authority = WitnessAuthority(
        str(tmp_path / "witness.json"), str(tmp_path / "ledger.db"),
        str(tmp_path / "registry.db"),
    )
    pinned = authority._lock_identity
    os.unlink(authority.lock_path)
    with open(authority.lock_path, "wb") as stream:
        stream.write(b"replacement-before-first-lock")
    assert authority._lock_identity == pinned
    with pytest.raises(WitnessError, match="lock file identity changed"):
        with authority.locked():
            pass


@pytest.mark.skipif(os.name == "nt", reason="POSIX unlink/flock substitution contract")
def test_posix_lock_substitution_while_held_blocks_second_authority(tmp_path):
    witness = str(tmp_path / "witness.json")
    ledger = str(tmp_path / "ledger.db")
    registry = str(tmp_path / "registry.db")
    owner = WitnessAuthority(witness, ledger, registry)
    contender = WitnessAuthority(witness, ledger, registry)
    with owner.locked():
        pinned = contender._lock_identity
        os.unlink(owner.lock_path)
        with open(owner.lock_path, "wb") as stream:
            stream.write(b"replacement-while-held")
        assert (os.lstat(owner.lock_path).st_dev, os.lstat(owner.lock_path).st_ino, __import__("stat").S_IFMT(os.lstat(owner.lock_path).st_mode)) != pinned
        with pytest.raises(WitnessError, match="lock file identity changed"):
            with contender.locked():
                pass


def test_nested_second_authority_still_runs_its_own_identity_validation(tmp_path, monkeypatch):
    witness = str(tmp_path / "witness.json")
    ledger = str(tmp_path / "ledger.db")
    registry = str(tmp_path / "registry.db")
    owner = WitnessAuthority(witness, ledger, registry)
    contender = WitnessAuthority(witness, ledger, registry)

    def reject(*args, **kwargs):
        raise WitnessError("contender identity validation ran")

    monkeypatch.setattr(contender, "_validate_stable_paths", reject)
    with owner.locked():
        with pytest.raises(WitnessError, match="contender identity validation ran"):
            with contender.locked():
                pass


def test_witness_rejects_lock_file_identity_replacement(tmp_path):
    authority = WitnessAuthority(
        str(tmp_path / "witness.json"), str(tmp_path / "ledger.db"),
        str(tmp_path / "registry.db"),
    )
    with authority.locked():
        pass
    os.unlink(authority.lock_path)
    with open(authority.lock_path, "wb") as stream:
        stream.write(b"replacement")
    with pytest.raises(WitnessError, match="lock file identity changed"):
        with authority.locked():
            pass


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlink unavailable")
def test_witness_rejects_symlink_component_after_construction(tmp_path):
    parent = tmp_path / "parent"
    parent.mkdir()
    authority = WitnessAuthority(
        str(parent / "witness.json"), str(parent / "ledger.db"),
        str(parent / "registry.db"),
    )
    moved = tmp_path / "real-parent"
    parent.rename(moved)
    try:
        os.symlink(moved, parent, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this host")
    with pytest.raises(WitnessError, match="symlink/reparse"):
        authority.read()


@pytest.mark.parametrize("mutation", ["duplicate", "whitespace", "trailing", "bom"])
def test_witness_parser_rejects_noncanonical_or_ambiguous_bytes(tmp_path, mutation):
    state_id = "1" * 64
    raw = _canonical(_document(state_id, 0, GENESIS))
    if mutation == "duplicate":
        text = raw.decode("utf-8")
        raw = text.replace('{', '{"schema":"duplicate",', 1).encode("utf-8")
    elif mutation == "whitespace":
        raw = b" " + raw
    elif mutation == "trailing":
        raw = raw + b"\n"
    else:
        raw = b"\xef\xbb\xbf" + raw
    path = tmp_path / "witness.json"
    path.write_bytes(raw)
    authority = WitnessAuthority(
        str(path), str(tmp_path / "ledger.db"), str(tmp_path / "registry.db")
    )
    with pytest.raises(WitnessError):
        authority.read()


def test_offline_migration_is_packaged_module_and_not_mcp_surface():
    import continuityos.gate.witness_migrate as migration
    assert migration.migrate.__module__ == "continuityos.gate.witness_migrate"
    names = {tool["name"] for tool in TOOLS}
    assert not any("migrate" in name or "witness" in name for name in names)
    completed = subprocess.run(
        [sys.executable, "-m", "continuityos.gate.witness_migrate", "--help"],
        cwd=os.getcwd(), capture_output=True, text=True, timeout=20,
    )
    assert completed.returncode == 0, completed.stderr
    assert "--ledger" in completed.stdout and "--registry" in completed.stdout
    assert "--witness" in completed.stdout


@pytest.mark.parametrize("error", [WitnessError, RuntimeError, ValueError, PermissionError])
def test_product_lazy_broker_witness_failure_is_structured_hold(monkeypatch, error):
    from continuityos.mcp_server import Server

    server = Server.__new__(Server)
    server.turns = 0
    request_id = "rollback-restart"
    message = "ledger is shorter than witnessed frontier"
    calls = []

    def fail_broker():
        calls.append("init")
        raise error(message)

    monkeypatch.setattr(server, "_gate_broker", fail_broker)
    execution = json.loads(server.call("execute_preflight", {"request_id": request_id}))
    assert calls == ["init"]
    preflight = json.loads(server.call("preflight_exec", {
        "request_id": request_id, "argv": [sys.executable],
        "cwd": os.getcwd(), "paths": [],
    }))
    assert calls == ["init", "init"]
    # Initialization failed before lookup. No request supplies its own binding.
    assert preflight == {
        "request_id": request_id,
        "request_key": GateBroker._key(request_id),
        "preflight_hash": None,
        "decision": "HELD",
        "state": "HELD",
        "reused": False,
        "reasons": [f"witness validation error: {error.__name__}: {message}"],
    }
    assert classify(None, execution).outcome == "HELD_UNBOUND"
    assert execution == {
        **preflight,
        "execution_receipt_schema": "continuityos.gate.execution-receipt.v2",
        "executed_basis": None,
        "execution_started_marker_present": None,
        "process_exit_receipt_confirmed": None,
        "execution_evidence": "NO_VERIFIED_TERMINAL_RECEIPT",
        "effect_state": "UNKNOWN_EFFECT",
        "effect_receipt_verified": False,
        "automatic_replay_authorized": False,
        "transport_idempotency_verified": False,
    }


def test_offline_migration_of_terminal_r13_request_preserves_cached_state(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(GateBroker, "_load_adapter", _allow)
    ledger_path = str(tmp_path / "legacy-ledger.db")
    registry_path = str(tmp_path / "legacy-registry.db")
    witness_path = str(tmp_path / "external" / "witness.json")
    legacy = GateBroker(registry_path, ledger_path)
    expected = _preflight(legacy, tmp_path, "migrate-terminal")["preflight_hash"]
    first = legacy.execute_preflight("migrate-terminal")
    assert first["state"] == "TERMINAL"
    assert first["preflight_hash"] == expected
    assert (tmp_path / "effect.txt").read_text() == "x"
    result = migrate(ledger_path, registry_path, witness_path)
    migrated = GateBroker(
        registry_path, ledger_path, witness_path=witness_path
    )
    cached = migrated.execute_preflight("migrate-terminal")
    assert cached["state"] == "CACHED"
    assert cached["preflight_hash"] == expected
    assert cached["cached"] is True
    assert (tmp_path / "effect.txt").read_text() == "x"
    assert migrated.witness.read()["event_count"] == result["event_count"]


def test_offline_migration_recovers_after_witness_before_metadata(
    tmp_path, monkeypatch
):
    import continuityos.gate.witness_migrate as migration
    ledger_path = str(tmp_path / "legacy-ledger.db")
    registry_path = str(tmp_path / "legacy-registry.db")
    witness_path = str(tmp_path / "external" / "witness.json")
    GateBroker(registry_path, ledger_path)
    with Ledger(ledger_path) as ledger:
        ledger.append("legacy", {"valid": True})
    real_commit = migration._commit_metadata
    monkeypatch.setattr(
        migration, "_commit_metadata",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            OSError("injected crash after witness")
        ),
    )
    with pytest.raises(OSError, match="after witness"):
        migration.migrate(ledger_path, registry_path, witness_path)
    doc = WitnessAuthority(witness_path, ledger_path, registry_path).read()
    with sqlite3.connect(ledger_path) as ledger, sqlite3.connect(registry_path) as registry:
        assert migration._metadata(ledger) is None
        assert migration._metadata(registry) is None
    monkeypatch.setattr(migration, "_commit_metadata", real_commit)
    recovered = migration.migrate(ledger_path, registry_path, witness_path)
    assert recovered["state_id"] == doc["state_id"]


def test_offline_migration_recovers_after_split_metadata_commit(
    tmp_path, monkeypatch
):
    import continuityos.gate.witness_migrate as migration
    ledger_path = str(tmp_path / "legacy-ledger.db")
    registry_path = str(tmp_path / "legacy-registry.db")
    witness_path = str(tmp_path / "external" / "witness.json")
    GateBroker(registry_path, ledger_path)
    with Ledger(ledger_path) as ledger:
        ledger.append("legacy", {"valid": True})
    real_commit = migration._commit_metadata
    calls = {"count": 0}
    def fail_second(con, state_id):
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("injected crash between metadata commits")
        return real_commit(con, state_id)
    monkeypatch.setattr(migration, "_commit_metadata", fail_second)
    with pytest.raises(OSError, match="between metadata commits"):
        migration.migrate(ledger_path, registry_path, witness_path)
    doc = WitnessAuthority(witness_path, ledger_path, registry_path).read()
    with sqlite3.connect(ledger_path) as ledger, sqlite3.connect(registry_path) as registry:
        assert migration._metadata(ledger) == doc["state_id"]
        assert migration._metadata(registry) is None
    monkeypatch.setattr(migration, "_commit_metadata", real_commit)
    recovered = migration.migrate(ledger_path, registry_path, witness_path)
    assert recovered["state_id"] == doc["state_id"]
    migrated = GateBroker(registry_path, ledger_path, witness_path=witness_path)
    assert migrated.witness.read()["state_id"] == doc["state_id"]


def test_fresh_bootstrap_recovers_after_witness_before_databases(tmp_path):
    witness_path = str(tmp_path / "outside" / "witness.json")
    ledger_path = str(tmp_path / "ledger.db")
    registry_path = str(tmp_path / "registry.db")
    authority = WitnessAuthority(witness_path, ledger_path, registry_path)
    doc = authority.bootstrap()
    assert os.path.exists(witness_path)
    assert not os.path.exists(ledger_path)
    assert not os.path.exists(registry_path)
    recovered = GateBroker(
        registry_path, ledger_path, witness_path=witness_path
    )
    assert recovered.witness.read()["state_id"] == doc["state_id"]
    with recovered._ledger() as ledger:
        assert ledger.state_id() == doc["state_id"]
    with sqlite3.connect(registry_path) as registry:
        assert registry.execute(
            "SELECT state_id FROM governance_metadata WHERE singleton=1"
        ).fetchone()[0] == doc["state_id"]


def test_fresh_bootstrap_recovers_empty_registry_fragment(tmp_path):
    witness_path = str(tmp_path / "outside" / "witness.json")
    ledger_path = str(tmp_path / "ledger.db")
    registry_path = str(tmp_path / "registry.db")
    authority = WitnessAuthority(witness_path, ledger_path, registry_path)
    doc = authority.bootstrap()
    with sqlite3.connect(registry_path) as registry:
        registry.execute("""CREATE TABLE broker_requests(
            request_key TEXT PRIMARY KEY, action_sha256 TEXT NOT NULL,
            preflight_hash TEXT NOT NULL UNIQUE, created_ts REAL NOT NULL)""")
        registry.commit()
    recovered = GateBroker(
        registry_path, ledger_path, witness_path=witness_path
    )
    assert recovered.witness.read()["state_id"] == doc["state_id"]
    with recovered._ledger() as ledger:
        assert ledger.frontier()["event_count"] == 0


def test_fresh_bootstrap_refuses_nonempty_partial_registry(tmp_path):
    witness_path = str(tmp_path / "outside" / "witness.json")
    ledger_path = str(tmp_path / "ledger.db")
    registry_path = str(tmp_path / "registry.db")
    WitnessAuthority(witness_path, ledger_path, registry_path).bootstrap()
    with sqlite3.connect(registry_path) as registry:
        registry.execute("""CREATE TABLE broker_requests(
            request_key TEXT PRIMARY KEY, action_sha256 TEXT NOT NULL,
            preflight_hash TEXT NOT NULL UNIQUE, created_ts REAL NOT NULL)""")
        registry.execute(
            "INSERT INTO broker_requests VALUES(?,?,?,?)",
            ("1" * 64, "2" * 64, "3" * 64, 1.0),
        )
        registry.commit()
    with pytest.raises(WitnessError, match="safe GENESIS"):
        GateBroker(registry_path, ledger_path, witness_path=witness_path)


def test_authority_rejects_lexical_alias_to_witness_lock(tmp_path):
    witness = tmp_path / "witness.json"
    lock = str(witness) + ".lock"
    with pytest.raises(WitnessError, match="paths must be distinct"):
        WitnessAuthority(str(witness), lock, str(tmp_path / "registry.db"))
    with pytest.raises(WitnessError, match="paths must be distinct"):
        WitnessAuthority(str(witness), str(tmp_path / "ledger.db"), lock)


@pytest.mark.parametrize("role", ["ledger", "registry"])
def test_authority_rejects_hardlink_alias_to_existing_lock(tmp_path, role):
    witness = tmp_path / "witness.json"
    lock = tmp_path / "witness.json.lock"
    lock.write_bytes(b"0")
    ledger = tmp_path / "ledger.db"
    registry = tmp_path / "registry.db"
    alias = ledger if role == "ledger" else registry
    os.link(lock, alias)
    with pytest.raises(WitnessError, match="alias each other"):
        WitnessAuthority(str(witness), str(ledger), str(registry))


@pytest.mark.skipif(os.name != "nt", reason="Windows junction contract")
def test_windows_junction_component_is_rejected(tmp_path):
    real = tmp_path / "real"
    junction = tmp_path / "junction"
    real.mkdir()
    made = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(real)], capture_output=True, text=True)
    if made.returncode != 0:
        pytest.skip("junction creation unavailable")
    with pytest.raises(WitnessError, match="reparse"):
        WitnessAuthority(str(junction / "witness.json"), str(tmp_path / "ledger.db"), str(tmp_path / "registry.db"))