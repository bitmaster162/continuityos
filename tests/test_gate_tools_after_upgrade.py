"""The MCP gate tools on a home where the hook, the CLI or 0.10.3 already wrote a ledger."""
from __future__ import annotations

import gc
import json
import os
import sys

import pytest

from continuityos.gate import witness_migrate
from continuityos.gate.broker import GateBroker
from continuityos.gate.ledger import Ledger
from continuityos.gate.witness import WitnessError
from continuityos.mcp_server import Server
from continuityos.memory import Memory


@pytest.fixture
def start(tmp_path, monkeypatch):
    """Start MCP servers on one home; ``start.state`` is its .continuityos folder."""
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.delenv("CONTINUITYOS_EMBEDDER", raising=False)
    monkeypatch.setenv("CONTINUITYOS_SILENCE_EMBED_WARN", "1")
    db, policy = tmp_path / "memory.db", tmp_path / "policy.json"
    Memory(str(db)).store.con.close()
    policy.write_text(json.dumps({"effect_decision": {"DYNAMIC_CODE": "ALLOW", "UNKNOWN_EXEC": "ALLOW"}}))
    servers = []

    def start(**options):
        servers.append(Server(str(db), str(policy), **options))
        return servers[-1]

    start.state = tmp_path / ".continuityos"
    yield start
    for server in servers:
        server.m.store.con.close()


def advice(server, cwd):
    return json.loads(server.call("preflight_action", {
        "tool": "exec", "command": "ls", "args": ["ls"], "paths": [], "cwd": str(cwd)}))


def test_ledger_of_the_hook_keeps_advice_and_holds_execution_until_migrated(start, tmp_path, capsys):
    ledger_path = str(start.state / "ledger.db")
    with Ledger(ledger_path) as ledger:
        ledger.append("preflight", {"action": {"tool": "shell", "command": "ls"}, "decision": "ALLOW"})
    request = {"request_id": "one", "argv": [sys.executable, "-c", "print(1)"], "cwd": str(tmp_path)}
    server = start()

    assert advice(server, tmp_path)["decision"] == "ALLOW"
    held = json.loads(server.call("preflight_exec", request))
    assert held["state"] == "HELD"
    assert "python -m continuityos.gate.witness_migrate" in held["reasons"][0]
    assert sorted(path.name for path in start.state.glob("g*.*")) == ["governance.witness.json.lock"]

    assert witness_migrate.main([]) == 0
    assert json.loads(server.call("preflight_exec", request))["decision"] == "ALLOW"
    assert advice(server, tmp_path)["decision"] == "ALLOW"
    with Ledger(ledger_path) as ledger:
        assert ledger.verify() == {"ok": True, "verified": 4}
        ledger.append("test", {"written": "by the hook"})
    assert witness_migrate.main([]) == 0  # a later run only confirms the state
    first, second = capsys.readouterr().out.splitlines()
    assert first.split()[1] == second.split()[1] and "events=5" in second


def test_folder_behind_a_link_keeps_advice(start, tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    try:
        start.state.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("this system does not allow symbolic links")
    server = start()
    for _twice in range(2):
        assert advice(server, tmp_path)["decision"] == "ALLOW"
    held = json.loads(server.call("preflight_exec", {
        "request_id": "one", "argv": ["ls"], "cwd": str(tmp_path)}))
    assert held["state"] == "HELD" and "symlink" in held["reasons"][0]
    assert os.listdir(real) == ["ledger.db"]


@pytest.mark.parametrize("case", ["lost witness", "explicit witness", "registry"])
def test_other_ledgers_without_a_witness_give_no_advice(start, tmp_path, case):
    options = {}
    if case == "lost witness":
        start()._gate_broker()
        gc.collect()  # Windows cannot delete a file that a forgotten connection still holds
        for name in ("governance.witness.json", "gate_broker.db"):
            (start.state / name).unlink()
    else:
        with Ledger(str(start.state / "ledger.db")) as ledger:
            ledger.append("test", {})
        if case == "registry":
            GateBroker(str(start.state / "gate_broker.db"), str(start.state / "ledger.db"))
        else:
            options["governance_witness_path"] = str(tmp_path / "outside" / "witness.json")
    with pytest.raises(WitnessError):
        advice(start(**options), tmp_path)


def test_migration_reports_what_it_cannot_accept(start, capsys):
    assert witness_migrate.main([]) == 2
    assert "not migrated: offline migration requires an existing ledger" in capsys.readouterr().out
