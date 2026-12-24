"""The MCP gate tools on a home where the hook, the CLI or 0.10.3 already wrote a ledger."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

from continuityos.gate.broker import GateBroker
from continuityos.gate.ledger import Ledger
from continuityos.gate.witness import WitnessError
from continuityos.mcp_server import Server
from test_mcp_gate_broker import ROOT, product  # noqa: F401 - pytest fixture


def test_ledger_of_the_hook_keeps_advice_and_holds_execution_until_migrated(product):  # noqa: F811
    start, home, _db, policy_path = product
    state = home / ".continuityos"
    with Ledger(str(state / "ledger.db")) as ledger:
        ledger.append("preflight", {"action": {"tool": "shell", "command": "ls"}, "decision": "ALLOW"})
    advice = {"tool": "exec", "command": "ls", "args": ["ls"], "paths": [], "cwd": str(home)}
    request = {"request_id": "one", "argv": [sys.executable, "-c", "print(1)"],
               "cwd": str(policy_path.parent), "paths": []}
    client = start()

    result, decision = client.call("preflight_action", advice)
    assert not result.get("isError") and decision["decision"] == "ALLOW"
    _, held = client.call("preflight_exec", request)
    assert held["state"] == "HELD"
    assert "python -m continuityos.gate.witness_migrate" in held["reasons"][0]
    assert sorted(path.name for path in state.glob("g*.*")) == ["governance.witness.json.lock"]

    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "PYTHONPATH": str(ROOT)}
    for _again in range(2):  # a second run confirms the same state
        done = subprocess.run([sys.executable, "-m", "continuityos.gate.witness_migrate"],
                              cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stdout + done.stderr

    _, ready = client.call("preflight_exec", request)
    assert ready["decision"] == "ALLOW"
    result, decision = client.call("preflight_action", advice)
    assert not result.get("isError") and decision["decision"] == "ALLOW"
    with Ledger(str(state / "ledger.db")) as ledger:
        assert ledger.verify() == {"ok": True, "verified": 4}


@pytest.mark.parametrize("case", ["lost witness", "explicit witness", "registry"])
def test_other_ledgers_without_a_witness_give_no_advice(product, monkeypatch, case):  # noqa: F811
    _start, home, db, policy_path = product
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    state = home / ".continuityos"
    options = {}
    if case == "lost witness":
        first = Server(str(db), str(policy_path))
        first._gate_broker()
        first.m.store.con.close()
        for name in ("governance.witness.json", "gate_broker.db"):
            (state / name).unlink()
    else:
        with Ledger(str(state / "ledger.db")) as ledger:
            ledger.append("test", {})
        if case == "registry":
            GateBroker(str(state / "gate_broker.db"), str(state / "ledger.db"))
        else:
            options["governance_witness_path"] = str(policy_path.parent / "outside" / "witness.json")
    server = Server(str(db), str(policy_path), **options)
    try:
        with pytest.raises(WitnessError):
            server.call("preflight_action", {"command": "ls", "cwd": str(home)})
    finally:
        server.m.store.con.close()
