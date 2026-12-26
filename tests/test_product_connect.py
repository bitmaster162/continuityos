from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from continuityos import connect
from continuityos import current_entrypoints


def _pass_verify(db_path: str, timeout: float = 5.0):
    return {
        "verified": True,
        "reason": "MCP_INITIALIZE_PASS",
        "returncode": 0,
        "response": {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "test"}},
        "stderr": "",
        "command": ["python", "-m", "continuityos.mcp_server", "--db", db_path],
    }


def _fail_verify(db_path: str, timeout: float = 5.0):
    return {
        "verified": False,
        "reason": "MCP_INITIALIZE_FAILED",
        "returncode": 1,
        "response": None,
        "stderr": "synthetic failure",
        "command": ["python", "-m", "continuityos.mcp_server", "--db", db_path],
    }


def test_entry_names_the_python_of_a_virtual_environment(tmp_path, monkeypatch):
    link = tmp_path / "venv" / "bin" / "python"
    link.parent.mkdir(parents=True)
    try:
        link.symlink_to(sys.executable)
    except OSError:
        pytest.skip("this system does not allow symbolic links")
    monkeypatch.setattr(sys, "executable", str(link))
    monkeypatch.setattr(sys, "base_prefix", "/usr")
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "venv"))
    assert connect._server("memory.db")["command"] == os.path.normcase(str(link))
    monkeypatch.setattr(sys, "prefix", "/usr")
    assert connect._server("memory.db")["command"] == os.path.normcase(os.path.realpath(link))


def test_verification_fails_when_the_written_entry_cannot_start(tmp_path, monkeypatch):
    missing = str(tmp_path / "no-such-python")
    monkeypatch.setattr(connect, "_python", lambda: missing)
    result = connect._verify_mcp(str(tmp_path / "memory.db"))
    assert result["command"][0] == missing and not result["verified"]


def test_entry_carries_the_embedder_and_keeps_other_variables(tmp_path, monkeypatch, capsys):
    config, db = tmp_path / "mcp.json", tmp_path / "memory.db"
    db.write_bytes(b"")
    monkeypatch.setattr(connect.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(connect, "_verify_mcp", _pass_verify)
    command = ["cursor", "--db", str(db), "--config", str(config)]

    def env():
        return json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["continuityos"].get("env")

    def connected():
        capsys.readouterr()
        assert connect.main([*command, "--status", "--json"]) == 0
        return json.loads(capsys.readouterr().out)["clients"][0]["connected"]

    monkeypatch.delenv("CONTINUITYOS_EMBEDDER", raising=False)
    assert connect.main([*command, "--yes"]) == 0 and env() is None
    value = json.loads(config.read_text(encoding="utf-8"))
    value["mcpServers"]["continuityos"]["env"] = {"HTTPS_PROXY": "http://proxy"}
    config.write_text(json.dumps(value), encoding="utf-8")
    assert connected()

    monkeypatch.setenv("CONTINUITYOS_EMBEDDER", "fast")
    assert not connected()
    assert connect.main([*command, "--yes"]) == 0
    assert env() == {"HTTPS_PROXY": "http://proxy", "CONTINUITYOS_EMBEDDER": "fast"} and connected()

    monkeypatch.delenv("CONTINUITYOS_EMBEDDER")
    assert connect.main([*command, "--yes"]) == 0
    assert env() == {"HTTPS_PROXY": "http://proxy"}


def test_entry_keeps_the_other_fields_of_the_user():
    server = {"command": "python", "args": ["-m", "continuityos.mcp_server", "--db", "new.db"]}
    mine = {"command": "old", "args": ["--policy", "x"], "type": "stdio", "timeout": 120, "alwaysAllow": ["recall"]}
    config = {"mcpServers": {"continuityos": mine, "other": {"url": "https://other.example"}}, "theme": "dark"}
    before = json.dumps(config)
    patched = connect._patch_config(config, server)
    assert patched["mcpServers"]["continuityos"] == {**server, "type": "stdio", "timeout": 120, "alwaysAllow": ["recall"]}
    assert patched["mcpServers"]["other"] == {"url": "https://other.example"} and patched["theme"] == "dark"
    assert json.dumps(config) == before
    remote = {"type": "http", "url": "https://memory.example/mcp", "headers": {"X": "1"}, "env": {"A": "1"}}
    for entry in (remote, {**remote, "command": None}, {**remote, "command": "old"}):
        assert connect._patch_config({"mcpServers": {"continuityos": entry}}, server)["mcpServers"]["continuityos"] == server


def test_verification_does_not_lend_the_variables_of_this_shell(tmp_path, monkeypatch):
    seen = {}

    def run(command, **options):
        seen.update(options["env"])
        return subprocess.CompletedProcess(command, 1, "", "")

    monkeypatch.setattr(connect.subprocess, "run", run)
    monkeypatch.setenv("CONTINUITYOS_DB", "other.db")
    monkeypatch.setenv("CONTINUITYOS_EMBEDDER", "hash")
    connect._verify_mcp(str(tmp_path / "memory.db"))
    assert "PATH" in {name.upper() for name in seen}
    assert not {"CONTINUITYOS_DB", "CONTINUITYOS_EMBEDDER"} & set(seen)
    monkeypatch.setenv("CONTINUITYOS_EMBEDDER", "fast")
    connect._verify_mcp(str(tmp_path / "memory.db"))
    assert seen["CONTINUITYOS_EMBEDDER"] == "fast"


def test_verification_runs_the_written_entry(tmp_path, monkeypatch):
    monkeypatch.setenv("CONTINUITYOS_SILENCE_EMBED_WARN", "1")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    root = str(Path(connect.__file__).resolve().parents[1])
    monkeypatch.setenv("PYTHONPATH", root)
    db = str(tmp_path / "memory.db")
    entry = connect._server(db)
    result = connect._verify_mcp(db, timeout=60)
    assert result["command"] == [entry["command"], *entry["args"]]
    assert result["verified"], result


def test_dry_run_writes_nothing(tmp_path, capsys):
    config = tmp_path / "mcp.json"
    db = tmp_path / "memory.db"
    rc = connect.main(["cursor", "--db", str(db), "--config", str(config), "--dry-run", "--json"])
    assert rc == 0
    assert not config.exists()
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["terminal"] == "COS_CONNECT_DRY_RUN_PASS"
    actual_db = receipt["patched_config"]["mcpServers"]["continuityos"]["args"][-1]
    assert os.path.normcase(actual_db) == os.path.normcase(str(db.resolve()))


def test_write_preserves_unrelated_config_and_backup(tmp_path, monkeypatch, capsys):
    config = tmp_path / "claude.json"
    original = {"theme": "dark", "mcpServers": {"other": {"command": "other", "args": []}}}
    original_raw = (json.dumps(original, indent=2) + "\n").encode()
    config.write_bytes(original_raw)
    db = tmp_path / "memory.db"
    db.write_bytes(b"existing-memory")
    state = tmp_path / "connect_state.json"
    monkeypatch.setattr(connect, "_verify_mcp", _pass_verify)
    monkeypatch.setattr(connect, "_state_path", lambda: state)

    rc = connect.main(["claude", "--db", str(db), "--config", str(config), "--yes", "--json"])

    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["terminal"] == "COS_CONNECT_PASS"
    written = json.loads(config.read_text(encoding="utf-8"))
    assert written["theme"] == "dark"
    assert written["mcpServers"]["other"] == original["mcpServers"]["other"]
    assert Path(receipt["backup_path"]).read_bytes() == original_raw


def test_verify_failure_rolls_back(tmp_path, monkeypatch, capsys):
    config = tmp_path / "cursor.json"
    original = {"mcpServers": {"other": {"command": "other"}}}
    original_raw = (json.dumps(original, indent=2) + "\n").encode()
    config.write_bytes(original_raw)
    db = tmp_path / "memory.db"
    db.write_bytes(b"existing-memory")
    state = tmp_path / "connect_state.json"
    monkeypatch.setattr(connect, "_verify_mcp", _fail_verify)
    monkeypatch.setattr(connect, "_state_path", lambda: state)

    rc = connect.main(["cursor", "--db", str(db), "--config", str(config), "--yes", "--json"])

    assert rc == 3
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["terminal"] == "COS_CONNECT_VERIFY_HOLD"
    assert receipt["automatic_rollback"]["terminal"] == "COS_CONNECT_ROLLBACK_PASS"
    assert config.read_bytes() == original_raw


def test_rollback_refuses_drift(tmp_path, monkeypatch, capsys):
    config = tmp_path / "claude.json"
    config.write_text('{"mcpServers":{}}\n', encoding="utf-8")
    db = tmp_path / "memory.db"
    db.write_bytes(b"existing-memory")
    state = tmp_path / "connect_state.json"
    monkeypatch.setattr(connect, "_verify_mcp", _pass_verify)
    monkeypatch.setattr(connect, "_state_path", lambda: state)

    assert connect.main(["claude", "--db", str(db), "--config", str(config), "--yes", "--json"]) == 0
    capsys.readouterr()
    changed = json.loads(config.read_text(encoding="utf-8"))
    changed["user_change"] = True
    config.write_text(json.dumps(changed) + "\n", encoding="utf-8")

    rc = connect.main(["claude", "--db", str(db), "--rollback", "--json"])

    assert rc == 2
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["reason"] == "CONFIG_DRIFTED_SINCE_CONNECT"
    assert json.loads(config.read_text(encoding="utf-8"))["user_change"] is True


def test_status_detects_wrong_db(tmp_path, capsys):
    config = tmp_path / "cursor.json"
    wrong = connect._server(str(tmp_path / "wrong.db"))
    config.write_text(json.dumps({"mcpServers": {"continuityos": wrong}}) + "\n", encoding="utf-8")
    rc = connect.main(["cursor", "--db", str(tmp_path / "right.db"), "--config", str(config), "--status", "--json"])
    assert rc == 0
    status = json.loads(capsys.readouterr().out)["clients"][0]
    assert status["configured"] is True
    assert status["connected"] is False
    assert status["drift"] is True


def test_apply_requires_existing_memory(tmp_path, capsys):
    config = tmp_path / "claude.json"
    rc = connect.main(["claude", "--db", str(tmp_path / "missing.db"), "--config", str(config), "--yes", "--json"])
    assert rc == 2
    assert not config.exists()
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["reason"] == "MEMORY_DB_NOT_FOUND"


def test_write_refuses_drift_after_preview(tmp_path, monkeypatch, capsys):
    config = tmp_path / "claude.json"
    config.write_text(json.dumps({"mcpServers": {"other": {"command": "one"}}}) + "\n", encoding="utf-8")
    db = tmp_path / "memory.db"
    db.write_bytes(b"existing-memory")
    real_preview = connect._preview

    def drifting_preview(*args, **kwargs):
        preview = real_preview(*args, **kwargs)
        config.write_text(json.dumps({"mcpServers": {"other": {"command": "changed"}}}) + "\n", encoding="utf-8")
        return preview

    monkeypatch.setattr(connect, "_preview", drifting_preview)
    rc = connect.main(["claude", "--db", str(db), "--config", str(config), "--yes", "--json"])
    assert rc == 3
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["reason"] == "CONFIG_DRIFTED_AFTER_PREVIEW"
    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["other"]["command"] == "changed"


def test_cos_connect_routes_when_unbound(monkeypatch):
    seen = {}
    def fake_connect(argv=None):
        seen["argv"] = list(argv or [])
        return 7
    monkeypatch.setattr(connect, "main", fake_connect)
    monkeypatch.setattr(current_entrypoints, "current_binding_from_env", lambda env: (None, []))
    assert current_entrypoints.cos_main(["connect", "claude", "--dry-run"]) == 7
    assert seen["argv"] == ["claude", "--dry-run"]


def test_cos_connect_preserves_top_level_db(monkeypatch):
    seen = {}
    def fake_connect(argv=None):
        seen["argv"] = list(argv or [])
        return 0
    monkeypatch.setattr(connect, "main", fake_connect)
    monkeypatch.setattr(current_entrypoints, "current_binding_from_env", lambda env: (None, []))
    assert current_entrypoints.cos_main(["--db", "custom.db", "connect", "cursor", "--dry-run"]) == 0
    assert seen["argv"] == ["--db", "custom.db", "cursor", "--dry-run"]


def test_cos_connect_cannot_bypass_bound_session(monkeypatch):
    called = {"connect": False}
    def fake_connect(argv=None):
        called["connect"] = True
        return 0
    monkeypatch.setattr(connect, "main", fake_connect)
    monkeypatch.setattr(
        current_entrypoints,
        "current_binding_from_env",
        lambda env: ({"challenge": "x", "ack": "y", "challenge_sha256": "z"}, []),
    )
    monkeypatch.setattr(
        current_entrypoints,
        "_verify_binding",
        lambda binding, surface, command: (
            {"binding_verified": True, "authority_generation": "R64", "challenge_id": "cid", "challenge_sha256": "sha"},
            None,
        ),
    )
    assert current_entrypoints.cos_main(["connect", "claude", "--dry-run"]) == 3
    assert called["connect"] is False
