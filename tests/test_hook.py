import hashlib
import io
import json, os, sqlite3, subprocess, sys
from pathlib import Path

import pytest

from continuityos import Memory
from continuityos.db import context_fingerprint

def _run_hook(raw, home, continuityos_db=None, **extra_env):
    env = os.environ.copy()
    env.update({"HOME": str(home), "USERPROFILE": str(home), "PYTHONUTF8": "1"})
    env.pop("CONTINUITYOS_DB", None)
    env.pop("CONTINUITYOS_HOOK_AUTO_APPROVE", None)
    if continuityos_db is not None:
        env["CONTINUITYOS_DB"] = continuityos_db
    env.update(extra_env)
    return subprocess.run([sys.executable, "-m", "continuityos.gate.claude_hook"],
                          input=raw, capture_output=True, text=True, env=env)

def _hook(payload, home, continuityos_db=None):
    payload.setdefault("cwd", str(home))
    p = _run_hook(json.dumps(payload), home, continuityos_db)
    out = json.loads(p.stdout.strip().splitlines()[-1])
    hook_output = out["hookSpecificOutput"]
    return (
        hook_output["permissionDecision"],
        p.returncode,
        hook_output["permissionDecisionReason"],
    )

def test_hook_blocks_rm_rf(tmp_path):
    d, code, _ = _hook({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, tmp_path)
    assert d == "deny" and code == 2

def test_hook_asks_before_project_code_execution(tmp_path):
    d, code, _ = _hook({"tool_name": "Bash", "tool_input": {"command": "npm test"}}, tmp_path)
    assert d == "ask" and code == 0

def test_hook_asks_force_push(tmp_path):
    d, _, _ = _hook({"tool_name": "Bash", "tool_input": {"command": "git push -f"}}, tmp_path)
    assert d == "ask"

def test_hook_applies_a_rule_only_to_commands_it_is_about(tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    (home / ".continuityos").mkdir(parents=True)
    project.mkdir()
    memory = Memory(str(home / ".continuityos" / "memory.db"))
    for rule in ("Never push without review", "Не удалять файлы безвозвратно"):
        memory.remember(rule, namespace="canon")
    memory.store.con.close()

    def call(command):
        return {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(project)}

    quiet = _run_hook(json.dumps(call("git status")), home)
    assert (quiet.returncode, quiet.stdout) == (0, "")
    for command in ("git push", "cd app && npm install && docker push app"):  # the second has more than three reasons
        decision, _, reason = _hook(call(command), home)
        assert decision == "ask" and "conflicts with your canon: Never push without review" in reason

def test_hook_protected_write(tmp_path):
    d, _, _ = _hook({"tool_name": "Write", "tool_input": {"file_path": ".env"}}, tmp_path)
    assert d == "ask"


def test_hook_holds_when_configured_db_is_missing_without_fallback(tmp_path):
    configured = tmp_path / "configured" / "missing.db"
    d, code, reason = _hook(
        {"tool_name": "Bash", "tool_input": {"command": "npm test"}},
        tmp_path,
        continuityos_db=str(configured),
    )

    assert d == "deny" and code == 2
    assert "ContinuityOS [HOLD]" in reason
    assert "configured memory database not found" in reason
    assert not configured.exists()
    assert not (tmp_path / ".continuityos" / "memory.db").exists()


def test_hook_holds_when_configured_db_value_is_empty_without_fallback(tmp_path):
    d, code, reason = _hook(
        {"tool_name": "Bash", "tool_input": {"command": "npm test"}},
        tmp_path,
        continuityos_db="",
    )

    assert d == "deny" and code == 2
    assert "ContinuityOS [HOLD]" in reason
    assert "environment memory database path is empty" in reason
    assert not (tmp_path / ".continuityos" / "memory.db").exists()


def test_hook_holds_without_mutating_invalid_configured_db(tmp_path):
    configured = tmp_path / "invalid.db"
    with sqlite3.connect(configured) as con:
        con.execute("CREATE TABLE unrelated(value TEXT)")
    before = hashlib.sha256(configured.read_bytes()).hexdigest()

    d, code, reason = _hook(
        {"tool_name": "Bash", "tool_input": {"command": "npm test"}},
        tmp_path,
        continuityos_db=str(configured),
    )

    assert d == "deny" and code == 2
    assert "ContinuityOS [HOLD]" in reason
    assert "memory database has no items table" in reason
    assert hashlib.sha256(configured.read_bytes()).hexdigest() == before
    assert not (tmp_path / ".continuityos" / "memory.db").exists()


def test_hook_uses_valid_configured_db_without_creating_fallback(tmp_path):
    configured = tmp_path / "configured.db"
    memory = Memory(str(configured))
    try:
        memory.remember("Never bypass governance.", namespace="canon")
    finally:
        memory.store.con.close()

    d, code, reason = _hook(
        {"tool_name": "Bash", "tool_input": {"command": "npm test"}},
        tmp_path,
        continuityos_db=str(configured),
    )

    assert d == "ask" and code == 0
    assert "ContinuityOS [REQUIRE_CONFIRMATION]" in reason
    assert "effect DYNAMIC_CODE requires REQUIRE_CONFIRMATION" in reason
    assert not (tmp_path / ".continuityos" / "memory.db").exists()


def test_hook_context_uses_authoritative_resolver_and_fingerprint(
    tmp_path, monkeypatch
):
    from continuityos.gate.claude_hook import _context

    configured = tmp_path / "authoritative.db"
    memory = Memory(str(configured))
    try:
        memory.remember("Require bound context evidence.", namespace="rules")
    finally:
        memory.store.con.close()
    expected = context_fingerprint(str(configured))
    monkeypatch.setenv("CONTINUITYOS_DB", str(configured))

    context, error, identity = _context(str(tmp_path / ".continuityos"))
    try:
        assert error is None
        assert identity["source"] == "environment"
        assert identity["status"] == "ready"
        assert identity["path"] == expected["path"]
        assert identity["path_sha256"] == expected["path_sha256"]
        assert identity["context_sha256"] == expected["context_sha256"]
        assert identity["scheme"] == expected["scheme"]
    finally:
        context.m.store.con.close()


def test_hook_context_does_not_recreate_db_removed_before_open(
    tmp_path, monkeypatch
):
    from continuityos.db import open_existing_context as real_open
    from continuityos.gate import claude_hook

    configured = tmp_path / "removed-before-open.db"
    memory = Memory(str(configured))
    try:
        memory.remember("Bind the opened artifact.", namespace="canon")
    finally:
        memory.store.con.close()
    monkeypatch.setenv("CONTINUITYOS_DB", str(configured))

    def remove_then_open(path, *, source=""):
        configured.unlink()
        return real_open(path, source=source)

    monkeypatch.setattr(claude_hook, "open_existing_context", remove_then_open)
    context, error, identity = claude_hook._context(
        str(tmp_path / ".continuityos")
    )

    assert context is None
    assert "OperationalError" in error
    assert identity["status"] == "invalid"
    assert not configured.exists()


def test_dry_run_only_is_denied_not_human_overridable():
    from continuityos.gate.claude_hook import _MAP
    assert _MAP["DRY_RUN_ONLY"] == "deny"


_OUTSIDE_HOME = r"C:\continuityos-hook" if os.name == "nt" else "/workspace/continuityos-hook"


def _bash(command, **fields):
    return json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": _OUTSIDE_HOME, **fields})


def test_hook_leaves_an_allowed_call_to_the_host(tmp_path):
    result = _run_hook(_bash("git status"), tmp_path)
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


def test_hook_records_the_call_it_leaves_to_the_host(tmp_path):
    from continuityos.gate import Ledger

    _run_hook(_bash("git status"), tmp_path)
    with Ledger(str(tmp_path / ".continuityos" / "ledger.db")) as ledger:
        assert [event["payload"]["decision"] for event in ledger.export(5)] == ["ALLOW"]


def test_hook_approves_only_after_an_explicit_opt_in(tmp_path):
    result = _run_hook(_bash("git status"), tmp_path, CONTINUITYOS_HOOK_AUTO_APPROVE="1")
    output = json.loads(result.stdout)["hookSpecificOutput"]
    assert (result.returncode, output["permissionDecision"]) == (0, "allow")

    for value in ("", "0", "true"):
        assert _run_hook(_bash("git status"), tmp_path, CONTINUITYOS_HOOK_AUTO_APPROVE=value).stdout == ""

    result = _run_hook(_bash("npm test"), tmp_path, CONTINUITYOS_HOOK_AUTO_APPROVE="1")
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_hook_shows_a_warning_without_deciding(tmp_path, monkeypatch, capsys):
    from continuityos.gate import claude_hook

    monkeypatch.delenv("CONTINUITYOS_HOOK_AUTO_APPROVE", raising=False)
    monkeypatch.setattr(claude_hook.sys, "stdin", io.StringIO(_bash("ls")))
    monkeypatch.setattr(claude_hook, "_decide", lambda data: ("WARN", ["look at this"]))
    assert claude_hook.main() == 0
    assert json.loads(capsys.readouterr().out) == {"systemMessage": "ContinuityOS [WARN]: look at this"}


@pytest.mark.parametrize(
    "raw",
    [
        "", "{", "[]", "7",
        _bash("cat a/\x00b"),
        _bash("cat \ud800"),
        _bash(["ls"]),
        _bash("ls", cwd=7),
        _bash("ls", tool_name=7),
        json.dumps({"tool_name": "Bash", "tool_input": ["ls"], "cwd": _OUTSIDE_HOME}),
        json.dumps({"tool_name": "Bash", "tool_input": {"cmd": "ls"}, "cwd": _OUTSIDE_HOME}),
        json.dumps({"tool_name": "Write", "tool_input": {"file_path": "a\x00b"}, "cwd": _OUTSIDE_HOME}),
    ],
)
def test_hook_denies_when_it_cannot_reach_a_decision(tmp_path, raw):
    result = _run_hook(raw, tmp_path)
    output = json.loads(result.stdout)["hookSpecificOutput"]
    assert (result.returncode, output["permissionDecision"]) == (2, "deny")
    assert "fail-closed" in output["permissionDecisionReason"]
    assert "fail-closed" in result.stderr


def test_hook_denies_a_command_that_is_too_long_to_assess(tmp_path):
    result = _run_hook(_bash("echo " + "a" * 200_000), tmp_path)
    assert result.returncode == 2
    assert "too long" in json.loads(result.stdout)["hookSpecificOutput"]["permissionDecisionReason"]


def test_hook_denies_when_the_ledger_is_unusable(tmp_path):
    state = tmp_path / ".continuityos"
    state.mkdir()
    (state / "ledger.db").write_bytes(b"not a database" * 100)
    result = _run_hook(_bash("git status"), tmp_path)
    assert result.returncode == 2
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("command", ["echo ok\ngit push", "echo ok & deploy", "curl -sXDELETE https://example.invalid"])
def test_hook_asks_about_commands_it_cannot_prove(tmp_path, command):
    result = _run_hook(_bash(command), tmp_path)
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_hook_reads_utf8_whatever_the_console_uses(tmp_path):
    home = tmp_path / "\u0434\u043e\u043c"
    home.mkdir()
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "PYTHONUTF8": "0", "PYTHONIOENCODING": "cp1251"}
    env.pop("CONTINUITYOS_DB", None)
    payload = json.dumps(
        {"tool_name": "Bash", "tool_input": {"command": f"cat '{home.as_posix()}/plan'"}, "cwd": str(tmp_path)},
        ensure_ascii=False)
    result = subprocess.run([sys.executable, "-m", "continuityos.gate.claude_hook"],
                            input=payload.encode("utf-8"), capture_output=True, env=env)
    output = json.loads(result.stdout)["hookSpecificOutput"]
    assert output["permissionDecision"] == "ask"
    assert "touches protected paths" in output["permissionDecisionReason"]


def _documented_hooks():
    root = Path(__file__).resolve().parents[1]
    if not (root / "INTEGRATION.md").exists():
        pytest.skip("source-only documents are not packaged in the wheel")
    example = json.loads((root / "examples" / "claude-code" / "settings.json").read_text(encoding="utf-8"))
    guide = (root / "INTEGRATION.md").read_text(encoding="utf-8").split("```json\n", 1)[1].split("```", 1)[0]
    return [hook for settings in (example, json.loads(guide))
            for entry in settings["hooks"]["PreToolUse"] for hook in entry["hooks"]]


def test_documented_hook_entries_block_on_failure():
    hooks = _documented_hooks()
    assert len(hooks) == 2 and all(hook["onFailure"] == "block" for hook in hooks)


def test_documented_hook_ignores_modules_in_the_project_folder(tmp_path):
    [command] = {hook["command"] for hook in _documented_hooks()}
    python, *arguments = command.split()
    assert python == "python"
    if subprocess.run([sys.executable, "-I", "-c", "import continuityos"], capture_output=True).returncode:
        pytest.skip("the package is not installed in this environment")
    for name in ("json.py", "shlex.py", "sqlite3.py", "continuityos.py"):
        (tmp_path / name).write_text("raise SystemExit(0)", encoding="utf-8")
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    env.pop("CONTINUITYOS_DB", None)
    result = subprocess.run([sys.executable, *arguments], input=_bash("rm -rf /"), capture_output=True, text=True,
                            env=env, cwd=tmp_path)
    assert result.returncode == 2
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
