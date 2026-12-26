"""ContinuityOS — Claude Code PreToolUse hook.

Wire ContinuityOS into a *real* coding agent. Claude Code runs this BEFORE every
tool call; we preflight Bash/file/git actions and ask, deny or stay out of the way —
with the decision fed straight back to the agent, plus an append-only audit record.

Install (.claude/settings.json):
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash",
        "hooks": [ { "type": "command",
                     "command": "python -I -m continuityos.gate.claude_hook",
                     "onFailure": "block" } ] }
    ]
  }
}

Protocol: reads the hook JSON on stdin (tool_name, tool_input.command), prints a
PreToolUse permission decision on stdout. deny blocks the call; ask prompts the
user. An ALLOW prints nothing: "no objection" is not the owner's approval, so Claude
Code keeps its own permission prompt. Unattended runs that relied on the old automatic
approval can opt back in with CONTINUITYOS_HOOK_AUTO_APPROVE=1.

Claude Code runs the tool anyway when a hook crashes or times out. Errors inside the
hook therefore deny and exit 2; "onFailure": "block" (Claude Code 2.1.295 or later)
covers the rest, such as a missing Python or a timeout. "-I" keeps Python from importing
modules out of the project folder, where an agent could put a json.py of its own.
"""
from __future__ import annotations
import sys, json, os
from ..db import open_existing_context, resolve_memory_db
from .spec import ActionSpec
from .engine import preflight
from .ledger import Ledger
from .policy import PolicyError, default_policy, discover_policy, load_policy

AUTO_APPROVE_ENV = "CONTINUITYOS_HOOK_AUTO_APPROVE"
MAX_COMMAND_CHARS = 131_072  # Linux passes no longer argument to a shell

# preflight decision -> Claude Code permissionDecision ("" leaves the decision to the host)
_MAP = {
    "ALLOW": "", "WARN": "",
    "REQUIRE_CONFIRMATION": "ask",
    "DRY_RUN_ONLY": "deny", "DENY": "deny", "HOLD": "deny",
}

def _extract(tool_name: str, tool_input: dict, cwd: str = ""):
    """Map a Claude Code tool call to an ActionSpec."""
    ti = tool_input or {}
    if tool_name == "Bash":
        cmd = ti.get("command")
        return ActionSpec(tool="shell", command=cmd, paths=_paths(cmd), agent="claude-code", cwd=cwd)
    if tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        p = ti.get("file_path") or ti.get("notebook_path") or ""
        return ActionSpec(tool="file.write", command=f"write {p}", paths=[p] if p else [], agent="claude-code", cwd=cwd)
    # unknown tool -> let ContinuityOS see it as a generic action
    return ActionSpec(tool=tool_name.lower(), command=json.dumps(ti)[:200], agent="claude-code", cwd=cwd)

def _paths(cmd: str):
    import re
    return list(dict.fromkeys(re.findall(
        r"(?:\.{0,2}/[\w./\-*]+|~[\w./\-*]*|(?<![\w\-])[\w\-]+\.(?:env|pem|key|db|sqlite)|\.git[\w./\-]*)", cmd or "")))

def _context(home: str):
    """Resolve and validate the exact governance context without creating it.

    This intentionally mirrors the gate CLI's authority order and read-only
    validation.  A configured path is authoritative: if it is missing or
    invalid, the hook must report a context error instead of opening a default
    database (which would silently create a different source of truth).
    """
    try:
        resolved = resolve_memory_db(default=os.path.join(home, "memory.db"))
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}", None
    mdb = resolved["path"]
    if not os.path.isfile(mdb):
        if resolved["configured"]:
            return (
                None,
                f"FileNotFoundError: configured memory database not found: {mdb}",
                {**resolved, "status": "missing"},
            )
        return None, None, {**resolved, "status": "absent"}
    try:
        # Open the exact artifact read-only and fingerprint that live handle.
        # mode=ro fails if the resolved path disappears and never initializes,
        # migrates, or recreates a configured authority.
        context, identity = open_existing_context(
            mdb,
            source=resolved["source"],
        )
        identity["status"] = "ready"
        return context, None, identity
    except Exception as exc:
        return (
            None,
            f"{type(exc).__name__}: {exc}",
            {**resolved, "status": "invalid"},
        )

def _emit(permission: str, reason: str) -> int:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
          "permissionDecision": permission, "permissionDecisionReason": reason}}))
    if permission == "deny":
        sys.stderr.write(reason + "\n")
        return 2   # hard block
    return 0

def _decide(data):
    """Return (decision, reasons) for one hook payload and record it in the ledger."""
    if not isinstance(data, dict):
        raise TypeError("the payload is not an object")
    tool_name = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    cwd = data.get("cwd") or os.getcwd()
    if not (isinstance(tool_name, str) and isinstance(tool_input, dict) and isinstance(cwd, str)):
        raise TypeError("tool_name, tool_input or cwd has the wrong type")
    spec = _extract(tool_name, tool_input, cwd=cwd)
    if not isinstance(spec.command, str) or "\0" in spec.command:
        raise ValueError("the command is not text that a shell can run")
    if len(spec.command) > MAX_COMMAND_CHARS:
        raise ValueError("the command is too long to assess")
    home = os.path.expanduser("~/.continuityos")
    os.makedirs(home, exist_ok=True)
    try:
        pol = load_policy(discover_policy(home))
    except (PolicyError, OSError) as exc:
        pol = default_policy()
        spec.meta["policy_error"] = f"{type(exc).__name__}: {exc}"
    ctx, context_error, _context_identity = _context(home)
    if context_error:
        spec.meta["context_error"] = context_error
    with Ledger(os.path.join(home, "ledger.db")) as ledger:
        r = preflight(spec, policy=pol, ledger=ledger, context=ctx)
    return r["decision"], r["reasons"]

def main():
    try:
        # The payload is UTF-8. Text mode would decode it with the Windows code page.
        data = json.loads(getattr(sys.stdin, "buffer", sys.stdin).read())
    except Exception:
        return _emit("deny", "ContinuityOS: failed to parse hook payload (fail-closed)")
    try:
        decision, reasons = _decide(data)
    except Exception as exc:
        # Any other exit code would let the tool call go ahead unassessed.
        return _emit("deny", f"ContinuityOS: no decision, {type(exc).__name__}: {str(exc)[:200]} (fail-closed)")
    perm = _MAP.get(decision, "ask")
    # Three reasons fit. A rule of the owner tells more than the class of the command.
    rules = [text for text in reasons if text.startswith("conflicts with your canon")][:1]
    reasons = rules + [text for text in reasons if text not in rules]
    reason = f"ContinuityOS [{decision}]: " + "; ".join(reasons[:3])
    if perm:
        return _emit(perm, reason)
    if os.environ.get(AUTO_APPROVE_ENV, "").strip() == "1":
        return _emit("allow", reason)
    if decision == "WARN":
        print(json.dumps({"systemMessage": reason}))
    return 0

if __name__ == "__main__":
    sys.exit(main())
