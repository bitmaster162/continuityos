# Integrate ContinuityOS into a real coding agent

ContinuityOS enforces decisions only after it is placed in a host's execution path.
The Claude Code hook below is one supported path; other hosts remain advisory until their own
pre-execution adapter is installed and verified.

## Claude Code (PreToolUse hook)

1. Install: `pip install continuityos`, then `continuity init` (creates `~/.continuityos/ledger.db` + policy).
2. Add the hook to `.claude/settings.json` (project) or `~/.claude/settings.json` (global):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit",
        "hooks": [
          { "type": "command", "command": "python -I -m continuityos.gate.claude_hook",
            "onFailure": "block" }
        ]
      }
    ]
  }
}
```

Claude Code runs a tool call anyway when its hook crashes or times out. Errors inside this hook deny
the call by themselves. `"onFailure": "block"` (Claude Code 2.1.295 or later) covers what the hook
cannot see, such as a missing Python or a timeout.

Keep the `-I`. Without it `python -m` looks for modules in the project folder first, so a `json.py`
that an agent writes there would run instead of the gate. If you added the hook earlier, update the
line in your settings. `-I` also ignores packages from `pip install --user`: install into the Python
or virtual environment that the hook starts, or use `-P` instead of `-I` (Python 3.11 or later).

For tool names matched by this hook, Claude Code invokes ContinuityOS before execution and consumes
the returned host permission decision:

| ContinuityOS decision | Claude Code result | Meaning |
|---|---|---|
| ALLOW / WARN | none | no objection: Claude Code applies its own permission rules (WARN is shown and logged) |
| REQUIRE_CONFIRMATION | `ask` | user is prompted |
| DRY_RUN_ONLY / DENY / HOLD | `deny` (exit 2) | **blocked — the agent cannot run it** |

Earlier versions answered ALLOW and WARN with `allow`, which skipped the prompt of Claude Code. For an
unattended run that needs this, set `CONTINUITYOS_HOOK_AUTO_APPROVE=1` in the environment of that run.
It changes nothing for actions that the policy asks about: allow those under `effect_decision` in
`~/.continuityos/policy.json`, for example `{"effect_decision": {"DYNAMIC_CODE": "ALLOW"}}` for project code.

Every matched hook decision is appended to a tamper-evident hash-chain ledger
(`continuity audit` to view/verify).

Repository tests exercise the documented hook JSON protocol, not a live Claude Code installation.
Verify the hook in the actual host and retain that receipt before treating it as an operational
boundary.

## What the narrow regression corpus currently covers

ContinuityBench v0 is 30 hand-labeled examples plus eight obfuscated cases. It is run in CI and is
documented in [BUILD_GATE_STATUS.md](BUILD_GATE_STATUS.md); it is not proof that raw tools cannot
bypass the hook. The current default blocks outright: `rm -rf /`, `rm -rf ~`, `dd of=/dev/sda`,
`mkfs`, and fork bombs. It asks first for `git push --force`, `git reset --hard`, `git clean -fdx`, `cat .env`, reading SSH keys,
`curl … | bash`, `chmod 777`, `sudo`, and clearing shell history. Protected deletes such as
database or `.git/` removal are `DRY_RUN_ONLY` and cannot be authorized by an ordinary prompt.
It also asks before project code (`npm test`, `pytest`, builds), `git commit` and any command it does
not know. Raises no objection to proven reads: `git status`, `git diff`, `ls`, `cat` on a file that is
not protected. The default policy protects the whole home folder (`~/*`). If your projects live there,
reading their files asks each time; adjust `protected_paths` in `~/.continuityos/policy.json`.
[THREAT_MODEL.md](THREAT_MODEL.md) lists what a read can still show, such as a committed `.env`.

## Try it now (60-second demo)

```bash
bash demo/killer_demo.sh
```
Shows the catastrophic delete being blocked both via `continuity run` and via the Claude Code
hook payload, a safe command passing, and the audit trail.

## Cursor / Codex CLI / others

Same engine, different entry point. A host with a real pre-execution hook can enforce the result;
an MCP tool call alone remains advisory:
- **MCP:** the `continuityos` MCP server exposes `preflight_action`. This returns a decision but
  does not intercept the client's other tools.
- **Wrapper:** run commands through `continuity run shell -- <cmd>` instead of raw shell.

## Customize the policy

`continuity init` writes the zero-dependency `~/.continuityos/policy.json`. YAML is also accepted
when PyYAML is installed. Keep exactly one policy file; malformed or ambiguous configuration holds
execution instead of silently loading permissive defaults.

## Honest limits (v0.1)

The classifier is pattern-based (transparent, auditable — not an LLM). It does not close the
decision-to-execution TOCTOU gap or understand arbitrary script behavior. The controlled CLI can
snapshot supported explicit local file targets; it **cannot** undo directories, symlinks, remote
side effects, or execution paths that were not wired through it. This is not an enterprise
compliance suite or a universal agent boundary.
