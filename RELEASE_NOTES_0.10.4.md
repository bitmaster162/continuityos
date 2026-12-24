# ContinuityOS 0.10.4

This release contains everything that reached `master` since 0.10.3 (August 2026). It changes more than
its number suggests: the gate, the Claude Code hook, the MCP tools and the memory core behave
differently. The memory database, the ledger and `policy.json` of 0.10.3 stay in use.

## Before you upgrade

1. **Claude Code hook.** The hook no longer approves calls. `ALLOW` leaves the decision to Claude Code,
   and any error denies. Replace the entry in your settings:

   ```json
   { "type": "command", "command": "python -I -m continuityos.gate.claude_hook", "onFailure": "block" }
   ```

   `onFailure` needs Claude Code 2.1.295 or later. `-I` cannot see packages from `pip install --user`.
   Use `-P` instead there, which needs Python 3.11 or later.

2. **Gate.** 0.10.3 allowed every command without a known danger sign. Now only proven reads pass without
   a question. Local changes such as `git commit` and `mkdir`, `git push`, package installs, network
   writes, cloud commands, project code such as `npm test` and unknown programs ask first. `ssh`, changes
   with `kubectl`, `helm` or `terraform` and recognised cloud changes are blocked with `HOLD`.

   Unattended runs have nobody to ask. Allow the effects they need in `~/.continuityos/policy.json` and set
   `CONTINUITYOS_HOOK_AUTO_APPROVE=1` for the run. This example allows project code and unknown programs:

   ```json
   { "effect_decision": { "DYNAMIC_CODE": "ALLOW", "UNKNOWN_EXEC": "ALLOW" } }
   ```

3. **Memory written with FastEmbed.** 0.10.3 used FastEmbed whenever it was installed. Now the built-in
   embedder is the default, and vectors of different sizes are not mixed: `cos`, the MCP server and the
   HTTP API stop with `EMBEDDER_DIMENSION_MISMATCH`. Stop the MCP server and other clients and convert the
   memory once:

   ```bash
   cos reembed --out ~/.continuityos/memory.new.db
   ```

   The original is not changed. Use the new file through `--db` or `CONTINUITYOS_DB`. To keep FastEmbed
   instead, set `CONTINUITYOS_EMBEDDER=fast` for `cos` and the MCP server. The hook, `continuity` and the
   HTTP API know only the built-in embedder: on a FastEmbed memory with canon or rules the hook denies
   every call.

4. **MCP tools.** `forget` is no longer offered: deleting is the owner's decision. A canon record sent with
   `remember` is kept as a proposal, and `upsert` and `memory_write_checked` refuse canon. The owner puts a
   rule in force with `cos canon "<rule>"`.

5. **Local HTTP API.** It no longer answers pages of other sites. Without a token it accepts only requests
   to `localhost`, `127.x.x.x` or `[::1]`. Another host name, a remote bind and Docker Compose need
   `CONTINUITYOS_TOKEN`; browser access needs it together with `CONTINUITYOS_ALLOWED_ORIGINS`.

6. **Smaller changes.** Commands that only read, such as `cos handoff`, no longer create an empty memory;
   without one they stop with exit code 2. `cos import --extract` ties each fact to its export file, so a
   newer export of the same chats adds its facts again. `Ledger` from Python needs an absolute path.

## New

- **Gate:** every action gets effect classes derived from its exact arguments. MCP clients can store a
  preflight (`preflight_exec`) and run exactly that action later (`execute_preflight`). If the hook or
  0.10.3 has already written a ledger, stop the clients and run
  `python -m continuityos.gate.witness_migrate` once to enable the two tools.
- **Continuity:** `--project` and `--subject` select exact state, closed loops keep their result and proof,
  checkpoints can be `ACTIVE`, `PAUSED` or `DONE`, and `cos handoff --json` returns a complete snapshot
  with a digest.
- **Import:** `--extract` keeps author, time and exact text spans, and marks results as unreviewed.
- **Backup:** `cos backup` writes a snapshot of the memory database. Stop the MCP server first: a database
  with changes in its write-ahead log is refused.
- **Privacy:** token and cost estimates stay local unless a call explicitly allows the provider.

## Fixed

- `cos connect` inside a virtual environment on Linux and macOS wrote the system Python, which does not
  have the package. Run `cos connect <client> --yes` again if your client could not start the server.

The package also contains experimental modules (Sovereign Twin with its Control Center, Company Twin,
Person Twin, TPM and multi-host approval stores). They are not part of the supported core and grant no
execution authority.

`CHANGELOG.md` has the details, `THREAT_MODEL.md` the limits.

## Checks

- The full test suite passes on Linux and Windows. The wheel is also tested on its own.
- A home folder created by 0.10.3 (memory, ledger, policy) was opened with 0.10.4: recall, canon, handoff,
  doctor, audit, the hook and the MCP server work, including the gate tools. The conversion above was run
  on memories with one and with two vector sizes.
