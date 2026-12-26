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

   `python` must be the one that has the package; write its full path if in doubt. `-I` cannot see packages
   from `pip install --user`: use `-P` there, which needs Python 3.11 or later. `onFailure` needs Claude
   Code 2.1.295 or later.

2. **Gate.** 0.10.3 allowed every command without a known danger sign. Now only proven reads pass without
   a question. Local changes such as `git commit` and `mkdir`, `git push`, package installs, network
   writes, cloud commands, project code such as `npm test` and unknown programs ask first, and `grep`,
   `find`, `sed` and `sort` still count as unknown. `ssh`, changes with `kubectl`, `helm` or `terraform`
   and recognised cloud changes are blocked with `HOLD`.

   Unattended runs have nobody to ask. Allow what they need in your policy file, which is
   `~/.continuityos/policy.json` if you have none, and set `CONTINUITYOS_HOOK_AUTO_APPROVE=1` for the run.
   This example allows local work such as `npm test`, `git commit` and `git pull`. Package installs,
   `git push` and shell redirects still ask; deletes ask or are blocked. `UNKNOWN_EXEC` also lets through
   programs that the gate does not know, deploy and system tools included, so name in `forbid_patterns`
   what must never run. A command that contains one of these texts is blocked. `shell` covers the hook,
   `exec` the MCP tools and `continuity run exec`:

   ```json
   {
     "effect_decision": { "LOCAL_MUTATION": "ALLOW", "DYNAMIC_CODE": "ALLOW", "UNKNOWN_EXEC": "ALLOW" },
     "missing_paths_decision": "ALLOW",
     "schema_decision": "DENY",
     "tool_schemas": {
       "shell": { "forbid_patterns": ["deploy", "twine", "shutdown"] },
       "exec": { "forbid_patterns": ["deploy", "twine", "shutdown"] }
     }
   }
   ```

   The texts are matched exactly, capitals included. Your home folder is protected by default: if the
   project lies inside it, commands that name a file still ask until you set `protected_paths` without
   `~/*`. As before, a command that shares its subject with a prohibitive rule in `canon` or `rules` asks,
   whatever the policy allows. Rules that were replaced or have expired no longer count.

3. **Memory written with FastEmbed.** The MCP server of 0.10.3 used FastEmbed whenever it was installed,
   `cos` did not. Now both start with the built-in embedder, and vectors of different sizes are not mixed:
   `cos`, the MCP server and the HTTP API stop with `EMBEDDER_DIMENSION_MISMATCH`, and the hook denies every
   call if such a memory holds canon or rules. Convert the memory once:

   - Stop the MCP server and other clients, Claude Code included.
   - Run `cos reembed --out ~/.continuityos/memory.new.db`. The original is not changed.
   - Move `memory.db` to another folder, together with `memory.db-wal` and `memory.db-shm` if they exist.
     Then rename `memory.new.db` to `memory.db`. Your clients and the hook find it under the old name.

   To keep FastEmbed, set `CONTINUITYOS_EMBEDDER=fast` for `cos reembed` and all later `cos` commands, and
   run `cos connect <client> --yes` again with it: the client entry then carries the variable. The hook,
   `continuity` and the HTTP API know only the built-in embedder.

4. **MCP tools.** `forget` is no longer offered: deleting is the owner's decision. A canon record sent with
   `remember` is kept as a proposal, and `upsert` and `memory_write_checked` refuse canon. The owner puts a
   rule in force with `cos canon "<rule>"`.

5. **Local HTTP API.** It no longer answers pages of other sites. Without a token it accepts only requests
   to `localhost`, `127.x.x.x` or `[::1]`. Another host name, a remote bind and Docker Compose need
   `CONTINUITYOS_TOKEN`; browser access needs it together with `CONTINUITYOS_ALLOWED_ORIGINS`.

6. **Smaller changes.**

   - Commands that only read, such as `cos handoff`, no longer create an empty memory; without one they
     stop with exit code 2.
   - `cos handoff` and `cos boot` print every rule and loop instead of the first ones, closed loops
     included, and only what is in force. MCP `context` also leaves out replaced values. The text format
     has changed.
   - `cos loop --close` with a wrong number stops with exit code 2. 0.10.3 deleted whatever had that number.
   - `recall --current-only` shows records with an end date in the future and hides those that are not
     valid yet.
   - `cos import --extract` ties each fact to its export file, so files that 0.10.3 has imported, and newer
     exports of the same chats, add their facts again.
   - `cos status` reports `DRIFT` for a client until you run `cos connect <client> --yes` again, if
     `cos` lives in a virtual environment on Linux or macOS.
   - The checks of `cos doctor` have other names. `predict` and `alignment` return other fields;
     `confidence` is gone. MCP tools for continuity refuse arguments that they do not know.
   - `Ledger` from Python needs an absolute path.

## New

- **Gate:** every action gets effect classes derived from its exact arguments. MCP clients can store a
  preflight (`preflight_exec`) and run exactly that action later (`execute_preflight`). If the hook or
  0.10.3 has already written a ledger, stop the clients and run
  `python -m continuityos.gate.witness_migrate` once to enable the two tools. Several clients can use
  them at once. They check the whole ledger on every call, which takes seconds from about 100,000 entries.
- **Continuity:** `--project` and `--subject` select exact state, closed loops keep their result and proof,
  checkpoints can be `ACTIVE`, `PAUSED` or `DONE`, and `cos handoff --json` returns a complete snapshot
  with a digest.
- **Import:** `--extract` keeps author, time and exact text spans, and marks results as unreviewed.
- **Backup:** `cos backup` writes a snapshot of the memory database. Stop the MCP server first: a database
  with changes in its write-ahead log is refused. A killed server can leave such a log; the next `cos`
  command that writes clears it.
- **Privacy:** token and cost estimates stay local unless a call explicitly allows the provider.

## Fixed

- `cos connect` inside a virtual environment on Linux and macOS wrote the system Python, which does not
  have the package. Run `cos connect <client> --yes` again if your client could not start the server.
  Variables and other fields that you added to the entry stay; its command and arguments are written
  anew.

The package also contains experimental modules (Sovereign Twin with its Control Center, Company Twin,
Person Twin, TPM and multi-host approval stores). They are not part of the supported core and grant no
execution authority.

`CHANGELOG.md` has the details, `THREAT_MODEL.md` the limits.

## Going back

0.10.3 reads the memory and the ledger that 0.10.4 has used. Install it again with
`pip install continuityos==0.10.3`, put the old hook entry back and take `effect_decision` out of
`policy.json`: 0.10.3 blocks every command when it finds a field that it does not know. Loops that 0.10.4
has closed are open again there, and records written with `--project` mix with the others. If you converted
a FastEmbed memory, put the original file back too; what was remembered since is only in the converted
one.

## Checks

- The full test suite passes on Linux and Windows. The wheel is also tested on its own.
- A home folder created by 0.10.3 (memory, ledger, policy) was opened with 0.10.4: recall, canon, handoff,
  doctor, audit, the hook and the MCP server work, including the gate tools. The conversion above was run
  on memories with one and with two vector sizes. Afterwards 0.10.3 was run on the same home again.
- Six clients and the hook worked on one home at once: every command ran exactly once. A command whose
  server was killed in the middle is not repeated.
