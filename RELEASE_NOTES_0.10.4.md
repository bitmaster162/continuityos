# ContinuityOS 0.10.4

This release contains everything that reached `master` since 0.10.3 (August 2026). It changes more than
its number suggests: the gate, the Claude Code hook, the MCP tools and the memory core behave
differently. Existing databases, ledgers and `policy.json` files are read as they are.

## Before you upgrade

1. **Claude Code hook.** The hook no longer approves calls. `ALLOW` leaves the decision to Claude Code,
   and any error denies. Replace the entry in your settings:

   ```json
   { "type": "command", "command": "python -I -m continuityos.gate.claude_hook", "onFailure": "block" }
   ```

   Unattended runs that relied on the automatic approval need `CONTINUITYOS_HOOK_AUTO_APPROVE=1`.

2. **Gate.** 0.10.3 allowed every command without a known danger sign. Now only proven reads pass without
   a question. Local changes such as `git commit` and `mkdir`, `git push`, package installs, network
   writes, cloud commands, project code such as `npm test` and unknown programs ask first. `ssh`, changes
   with `kubectl`, `helm` or `terraform` and recognised cloud changes are blocked with `HOLD`.

3. **Memory written with the `fast` extra.** The 0.10.3 MCP server used FastEmbed whenever it was
   installed. Now every entry point starts with the built-in embedder, and vectors of different sizes are
   refused instead of compared: `cos recall` stops with `vector dimension mismatch`, and the MCP server
   does not start. Set `CONTINUITYOS_EMBEDDER=fast` for `cos` and the MCP server where you used FastEmbed.

   A memory that was filled by both the MCP server and `cos remember` holds two sizes, and the HTTP API
   always uses the built-in embedder. In both cases rebuild the memory into a new file. The original is
   not changed:

   ```python
   from continuityos.embed import HashingEmbedder
   from continuityos.sovereign_twin_reembed import reembed_memory

   class Local:
       def __init__(self, embedder):
           self.embedder = embedder

       def embed(self, text, **_):
           return self.embedder(text)

   result = reembed_memory("memory.db", "memory.rebuilt.db", client=Local(HashingEmbedder()),
                           embedding_model="hashing", commit=True)
   print(result["verification"])
   ```

   For FastEmbed use `FastEmbedEmbedder()` from `continuityos.embedders` instead. Stop the MCP server and
   other clients before the rebuild, then use the new file through `--db` or `CONTINUITYOS_DB`. A snapshot
   of the original and a receipt are written next to it.

4. **MCP tools.** `forget` is no longer offered: deleting is the owner's decision. A canon record sent with
   `remember` is kept as a proposal, and `upsert` and `memory_write_checked` refuse canon. The owner puts a
   rule in force with `cos canon "<rule>"`.

5. **Local HTTP API.** It no longer answers pages of other sites. Without a token it accepts only requests
   to `localhost`, `127.x.x.x` or `[::1]`. Another host name, a remote bind, browser access and Docker
   Compose need `CONTINUITYOS_TOKEN`.

## New

- **Gate:** every action gets effect classes derived from its exact arguments. MCP clients can store a
  preflight (`preflight_exec`) and run exactly that action later (`execute_preflight`).
- **Continuity:** `--project` and `--subject` select exact state, closed loops keep their result and proof,
  checkpoints can be `ACTIVE`, `PAUSED` or `DONE`, and `cos handoff --json` returns a complete snapshot
  with a digest.
- **Import:** `--extract` keeps author, time and exact text spans, and marks results as unreviewed.
- **Backup:** `cos backup` writes a consistent snapshot of the memory database.
- **Privacy:** token and cost estimates stay local unless a call explicitly allows the provider.
- **Control Center:** `continuityos-control-center serve` shows the local state in the browser, read-only.

The package also contains experimental modules (Sovereign Twin, Company Twin, Person Twin, TPM and
multi-host approval stores). They are not part of the supported core and grant no execution authority.

`CHANGELOG.md` has the details, `THREAT_MODEL.md` the limits.

## Checks

- The full test suite passes on Linux and Windows. The wheel is also tested on its own.
- A home folder created by 0.10.3 (memory, ledger, policy) was opened with 0.10.4: recall, canon, handoff,
  doctor, audit, the hook and the MCP server work. The rebuild above was run on a memory with two vector
  sizes.
