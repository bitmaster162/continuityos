## [0.10.4] — 2026-12-25

Upgrade steps and an overview of everything since 0.10.3 are in
[RELEASE_NOTES_0.10.4.md](RELEASE_NOTES_0.10.4.md).

### Rules and several clients (2026-12-25)

- A rule in `canon` or `rules` conflicts with a command again only when it is about the command, as in
  0.10.3. Since 2026-11-29 nearly every command conflicted with every prohibitive rule, `git status`
  included. Rules with `cannot` count as prohibitive again, and now also those with `forbidden`,
  `prohibited`, `can't` and typographic apostrophes.
- The hook and the CLI append to the ledger without the witness lock. An append between two reads of the
  broker held the request, or wrote a witness that did not match the ledger, and then the execution tools
  stayed on hold for good. The broker now reads the ledger in one snapshot, and the witness only under its
  lock. `witness_migrate` accepts events that arrive while it runs, and completes a first start that was
  killed.
- Two servers that made their first gate call at the same moment in a new home could leave the ledger
  locked: the hook then denied every command until one of them was stopped. They now take turns, and a
  failed start closes its connection.
- `execute_preflight` no longer holds the witness lock while the command runs, unless a hardware anchor (R15)
  is configured. A long command does not keep other clients waiting, and a command may use the gate tools
  itself. A client that asks for a request that another one is running gets `HELD` with that reason, and the
  result when it asks again later.
- The hook names a conflicting rule first. A signal of the frontier desk is no longer called `parked`.
- `cos connect` keeps every field that the user added to its entry, not only the variables.

### Upgrade from 0.10.3 (2026-12-24)

- `preflight_action` over MCP failed on every ledger that the hook, the CLI or 0.10.3 had written, because no
  anti-rollback witness covered it. The advice works there again; `preflight_exec` and `execute_preflight`
  stay on hold until the owner runs `python -m continuityos.gate.witness_migrate`. The migration now accepts
  a ledger without a broker registry and with executions of 0.10.3, and takes `~/.continuityos` by default.
  The advice also works when that folder is a link.
- `cos` and the HTTP API refuse to add or compare vectors of another size, as the MCP server did already.
  `cos reembed --out <file>` writes a converted copy of the memory and leaves the original as it is.
- `cos ledger` accepts its default path and relative paths again.
- `cos connect` writes the Python of the active virtual environment and the FastEmbed choice, keeps other
  variables of the entry, and starts the server for its check without the variables of the shell.
- `continuity-canon` takes the server and the account from its binding file.
- `cos recall`, `cos handoff` and other reading commands open a memory from before 0.9 and say so when there
  is no memory. `cos boot` still needs one of them to run first on such an old memory.

### Gate and local surface hardening (2026-12-24)

Gate:

- Reserve a plain `ALLOW` for proven reads. The program must be a bare name or live in a system
  directory, its options are checked, and a shell string must be one literal command. Other commands
  keep an effect that needs confirmation. Covers git, gh, curl, wget, Terraform/OpenTofu, kubectl, helm,
  interpreter version queries and shell builtins. `THREAT_MODEL.md` lists what stays outside the proof.
- Recognize protected paths behind `file:` URLs, `--option=path`, `revision:path`, variables, wildcards,
  links, folders that Git prints, bare names such as `id_rsa`, other letter case and the Git Bash
  spelling `/c/Users`. A relative folder such as `secrets/*` is protected from every subfolder.
- On Windows, ask when a file in the working directory answers to the program name and when an argument
  is a network path.
- Make the risk rules linear in the command length and look files up within a fixed budget, so that a
  long command does not stall a host hook.
- Upgrade note: a brokered preflight stored before this version is held when its classification changed.
  Request a new preflight.

Claude Code hook:

- `ALLOW` and `WARN` no longer skip the host's own permission prompt. Set
  `CONTINUITYOS_HOOK_AUTO_APPROVE=1` for unattended runs that need the old behaviour.
- Any error inside the hook denies the call. **Update your hook entry** as shown in `INTEGRATION.md`:
  `python -I -m …` keeps modules in the project folder from replacing the gate, and
  `"onFailure": "block"` covers failures that the hook cannot see.
- Read the payload as UTF-8 on Windows, whatever the console code page is.

Memory and local servers:

- Canon is changed by the owner only (`cos canon`). Over MCP, HTTP and the bus, `remember` files a canon
  record under `canon-proposals`; `upsert` and `memory_write_checked` refuse it.
- Keep every record, with its namespace and tag, inside its own list item in the handoff, the context
  block and the `cos rules` export.
- Local HTTP servers without a token answer only requests addressed to a loopback name, and refuse writes
  from other sites' pages. Clients of the memory API that use another host name need `CONTINUITYOS_TOKEN`.
  An empty `--host` counts as a remote bind.
- Docker Compose requires `CONTINUITYOS_TOKEN`; without it the container could never start. Add a
  `.dockerignore` that keeps the token, the database and the Git history out of the image.

### Continuity trust repair (2026-11-28)

- Keep token/context budgeting local unless provider disclosure is explicitly requested.
- Preserve message authorship, timestamps and exact spans during extraction; emit unreviewed candidates without invented confidence and deduplicate by exact source binding.
- Make item/FTS writes, supersession and checked versions atomic; suspend on ambiguous COMMIT or unverified rollback without retrying.
- Filter current scoped evidence before ranking; retain loop closure outcomes; support ACTIVE/PAUSED/DONE and complete handoff snapshots with explicit overflow.
- Align CLI, boot, status, MCP, rules export and retrieval Twin with those semantics. Scope remains context selection, not an authority grant.
- Label static prices and context budgets as unverified configuration; publish the twelve-family Person acceptance map without production promotion.
- See [migration, verification and remaining boundaries](docs/CONTINUITY_TRUST_REPAIR_20261128.md).

## Unreleased — Merge Execution Receipt Gate v1

- Add a verify-only gate for one exact externally executed GitHub merge.
- Bind the result to exact authorization bytes, subject SHA, nonce, PR, merge commit,
  base branch, branch protection, visibility and one-time authorization consumption.
- Require a transparent two-parent merge commit and reject force-push, auto-merge,
  authorization reuse, effect widening and provider contradictions.
- Preserve `R63`, `can_trade=false`, `capital_permission=DENY`, and
  `deploy_permission=DENY`; the gate never executes the merge.

## Unreleased — Completion Truth, Ledger/Review Binding and Merge Authorization v1

- Add a physical evidence-state vector from design through acceptance.
- Add exact immutable Work Ledger ↔ Candidate Review binding with review recomputation.
- Add proposal-only one-time merge authorization bound to GitHub protection, PR checks/approvals, rollback evidence and one exact Robert decision.
- Preserve R63 and all no-trade/no-deploy/no-apply ceilings.

## Unreleased — Windows Focused Validation Fix R13.2

- Inspect raw ZIP central-directory names before Windows separator normalization.
- Construct the backslash-path security fixture byte-identically on Windows and POSIX.
- Reconcile output-limit events after fast subprocess exit so truncation cannot report PASS.
- Write canonical Work Ledger rewrite fixtures as exact LF bytes on every platform.
- No GitHub push, merge, deployment, R63/current-state/registry apply, wallet, order or trading path added.

## Unreleased — GitHub Control-Plane Integration v1

- Reconcile the sibling Work Validation Evidence, Work Ledger and GitHub Candidate Review branches into one linear candidate history.
- Preserve all three CLI surfaces and schema packages in the built distribution.
- Add integration documentation and smoke tests that prevent silent omission of any lifecycle gate.
- Keep merge, deployment, R63/current-state/registry apply and trading effects out of scope.


## Unreleased — Work Validation Evidence Gate v1

- Add deterministic execution of exact admitted validation argv vectors without a shell.
- Persist raw stdout/stderr bytes outside the repository with per-command timeout and output budgets.
- Add independent manifest/READY verification that recomputes every raw-output hash.
- Add `raw_evidence_required` admission policy and bind verified evidence into `verify-delta`.
- Reject direct network/install command vectors when the admitted policy denies those effects.
- Add four packaged schemas, examples, documentation and adversarial tests.

## Unreleased — GitHub Work Ledger v1

- Add a canonical JSONL, SHA-256-chained lifecycle for admitted GitHub work:
  admission, verified delta, authenticated transport, GPT semantic review and
  terminal close/reject.
- Add immutable successor-file operations (`init`, `append-delta`,
  `append-transport`, `append-semantic`, `finalize`) plus effect-free `verify`
  and `project` commands.
- Bind exact admission/delta/transport/semantic receipt bytes, candidate and
  remote HEAD/tree, GitHub Actions, actor roles, R63 and the full DENY effect
  ceiling.
- Reject duplicate receipt replay, terminal extension, self-acceptance,
  transport/Actions drift, non-canonical JSONL and hidden extra receipt fields.
- Add four bundled JSON schemas, documentation and adversarial lifecycle tests.
- Harden successor provenance with `verify-extension`, symlink-parent rejection
  and separate unconditional versus conditional integration eligibility.
- Document that actor-role fields are content bindings; external receipt hashes
  and Git commits remain the identity/provenance anchors.

## Unreleased — GitHub Candidate Review Gate v1

- Add a proposal-only post-transport review gate that binds exact Work Admission and Work Delta receipts to remote candidate HEAD/tree, required GitHub Actions runs, secret-scan evidence and an exact semantic review decision.
- HOLD on remote base drift, pending CI, missing required PR evidence or an explicit semantic hold; REVISE on failed/wrong-head CI, forbidden effects, visibility changes, secret leakage, self-review violations, unresolved P0/P1 findings or invalid PR state.
- PASS emits only `MERGE_CANDIDATE_ELIGIBLE`; the gate cannot push, create/merge a PR, deploy, apply R63/current state/registry, record human approval or trade.
- Add four packaged JSON Schemas, examples, documentation and adversarial tests.


## Unreleased — GitHub Work Admission Gate v1

- Add effect-free pre-work admission binding for exact task, session capsule, Git baseline, candidate branch, path scope and effect ceiling.
- Add post-work delta verification for linear ancestry, changed paths, resource budgets and exact test receipts.
- Add four bundled JSON schemas, examples, documentation and adversarial tests.
- Harden cross-platform path handling, bounded input sizes and validation-command
  execution: Windows-reserved names, shell carriers, inline shell syntax and
  PowerShell `-Command`/`-EncodedCommand` are rejected.
- Clarify that repository visibility is policy-bound at admission and physically
  proven only by the authenticated GitHub transition receipt.

# Changelog


All notable changes to **ContinuityOS** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

ContinuityOS is a local-first, MCP-native **durable memory + continuity + governance**
layer for AI agents and humans. Core is stdlib-only, stores everything in one SQLite
file, and runs with zero external services. Apache-2.0.

## [0.9.0] — 2026-07-05

Focus: making ContinuityOS a portable, composable engine ready for open-source launch —
migrate history in, export rules out, meter usage, and let cognitive layers build on top.

### Added
- **`cos import`** — migrate your AI history into memory from **six vendors**: ChatGPT (DAG
  backward-traversal, drops regenerated branches), Claude (human→user, thinking blocks,
  memories/projects), Gemini (Takeout), Grok (BSON dates), Mistral, Perplexity (dual-schema).
  Cross-vendor dedup via the **PAM `content_hash`** standard. Bi-temporal: each memory's
  `valid_from` is the original message time, so `recall --as-of` reconstructs what you knew then.
  Offline, no API keys; `--extract` distills typed facts, `--dry-run` previews.
- **`cos rules`** — export canon + rules to the config files coding agents auto-load: `CLAUDE.md`,
  `AGENTS.md`, `.cursor/rules/continuityos.mdc`. One source of truth flows into every agent.
- **`cos usage`** — RaaS metering: a durable usage ledger with plan-based quotas
  (free/pro/team/enterprise) enforced fail-closed, plus a Stripe/Unkey billing seam. Foundation
  for a hosted, metered governance API.
- **`cos moneymap`** — build a tiered monetization map from your own data (`--from <dir>` +
  optional `--from-memory`); heuristic price/offer extraction, local only. Added as step 6 of
  the `cos setup` wizard.
- **Key-based `find()` + `upsert()`** (contributed upstream from an independent cognitive-memory
  integration) — `find(namespace, key)` is a deterministic point-read; `upsert(text, namespace,
  key)` is create-or-update by semantic key (append-only: history kept via supersede). New `key`
  column + `(namespace, key)` index. Exposed across the Python API, the CLI (`cos remember -K`,
  `cos find`), and the MCP server (now 19 tools).

- **`cos advocate`** — a built-in **devil's advocate**: challenges any claim/action against your
  own memory (contradictions, superseded facts, missing evidence, canon conflicts, overconfidence,
  dishonest omissions, irreversible actions) → verdict STOP/RECONSIDER/PROCEED. **Auto-gated** at
  `cos checkpoint`/`close`/`boot` so consequential moves are challenged before they land. Rubric in `ADVOCATE.md`.
- **`cos audit`** — full-system audit: memory inventory + invariants (append-only integrity,
  bi-temporal ordering, canon presence, dangling supersede pointers). `--devil` runs the advocate
  over every failing finding — an EU-AI-Act Article-12-style queryable decision record.
- **`cos bus`** (alias `cos a2a`) — a zero-dep agent-to-agent message bus (JSON-RPC over stdlib
  `http.server`) with **HMAC capability tokens** scoped read/write. (Renamed from `a2a` to avoid
  confusion with the Linux-Foundation A2A protocol.)
- **`cos epoch`** — a git-like DAG of epoch results: `commit`/`branch`/`log`/`graph`. Each epoch's
  metrics become an append-only commit; branches fork like git. Feeds a Three.js graph viewer.
- **HTTP API** — `cos api` gains `/epoch/graph`, `/epoch/commit`, and generic `/graph/<name>`
  (serve any named graph live from SQLite) + CORS.
- **`cos scan`** (long-session SRD mitigation), **`cos update`** (self-update from PyPI/git,
  offline-safe, consent-gated), **MECW** (maximum effective context window + compaction threshold),
  and **pass-by-reference pointers + OCC** (`write_checked`, conflict-detecting writes).
- **Reproducible benchmark** — `bench/recall_bench.py`: honest, zero-external-call recall +
  knowledge-update/temporal correctness + latency (we publish weaknesses too; no gamed leaderboard number).

### Changed
- **`cos doctor` output is ASCII** (no emoji) so it never crashes cp1252 Windows consoles.
- README gains a **"Composable — built on in the wild"** section (Sim-OS/Pandora bridge + the
  cognitive-layer integration that fed `find`/`upsert` back upstream).

### Fixed
- **Packaging** — `[tool.setuptools.packages.find]` restored + `exclude` for `demo/bench/docs`
  so `pip install -e .` succeeds; project version corrected to `0.9.0` (was mislabeled `0.8.8`).

## [Unreleased]

### Added
- **GitHub Transition Gate v1 / Memory Promotion Gate v1** — deterministic, effect-free verification of strict host-closure ZIP/SHA/READY returns, exact task/terminal binding, nine-slot CODEX/WORK recovery, manifest coverage, GitHub visibility/HEAD/tree readback, no-force/no-merge and secret-boundary receipts. The separate promotion evaluator binds GPT semantic decisions to the exact closure receipt bytes and can emit only `PROMOTION_CANDIDATE_ELIGIBLE` or `PROMOTION_HOLD`; it never applies R63/current state, merges, deploys or trades.
- **Anti-Amnesia semantic close v1.2 (read-only)** — binds an audit/research/transport/content return to the exact canonical `SESSION_INPUT_MANIFEST`, controller-pinned session-context challenge, exact ACK and independently replayed `SESSION_CONTEXT_PASS` verdict. It rejects implementation tasks, Git mutation, proposed state deltas and every live/external effect while Common Operational Context remains `READ_ONLY`.
- **`continuity-context prepare|verify` / Common Operational Context v1** — deterministic, capsule-bound and checkpoint-bound read-only context packs from Common Operational Memory. Immutable/quiescent SQLite reads, explicit selection policy, fail-closed count/byte budgets, aggregate-only broker summaries and exact byte verification preserve R63, Control Center truth ownership and all DENY effect ceilings.
- **`continuity-memory` / Common Operational Memory v1** — shadow-only local SQLite WAL ledger for append-only operational events, bi-temporal evidence-bound claims, authority-bound decisions, broker custody imports, checkpoints and deterministic replay projections. UPDATE/DELETE are blocked by schema triggers and unknown broker status text never upgrades custody to verified. DriveFS/network paths are rejected; broker content remains `UNREVIEWED` and `NOT_APPLIED`; no state-apply API exists.
- **`continuity cold-start prepare|verify`** — deterministic fresh-session continuity challenge. The controller creates a candidate-only session capsule plus a hidden expected `BOOT_ACK`, pins the challenge SHA-256, and exact-compares the fresh agent response. Any material mismatch blocks release; no live state is applied.

### v0.7.1 — DevOps integration fixes

Focus: making v0.7.0 survive daily, unsupervised operation inside a real agent
workflow (Hermes), with safer storage and better recall out of the box.

### Added
- **Hermes shell hooks** — `gate_hook.py` enforces the Gate preflight on every
  shell action the agent attempts (`continuity run shell`), so dangerous commands
  are blocked at the boundary instead of just logged.
- **`mcp_bridge.py` + `mcp_bridge.bat`** — cross-platform Python bridge so the MCP
  server launches reliably from `.bat`/Windows shells as well as POSIX ones.
- **Backup cron** — daily `backups/` snapshots of `hermes_memory.db`
  (e.g. `hermes_memory_20260624_034959.db`).
- **`CANONICAL_TRUTH.md`** — documents the single source-of-truth policy across the
  three parallel memory stores (ContinuityOS Memory DB / Hermes MEMORY+USER /
  OS Runtime `state.json`) and the conflict-resolution rules.

### Changed
- **Embeddings: FastEmbed `bge-small-en` upgrade** — default real-embedder model
  bumped; recall improved **0.40 → 0.79** on the recall bench.
- **CLI & MCP auto-detect FastEmbed with fallback** — both the `cos` CLI and the
  MCP server now try the FastEmbed embedder first and transparently fall back to the
  offline `HashingEmbedder` if it is unavailable, so install is still zero-dep.
- **SQLite WAL mode** enabled by default for concurrent read/write safety.

### Fixed
- All five "devil's advocate" audit findings (`169519d`).
- Remaining audit items #3, #4, #6, #13 (`aea5d19`) across `cli.py` and
  `mcp_server.py`.

---

## [0.7.0] — 2026-06-24

First tagged **full-system snapshot** (`5a43587`). Brings together the six
layers — memory, continuity, council, twin, control plane, autopoiesis — plus a
governance Gate, MCP server, CLI, HTTP API, and Docker packaging.

### Added
- **Memory** — hybrid (structural + semantic) recall over a single SQLite file:
  FTS5 keyword index + vector store, folder-like namespaces, tags, and a `context()`
  injector for agent prompts.
- **Continuity** — canon rules, frontiers, open loops, checkpoints, an anti-drift
  "doctor", and handoff packs that carry the thread between sessions and model versions.
- **Gate** — AI-agent governance gateway. Every risky shell/file/git action gets a
  preflight decision — `ALLOW · WARN · HOLD · DENY · REQUIRE_CONFIRMATION · DRY_RUN_ONLY`
  — with reasons, an append-only tamper-evident audit ledger, and a rollback plan.
  Decision surface: `continuity run shell -- …`.
- **Twin** — behavioral model built from your own memory; predicts your stance and
  flags actions that conflict with your canon/rules (evidence-grounded heuristics).
- **Control plane** — correct / redact / rollback / export frontiers and memories;
  you own the data.
- **MCP server** — stdio server exposing **12 tools** (`remember`, `recall`,
  `context`, `forget`, `list_namespaces`, …) for MCP-capable clients
  (Claude Desktop / Claude Code).
- **CLI** — `cos` (memory/continuity) and `continuity` (gate) entry points.
- **HTTP API** — optional tiny server (`cos api --port 8077`) with `/recall`,
  `/remember`, etc.
- **Docker** — `Dockerfile` + `docker-compose.yml` for containerized deploys.
- **Benchmarks** — reproducible harnesses in `bench/` (`recall_bench.py`,
  `locomo_bench.py`, `continuitybench.py`, `owasp_llm_bench.py`).

### Packaging
- Apache-2.0 license, Python 3.10+, **stdlib-only core** (zero required deps).
- Optional extras: `[fast]` (FastEmbed/ONNX, recommended real embedder),
  `[st]` (sentence-transformers), `[dev]` (pytest).

### Internal
- Honest open audits shipped in-tree: `AUDIT_DEVIL_2026-06-17.md`,
  `AUDIT_GATEWAY_DEVIL_2026-06-17.md`, with tracked follow-ups.
- Build artifacts removed from version control (`9f91efa`).

---

[Unreleased]: https://github.com/continuityos/continuityos/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/continuityos/continuityos/releases/tag/v0.7.0

### R12 validation evidence hardening

- Require `DISPOSABLE_CLONE_REQUIRED` whenever raw validation evidence is mandatory.
- Bind candidate and evidence paths to admitted host prefixes.
- Replace post-hoc output-file polling with hard-bounded pipe capture.
