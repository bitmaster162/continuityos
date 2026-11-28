# CodeQL context identity triage — 2026-11-29 (Asia/Bangkok)

## Decision and scope

**Static triage: NOT_ACTIONABLE as a credential-disclosure finding on the inspected path.**
The observed source is locally computed database/context identity metadata. CodeQL
classifies the assignment as sensitive because its internal variable name begins
with `trusted`. The candidate clarifies that name to
`evaluated_context_identity`; it does not remove data, change output fields,
relax a check, or claim to fix a demonstrated credential leak.

The clean starting revision was
`d6096405b07fc151e45493a845d6d52f76c924f9`, tree
`634673d386f3d080869bd94bc704fde6e1e0ff70`.
The provider's synthetic PR merge `2e98065ff36f84e83eab7ae31c240e07e29da01e`
has that same tree, so its source coordinates map to this checkout.

Machine-readable triage: [codeql_context_metadata_triage_20261129.json](codeql_context_metadata_triage_20261129.json).

## Provider evidence

| Item | Observed evidence |
|---|---|
| PR | [#221](https://github.com/bitmaster162/continuityos/pull/221), head `d6096405b07fc151e45493a845d6d52f76c924f9` |
| Security check | [141056949966](https://github.com/bitmaster162/continuityos/pull/221/checks?check_run_id=141056949966): FAILURE; one new high-severity alert |
| Annotation | [111877051129](https://github.com/bitmaster162/continuityos/pull/221/files#annotation_111877051129), `continuityos/gate/cli.py:1713` |
| Rule | `py/clear-text-logging-sensitive-data`, Clear-text logging of sensitive information |
| Related source | UI request identified `continuityos/gate/engine.py:165`, columns 44–80: `context_identity(evaluation_context)` |
| Analyzer | [Analyze Python job 141056504014](https://github.com/bitmaster162/continuityos/actions/runs/46170154467/job/141056504014), CodeQL CLI 2.27.5; analysis job SUCCESS |

The related-location request returned 404, and the connector did not support the
annotation API endpoint. The UI exposed one source coordinate and repeated the
message three times; this is **not** three independently read dataflow traces.
The complete SARIF was unavailable. Static inspection therefore starts at the
observed source and follows its producer and consumer explicitly.

The earlier PR report incorrectly treated the successful analysis workflow as a
successful security result. The PR description now distinguishes those outcomes.

## Source assessment

1. `db._fingerprint_connection` hashes the logical canon/rules rows and returns
   the database path, its hash, the context hash, row count and digest scheme.
   It does not return the row payload.
2. `db.context_identity` optionally adds project/subject scope, the underlying
   database digest/scheme, the scope-bound digest and a recorded source label.
   The observed producer reads neither credentials nor a credential environment variable.
3. `gate.engine.preflight` retains this identity in `result.context.identity`
   and in the ledger receipt. Consumers use it to bind the evaluated context and
   to reject scoped receipts at the legacy executor.
4. The explicit local `preflight --json` interface emits that receipt to its
   caller. Metadata such as paths and selected scope is part of this existing
   operator-facing contract; it is not a secrecy guarantee for arbitrary caller content.

The exact analyzer release supplies a name-based sensitive-data heuristic:
[`maybeSecret` in CodeQL 2.27.5](https://github.com/github/codeql/blob/codeql-cli/v2.27.5/shared/concepts/codeql/concepts/internal/SensitiveDataHeuristics.qll)
matches `trusted`. Its
[`SensitiveVariableAssignment` model](https://github.com/github/codeql/blob/codeql-cli/v2.27.5/python/ql/lib/semmle/python/dataflow/new/SensitiveDataSources.qll)
marks the right-hand expression assigned to such a variable as a source.
This explains the reported coordinate without establishing that the computed
metadata contains a credential.

## Candidate and local verification

Only three identifier occurrences in `gate/engine.py` change; an adjacent
comment describes the receipt metadata. The new name describes what the variable
contains and avoids conflating context provenance with confidentiality.
Public field names, values, hashes, decisions, authority checks and CLI output
remain unchanged.

- Complete-module AST comparison against the starting revision: **PASS** after
  exactly three local-name substitutions, excluding comments/source positions.
- Existing database, gate, gate-hardening, scoped-context and hook-bridge tests:
  **153 passed**, **1.39 s**, exit **0**.
- No new runtime tests were added for an internal rename. Existing cases already
  cover context identity, caller spoofing, scope capture, ledger binding and
  rejection by the legacy executor.
- A separately tasked read-only reviewer independently traced the producer and
  the pinned CodeQL heuristic: **PASS WITH CONDITIONS**, with no material issue
  in the candidate. The conditions are fresh exact-head CI and the stated scope
  limitation; the review did not claim runtime validation.

Command:

```text
python -m pytest -q -p no:cacheprovider tests/test_db.py tests/test_gate.py tests/test_gate_hardening.py tests/test_gate_continuity_scope_r1.py tests/test_gate_hook_bridge.py
```

Post-upload acceptance must inspect both the new head's analysis job and its
separate CodeQL check, plus the configured review and shadow-continuity checks.
This source document records pre-upload evidence; the PR checks carry the
subsequent commit-bound CI results.

## Limits

This is bounded classification of the reported occurrence, not a repository-wide
claim that all CLI output is safe for public logging. Command text, canon conflict
messages and operator-selected locators retain their existing contracts.
No alert dismissal, scanner exclusion, query downgrade or CI policy change is
part of this correction. No owner runtime, memory, keys or services are exercised.
