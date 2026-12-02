# ContinuityOS 0.11.0rc2 — release candidate

Pre-release candidate based on master 53493db8c0cd32a41180cb06d733eb98fc47adf3.

## Scope
- Local-first continuity and memory trust repairs, atomic SQLite writes, scoped retrieval and complete handoffs.
- Expanded Person and Company Twin, canonical read-only CLI, Work Ledger and review gates.
- Windows product and HTTP rejection hardening; H3 native custody labs remain experimental.
- MCP owner-only forget and offline read-only adapter restrictions.

## RC2 compatibility corrections
- Normalize fractional seconds for Python 3.10 without altering timezone validation.
- Correct Windows explicit-environment and SQLite authorizer test fixtures; production execution policy unchanged.

## Migration
Back up the database before upgrading. Default extraction selects user-authored messages; unreviewed candidates are excluded from accepted context. Handoff overflow returns HOLD. Unknown commit outcomes suspend writes. Review the detailed contract in [Continuity Trust Repair (baseline commit)](https://github.com/bitmaster162/continuityos/blob/53493db8c0cd32a41180cb06d733eb98fc47adf3/docs/CONTINUITY_TRUST_REPAIR_20261128.md).

## Evidence and limits
The baseline passed PR and post-merge Windows/Linux CI. A synthetic five-row database from v0.10.3 retained all original rows and accepted a new row on the baseline, with SQLite integrity checks passing. This does not qualify real databases, macOS, Person production admission, H3 production custody, or deployment. Qualification is bound to the exact candidate commit and its test and artifact receipts. These notes do not grant publication or production admission.
