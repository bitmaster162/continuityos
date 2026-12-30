# ContinuityOS reviewer checklist: paired recall and branch evidence

Use this checklist to review sealed benchmark evidence and a separate branch-assessment review sheet. It does not execute a benchmark, mutate memory, or authorize promotion. The HOLD labels below are recommended reviewer dispositions, not new product API statuses.

| Gate | Readback requirement | If evidence is insufficient |
| --- | --- | --- |
| Pair identity | Verify both sealed result/manifest pairs by size and digest. Require the same dataset digest, expected case membership, query and frozen target fact. Join exactly once on `(dataset.sha256, case_id)`. | HOLD_INPUT for missing, duplicate or conflicting rows. |
| Nested cutoffs | Use one top-five ID list per paraphrase on each side. Require Boolean hits at 1, 3 and 5 to be nondecreasing for every case. | HOLD_INPUT for missing, non-Boolean or inconsistent flags. Aggregate monotonicity cannot establish row-level validity. Do not impute missing hits as false. |
| Planned comparison | Predeclare the three cutoffs as one family. Use appropriate paired analysis and Holm adjustment; require independently confirmed fresh holdout evidence and a practical-effect criterion for an improvement claim. | HOLD_COMPARISON if the necessary evidence is missing. Do not drop cutoffs after inspecting outcomes. |
| Assessment identity | Review each assessment by `(base_revision, branch_id, local_assessment_id)`, with its full claim, stance and source. Cross-reference by base, scope and claim. Identical wording in separate branches can represent different assessments. | UNKNOWN for absent provenance or coverage. Preserve conflicting payloads under the same identity for reconciliation instead of discarding them. |
| Promotion | Require the complete expected assessment set and both stances for disputed claims. Keep the operative decision unchanged until its owner explicitly reviews it against the current base. | HOLD_PROMOTION. An insert count or text-match skip is not evidence of assessment retention or consent. |

## Product source and proof boundary

- [`bench/recall_sealed.py`](../bench/recall_sealed.py) constructs Boolean hit flags from nested prefixes of a ranked list. [The benchmark README](../bench/README.md) explains the sealed evidence and the limitations of declared model digests.
- [`continuityos/fork.py`](../continuityos/fork.py) matches `(namespace, text)` when selecting rows in `merge_back`; this is not branch-assessment identity. [The trust-repair documentation](CONTINUITY_TRUST_REPAIR_20261128.md) describes the distinct source-sensitive extraction contract. Do not assume that extraction's contract establishes assessment preservation in every merge path.

Record the reviewed source commit and evidence locators, the status of each gate, and any missing fields. Passing static review does not establish runtime behavior or verify model bytes loaded by an external backend. No test, deployment or promotion is asserted by this checklist.
