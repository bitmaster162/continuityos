# H3 C11: installation, task and governance ownership

**Specification:** Draft. **Checker:** Implemented, unverified at authoring; test and review receipts must identify their exact source. **Runtime lifecycle:** Unimplemented. **Acceptance of a persistent service profile:** NOT_ESTABLISHED.

Baseline: commit `97bff98d1857a0b7cc6b23d324e2c087764541d5`, tree `e6c7919a2fac4921ddf587a4d07767c4d149b274`; branch `robert/h3-lifecycle-contract-20261129`.

## 1. Decision and boundary

C11 separates a proposed installation lifetime from individual task lifetimes. Its executable contribution is [lifecycle_contract.py](../continuityos/h3/lifecycle_contract.py), a bounded, offline consistency checker for **terminal `task_close` and `uninstall` reports**. It neither installs a service nor queries Windows, authenticates evidence, consumes replay state, deletes resources or authorizes execution.

C10's [failed profile-cleanup experiment](https://github.com/bitmaster162/continuityos/pull/225), source `b78a62f8f2cc23e1fd138f07228f8ef264d06d50`, remains failed. Retaining a profile under a different proposed contract cannot satisfy C10 retrospectively. The original ordinary-user SCM access error 5 remains unresolved.

The proposal is applicable only if installation-owned persistent state is acceptable. A requirement that every task remove the service profile rejects this proposal. No user acceptance of that changed product requirement is established here.

## 2. Ownership before creation

Ownership intent, resource kinds, roles and expected dispositions must be fixed before creation. Actual object identities, including PID and creation FILETIME, are attached from independently trusted creation capture. The complete plan must then be frozen while its bound processes coexist and before cleanup begins. A failed cleanup must not reclassify a task resource as installation or governance state. The checker proves neither the pre-creation intent nor the timing of identity capture and plan freeze; its digest only binds supplied bytes. Historical immutability and authorization of ownership classifications remain unverified.

| Scope | Exactly one of each mandatory kind | Expected terminal state |
| --- | --- | --- |
| `installation` | `service_registration`, `service_process`, `service_profile`, `profile_hive`, `profile_registration`, `install_storage` | Present for `task_close`; absent for `uninstall` |
| `task` | `worker_process`, `process_tree`, `job`, `handle_set`, `ipc_endpoint`, `private_storage`, `appcontainer_profile` | Absent for a closed task; present for a retained peer |
| `governance` | `replay_store`, `disclosure_journal`, `ownership_journal` | Present in both phases |

Every task must declare its `appcontainer_profile`, so profile cleanup cannot disappear from the inventory. Installation and governance owners equal `installation_id`; task owners must name declared tasks. Extra kinds, duplicate kinds per owner, duplicate resource IDs and shared resource identity digests are invalid. Distinct digests do not prove physically distinct OS objects.

Governance retention is a separate obligation, including during uninstall. Replay and disclosure history must not silently disappear when installation storage is removed. A future implementation must place retained governance outside the deletion scope and define its access and retention authority. C11 has no paths or storage-placement model and does not prove this separation. Later governance erasure requires a separate contract.

## 3. Exact input schemas

All objects have closed field sets: missing or additional fields are invalid. Inputs are strict UTF-8 JSON bytes. Duplicate JSON keys, nonfinite constants, malformed input and wrong primitive types are rejected. IDs are 1–64 ASCII letters/digits/`._-`, beginning with a letter or digit. SHA-256 values are 64 lowercase hexadecimal characters; source commits are 40. Integer fields reject booleans.

Parser budgets are provisional offline experiment limits: plan 128 KiB, observation 256 KiB, 128 resources and 16 tasks. They are neither Windows timing guarantees nor universal acceptance thresholds.

### Plan: `continuityos.h3.lifecycle-plan/v1`

| Object | Exact fields |
| --- | --- |
| Top level | `schema`, `installation_id`, `source_commit`, `operation_id`, `phase`, `tasks`, `resources` |
| Task | `task_id`, `disposition`, `outcome`, `appcontainer_sid` |
| Resource | `resource_id`, `kind`, `owner_scope`, `owner_id`, `identity_sha256` |

`phase` is `task_close` or `uninstall`. `disposition` is `close` or `retain`. Closed tasks declare `normal`, `cancelled` or `killed`; retained tasks require `outcome: null`. Task IDs are distinct and cannot equal the installation ID. Package SIDs are distinct per task and have form `S-1-15-2-` followed by seven canonical decimal unsigned 32-bit components. This syntactic requirement does not prove a Windows token or isolation.

`task_close` requires exactly two tasks: one closed and one retained control. `uninstall` accepts zero through sixteen tasks, all closed, subject to the resource limit. Six installation and three governance kinds remain mandatory even with no tasks.

### Observation: `continuityos.h3.lifecycle-observation/v1`

| Object | Exact fields |
| --- | --- |
| Top level | `schema`, `plan_sha256`, `installation_id`, `source_commit`, `operation_id`, `phase`, `resources`, `processes`, `checks`, `probes` |
| Resource | `resource_id`, `identity_sha256`, `state`, `evidence_sha256` |
| Process | `resource_id`, `pid`, `creation_filetime`, `image_sha256`, `wait`, `exit_code`, `evidence_sha256` |
| Check | `check_id`, `result`, `evidence_sha256` |
| Probe | `actor_task_id`, `target_task_id`, `operation`, `outcome`, `actor_process_identity_sha256`, `target_storage_identity_sha256`, `win32_error`, `evidence_sha256` |

`plan_sha256` binds the **exact input bytes**, including whitespace. Installation, operation, source and phase must match. Resource rows must equal the declared resource set with matching identity digests. States are `present`, `absent`, `unknown`; unknown never satisfies an expected state.

Processes must cover exactly every `worker_process` and the `service_process`. PID is 1–4294967295; creation FILETIME is sixteen lowercase hexadecimal characters, nonzero. The public process digest is SHA-256 of:

```text
b"continuityos.h3.process-identity.v1\x00" +
ASCII(JSON([pid, creation_filetime, image_sha256], separators=(",", ":")))
```

Any repeated PID in the prebound inventory is rejected with `PROCESS_PID_ALIAS`, even if creation time or image differs: its processes are expected to coexist before cleanup. PID reuse belongs to a new operation. `wait` is `signaled`, `running`, `pid_absent`, `timeout` or `unknown`. Only `signaled` permits an integer exit code; all other values require null. Closed processes require `signaled`; retained processes require `running`. PID absence is insufficient. Exit codes are preserved without equating termination to successful task work or proving the reported normal/cancel/kill cause.

Each known resource/process/check/probe observation requires an evidence digest. Unknown observations may use null. Digests are consistency references: the checker does not open, verify or authenticate the referenced evidence bytes.

## 4. Required checks and probes

Both phases require these eight distinct check IDs:

`ownership_bound`, `inventory_complete`, `owned_handles_closed`, `ipc_quiescent`, `task_storage_reconciled`, `governance_retained`, `no_unowned_mutation`, `descendants_accounted`.

`task_close` additionally requires `worker_boundary_observed`, `no_task_secret_in_shared_profile`, `installation_unchanged`, `peer_unchanged`.

`uninstall` additionally requires `service_registration_absent`, `profile_delete_succeeded`, `profile_hive_absent`, `profile_registration_absent`, `install_storage_absent`.

Each check reports `satisfied`, `failed` or `unknown`. Missing, extra or duplicate checks are invalid; failed/unknown checks produce incomplete settlement. These are supplied assertions, not independently obtained OS facts. The scope of closure checks is the resources being closed; they must not be interpreted as closing the retained peer's working handles.

`task_close` requires exactly eight file probes: each of the two actors reads and writes both its own and the other's private storage. Own-resource operations require `allowed` with error 0; cross-task operations require `access_denied` with error 5. `setup_failed` requires a positive error and cannot count as a denial; `unknown` requires null. Uninstall requires an empty probe list.

Probe actor and target digests must match the frozen plan's worker-process and private-storage identities. These are logical object bindings, not observations of actual OS handles. The matrix does not establish probe chronology, physical target identity, registry/IPC/process-memory denial, network confinement or installation-resource protection.

## 5. API, CLI and result ceiling

Python API:

```python
from continuityos.h3.lifecycle_contract import reconcile
report = reconcile(plan_bytes, observation_bytes)
```

Invalid schemas or cross-input bindings raise `LifecycleContractError` with a fixed error code. `process_identity_sha256(pid, creation_filetime, image_sha256)` computes the public process binding. Neither function grants authority.

CLI, from the repository root:

```bash
python -B -m continuityos.h3.lifecycle_contract --plan plan.json --observation observation.json
```

The CLI reads two bounded files and prints JSON; it does not execute input paths or code. Exit 0 means `MODEL_COMPLETE`, exit 1 means `MODEL_INCOMPLETE`, and exit 2 means invalid input/binding or input-read failure. Argument-usage errors use argparse's normal exit-2 diagnostics. Exit 0 is not Windows execution permission.

Valid results use schema `continuityos.h3.lifecycle-reconciliation/v1`, `schema_status: VALID`, and scope `OFFLINE_DECLARED_INVENTORY_ONLY`. They include phase/context, both input digests, expected/reported retained resources, unknown resources, reported exits and sorted findings. A valid failure report remains valid with `MODEL_INCOMPLETE`. CLI input errors produce `schema_status: INVALID` and a sanitized error code.

Even `MODEL_COMPLETE` retains `artifact_authenticity: UNVERIFIED`, `execution_provenance: UNVERIFIED`, `replay_protection: NOT_IMPLEMENTED`, `design_acceptance: NOT_ESTABLISHED`, `runtime_admission: HOLD`, `production_can_execute: false`. Full R7B1, production C0, T11/T12/T40 remain HOLD; L37 remains PARKED. A fabricated but internally consistent input pair can pass the model. Plan and observation IDs are not authenticated or single-use.

## 6. Proposed full lifecycle, beyond this checker

| Phase | Required future obligation | C11 executable coverage |
| --- | --- | --- |
| Install | Authorize persistent ownership before creation; bind actual service, token, protected image/config and storage; reject collisions | Not implemented |
| Task close | Settle the closed task while retaining installation and peer; preserve task outcome separately | Terminal declared-state consistency only |
| Restart | Reconcile old workers; bind new service instance; refresh server proof; preserve replay/disclosure history | No transition or generation model |
| Upgrade | Bind old/new images and configuration; reconcile failure and recovery without resetting governance | Not implemented |
| Uninstall | Stop tasks/service; verify deletion separately; retain explicitly owned governance; preserve incomplete results | Terminal declared-state consistency only |

Actual inventory completeness, ordering, placement, durable writes, ownership authenticity and historical immutability require external evidence. C11 does not parse C10 raw logs or import their verdict automatically.

## 7. Native proof obligations

A shared SID alone does not distinguish tasks. [Microsoft's AppContainer launch model](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) separates user/group from package/capability access. Future probes must measure actual tokens, distinct packages, expected capabilities and target permissions. LPAC requires its additional opt-out attribute; ordinary AppContainer observation is not LPAC proof. Preserve the current narrow policy until an explicit replacement is reviewed.

[DeleteAppContainerProfile](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-deleteappcontainerprofile) can leave storage incomplete when handles remain, returns success for a nonexistent profile, and operates for the current user. Task-profile cleanup therefore requires ownership and resulting storage observations, not merely a successful API return.

[Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) manage lifetime; process security remains separate. Breakaway settings affect containment; ordinary completion-port messages are not guaranteed; kill-on-close requires the last handle. Start with a controlled process set, prevent handle leakage, verify token/job before resume, and independently test child-process policy.

[TerminateProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess) is asynchronous for external callers: wait on the retained process handle. [DeleteService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice) marks a service for deletion; removal requires stopped execution and closed service handles. Neither operation proves profile cleanup.

These obligations extend, without replacing, [R7A1](H3_R7A1_SECURITY_ARCHITECTURE_20261011.md) and the [R7B1A custody lab](H3_APPCONTAINER_CUSTODY_R7B1A_20261129.md) at the baseline above. The real Twins workflow, C0, owner grants, witness/replay and protected memory remain separate proof obligations.

## 8. Next bounded gate

- **Actor:** implementation author; **verifier:** separate reviewer using the exact candidate and independent negative fixtures.
- **Preconditions:** verified Git baseline, fixed schemas, explicit persistent-state acceptance before a future runtime design is admitted.
- **Current action/effect:** reversible source and synthetic offline tests; no OS lifecycle mutation or production effect.
- **Acceptance:** complete valid fixtures remain model-only; missing/unknown/contradictory evidence, resource relabeling, shared package IDs, process substitutions and false cleanup claims cannot yield complete settlement.
- **Later native gate:** separately scoped disposable execution with actual identity/access/lifetime/storage evidence. No unchanged C10 rerun is implied.
- **STOP:** baseline drift, ownership ambiguity, privilege or identity fallback, unsupported completeness claims, hidden residue, governance loss, or attempted promotion of model output into runtime authority.
