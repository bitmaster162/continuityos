# H3 C13: bounded Application event evidence

Specification: **RC**. Implementation: **candidate; Windows characterization required at the exact published source**. Scope: disposable GitHub-hosted Windows 2022 x64, first run attempt only. Runtime admission: **HOLD**. Production execution: **false**.

## Question and baseline

Can existing Application Error 1000 and Windows Error Reporting 1001 records be collected within declared bounds and associated with the original workers from the C12 task experiment?

This slice starts from C12 commit `c9e77cbaf7db6da45edbeeae03ad8f0a2c77e2dd`, tree `d457436605fed9e8cfdd839a2ebcb9ecb7cb7845`. The C12 native program, positive trace validator, its tests, and its 37-event success protocol remain unchanged. C12 recorded startup failures; C13 measures additional evidence and does not repair startup or redefine lifecycle acceptance.

Before C13 edits, the separate worktree had a verified clean Git baseline with 784 tracked paths. The prior sealed C12 package remains a separate historical object. Evidence for this slice belongs to a new source commit, run, and package.

## Components and execution order

| Component | Responsibility |
| --- | --- |
| `application_event_evidence.py prepare` | Check native command/raw bindings and derive an inventory of original worker identities, including partial failed traces. |
| `Collect-H3ApplicationEvents.ps1` | Read one fixed local Application query with WinEvt; save bounded XML representations and a collection index. |
| `application_event_evidence.py correlate` | Replay actor extraction, verify collection/capture/raw byte bindings, and evaluate an explicit payload adapter. |
| Existing task runner | Run diagnostics after case cleanup in the outer `finally`, then perform original source/image/protected-output checks. |
| Existing workflow | Upload a fixed allowlist of receipts and XML slots, including failed or incomplete collection. |

The runner does not begin diagnostic subprocesses when any attempted native controller lacks confirmed termination. It writes a fixed `event-run.json` snapshot before preparation. Actor input hashes bind this snapshot; the final `run.json` can then record subsequent checks without invalidating replay.

Preparation and correlation use the existing bounded process capture. Their exact JSON stdout bytes are retained as `actors.json` and `correlation.json`. Collector stdout contains only a small service receipt; XML is saved in bounded files. The new collector requires PowerShell7.5 or later and uses `ConvertFrom-Json -DateKind String` so its custom UTC parser and index preserve the original seven-digit timestamp strings. The existing C12 runner minimum remains unchanged; an insufficient collector runtime is an explicit diagnostic failure. All new executable sources participate in the runner's before/after source identity checks. The correlator checks the collector argument vector, input/output paths, working-directory/script relation, and the small stdout summary against the index. These are command-content checks; they do not independently authenticate PowerShell or the event producer.

## Identity and evidence chain

An eligible actor is derived from the initial native `process` record and its byte-bound command and trace. The binding includes case, task, original PID, creation FILETIME, image SHA-256, source SHA, controller PID, capture times, and raw stream digests. A present original-handle stderr snapshot must agree with the actor. Missing records produce partial or ineligible preparation; fields are never reconstructed from neighboring actors.

The worker's expected image path is `<fixture>\launch\h3_task_lifecycle.exe`, derived from the exact native invocation argument and unchanged C12 source. The native program checks the actual process image path against that path before resuming it, but does not print the measured path. Therefore C13 labels the path **SOURCE_BOUND_DERIVED**. The build EXE path in controller metadata is not substituted for the worker path. No process is reopened by PID after cleanup.

The strongest association label in this slice is **SOURCE_BOUND_ACTOR_MATCH**. It requires all of these together:

1. Application channel, Application Error provider, event ID 1000, and a supported named payload shape.
2. `EventData/ProcessId` equals the original worker PID.
3. `EventData/ProcessCreationTime` equals the original 64-bit FILETIME.
4. `EventData/AppPath` equals the source-derived full worker path under literal ASCII case-insensitive comparison; unsupported path forms are not normalized.
5. `System/TimeCreated/@SystemTime` falls in the actor's declared observation window and is no earlier than process creation.
6. Exact source, run, input, capture, index, and XML byte bindings validate.

`System/Execution/@ProcessID` describes the event-generating process. It is not used as the faulting PID. `AppTimeStamp` is not substituted for process creation. FILETIME and UTC comparisons retain 100 ns integer precision; no floating-point conversion is used for identity or boundaries.

This is a closed adapter for an expected event payload, not a promise that every Windows build emits these named fields. Only System/Version `0` is supported for Application Error1000. Missing or other versions and unsupported/missing/duplicate identity fields remain unbound, with incomplete interpretation and an undetermined negative observation. Basename matching, temporal adjacency, positional `.Properties[n]`, short-path guesses, and path traversal normalization do not establish association. Windows Error Reporting 1001 is retained as **WER_CONTEXT_UNBOUND** in this slice, without Report ID joins.

## Fixed observation window

Each actor's event window is `[native capture start, native capture end + 10 seconds]`. The global query spans the minimum native start to the maximum native end plus the same fixed allowance. The collector waits until that predeclared cutoff and then performs one query. The window is not widened after seeing the result.

Event `TimeCreated` is the time the event was logged. A ten-second allowance does not guarantee that Windows has written a diagnostic record. Events can be absent, delayed beyond the cutoff, or unavailable under the current policy. Matching a record after cleanup does not prove that its fault preceded emergency termination. Still-active snapshots and later events remain separate observations.

## Read-only query and operational limits

The collector calls `EvtQuery` with a null session, channel `Application`, forward direction, and a fixed OR filter for Application Error/1000 and Windows Error Reporting/1001. It does not tolerate query errors. Query, enumeration, rendering, and handle closure occur synchronously on the creating thread.

| Bound | Value | Unit/scope |
| --- | ---: | --- |
| Saved events | 64 | Aggregate across both providers |
| Overflow check | 65th handle | Closed without rendering |
| Render buffer | 65,536 | Bytes of UTF-16, checked before allocation |
| One XML representation | 65,536 | Strict UTF-8 bytes |
| All XML representations | 262,144 | Aggregate UTF-8 bytes |
| Collector stdout plus stderr | 65,536 | One shared capture budget |
| Lag allowance | 10 | Seconds after native end, fixed before collection |
| Query/render/write budget | 10 | Seconds, one monotonic stopwatch |
| Collector process deadline | 30 | Seconds, plus existing bounded termination/drain allowances |
| One `EvtNext` wait | 250 | Milliseconds |
| Query window | 300 | Seconds maximum |

These are provisional operational limits for this authorized lab, not Windows delivery guarantees, performance targets, safety thresholds, or production SLAs. The 30-second process wait retains separate five-second termination and five-second drain allowances. The index finish timestamp includes wrapper postchecks and is not a query-finish timestamp. The inner ten-second deadline is enforced in the C# source; a separate measured query duration is not captured.

The sizing call to `EvtRender` must return the expected insufficient-buffer result. Both required and actual returned sizes are checked. Decoding uses the bounded returned UTF-16 length and validates termination and encoding. Rendering is not repeated with an unchecked larger allocation. UTF-8 size is checked separately before writing a fixed ordinal file name (`001.xml` through `064.xml`). These bytes represent WinEvt's rendered XML, not original EVTX file bytes. Localized message rendering is not required.

Only `EvtNext` returning false with `ERROR_NO_MORE_ITEMS` establishes enumeration exhaustion. Access failure, missing channel, timeout, render/write failure, event/byte limits, close errors, incomplete capture, or unconfirmed child termination remain visible failures or incomplete observation. Every acquired handle, including a sentinel, is closed; close errors cannot coexist with a complete verdict.

The collector does not modify event channels, WER/ETW policy, registry settings, services, privileges, or ACLs. It does not install a debugger, enable LocalDumps/GFlags, clear events, open remote sessions, or read files named inside event payloads.

## Independent result planes

| Plane | Positive result means | Does not establish |
| --- | --- | --- |
| Actor preparation | Available original actor records have coherent byte and context bindings | Successful lifecycle or independent OS attestation |
| Event collection | The bounded query exhausted successfully and its capture/files are complete | All faults necessarily produced events by cutoff |
| Event association | A supported record matches one original actor under source-bound path semantics | A root cause, a specific failed DLL initialization, or pre-cleanup timing |
| C12 lifecycle | Original C12 case and suite gates decide their own result | Production qualification |

`application-event-diagnostics.json` records a separate diagnostic summary. Collection/correlation success cannot turn a C12 failure into a pass. A primary lifecycle pass with incomplete diagnostics still produces a failing overall job, while retaining the primary lifecycle result in `run.json`.

`NO_CORRELATED_RECORDS_OBSERVED` is only available after complete collection and valid interpretation. An incomplete query yields `UNDETERMINED`. Raw record association and actor coverage are reported separately. Partial preparation may support positive matches for eligible actors, but overall correlation and diagnostics remain incomplete. Six valid actors and a READY inventory are necessary for COMPLETE; excluded actors retain UNDETERMINED.

The reported exception and faulting module are event observations. Even a matched module does not establish the cause of startup failure. `root_cause=UNKNOWN`, `runtime_admission=HOLD`, and `production_can_execute=false` remain explicit. Content/digest consistency does not independently authenticate the producer or provide replay resistance.

## Verification and stop condition

Meaningful negative tests cover PID reuse, wrong creation/path/time, logger-PID confusion, duplicate JSON/XML fields, DTD/entities, malformed or unknown schemas, missing raw/index files, digest mismatch, truncated capture, timeout/limit states, and absence promotion. Offline replay of retained C12 failures exercises actor preparation without requiring `TRACE_COMPLETE`.

Before publication: review the exact source diff, run the new parser tests and relevant H3 regression suite, run exact-index scanning, and compare the provider tree/blobs against the reviewed local index. Then observe one source-bound Windows characterization run and retain its negative result if startup still fails. Do not rerun an unchanged source merely to seek a different outcome.

Stop when that bounded observation is complete or an explicit evidence/access blocker is recorded. Any startup remediation requires a new hypothesis and exact source change; it is not silently included in this diagnostic slice.

## Primary API references

- [EvtQuery](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery)
- [EvtNext](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtnext)
- [EvtRender](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtrender)
- [PowerShell JSON timestamp handling](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/convertfrom-json?view=powershell-7.6)
- [Query flags](https://learn.microsoft.com/en-us/windows/win32/api/winevt/ne-winevt-evt_query_flags)
- [Event Execution schema](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-execution-systempropertiestype-element)
- [Event TimeCreated schema](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [Application crash troubleshooting and faulting-module limits](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-crashing-behavior)
- [WER event1001 with a different diagnostic payload](https://learn.microsoft.com/en-us/windows/deployment/upgrade/windows-error-reporting)

References were opened on 2026-11-29. Their API semantics support this design; they do not prove that this candidate implementation ran correctly.
