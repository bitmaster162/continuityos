# H3 C12: controlled AppContainer task lifecycles

**Specification:** Draft. **Implementation:** Implemented, unverified at authoring; exact source, test, review and hosted execution receipts determine later status. **Runtime admission:** HOLD. **Production can execute:** false.

Baseline: C11 commit `ddec28d279df95e063734bd0fa47e74b7c953d99`, tree `d312c2d2d1ff8c57d800a3ee277281027e47695f`. C12 adds a standalone native lab, an offline raw-event validator, independent tests, a bounded PowerShell runner and one disposable Windows workflow. No successful Windows observation is asserted by this document.

The first published candidate, `b3a9b9c4548a5cc3defcc6e00dee71387b353197`, compiled in [run 46235780014](https://github.com/bitmaster162/continuityos/actions/runs/46235780014) and passed its three capture fixtures. All three task cases failed before A was resumed: the observed AppContainer token had Low integrity and zero capabilities but `elevated=true`. B was not created and no file probes ran. The failed artifacts remain evidence. The correction below changes launch-token construction while retaining the non-elevation requirement; its successful native behavior requires a new exact-source run.

The restricted-token candidate `be6fbc165e2681b9f3023882746b43fd45d313e7` compiled in [run 46236744304](https://github.com/bitmaster162/continuityos/actions/runs/46236744304). All six observed workers passed the suspended-child checks, including non-elevation, and both resume paths completed in each case. All cases then failed `WORKER_READY`, with zero probes and no retained ready frames. Both tasks' emergency cleanup and the wrapper's fixture-absence check passed, while the primary scenarios remained failed. The source did not preserve the original child exit values or distinguish report read/binding/save/exit branches, so the readiness cause is unknown. The next correction adds failure-only diagnostics without changing the acceptance gates.

Diagnostic candidate `3dba1ceea89df81b5e9e8483b40394692e751fa4`, [run 46237741460](https://github.com/bitmaster162/continuityos/actions/runs/46237741460), observed five original process exits of `0xC0000142`: all three A workers and B in normal/killed. B in cancelled remained `STILL_ACTIVE` at its sequential snapshot. All cases failed readiness with zero probes and successful emergency cleanup. These observations identify neither the responsible module/resource nor whether `wmain` was reached; no controlled token-reader stage exit was observed. The next single-build hypothesis delays USERENV/OLE32 imports, whose APIs occur only in host paths, while retaining every native/token/ACL/job/protocol gate. This is not a demonstrated fix or an identified faulty DLL; all three failed attempts remain evidence.

## 1. Decision and acceptance boundary

Run exactly three fresh task pairs: `normal`, `cancelled`, `killed`. Each pair contains one controlled worker A and one controlled worker B, distinct AppContainer profiles/package SIDs, separate jobs and separate task storage. A receives the scenario's terminal request. After A's measured cleanup, B must retain its original identity and perform a new own read/write challenge. B then closes normally and is cleaned separately.

The measured set is these two instrumented workers. Child-process policy and job limits are read back, but there is no hostile child-creation experiment or proof covering arbitrary descendants. The experiment does not install a persistent service, implement installation/restart/upgrade/uninstall transitions, or produce C11 installation/governance observations.

C10's failed profile cleanup remains failed. Persistent service-profile product acceptance remains `NOT_ESTABLISHED`; the original SCM access error 5 remains `UNRESOLVED`. Full C11 lifecycle is `NOT_EVALUATED`. Production C0, full R7B1 and T11/T12/T40 remain HOLD; L37 remains PARKED. None of the result labels below authorizes Twins or owner-machine execution.

## 2. Actors and measured sequence

The host creates fresh `H3TaskC12.<nonce>.A` and `.B` profiles for the current runner user. Creation must return `S_OK`, with distinct package SIDs and distinct existing profile-folder bindings. A shared user SID alone is not the task boundary: [Microsoft's AppContainer model](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) intersects user/group access with package/capability access. C12 selects ordinary AppContainers with zero capabilities; it does not claim LPAC or test network/registry/COM confinement.

The host uses one fixed launch path: [CreateRestrictedToken](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken) with `LUA_TOKEN | DISABLE_MAX_PRIVILEGE`, followed by actual readback and [CreateProcessAsUserW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw). Only the new token's integrity is lowered to Medium if it was higher; the caller's token is unchanged. Before process creation the filtered token must be primary, belong to the same user, have no AppContainer or capabilities yet, have Low-to-Medium integrity, and report no elevation or enabled debug privilege. The API flags alone are not proof of these properties. Temporary token handles must close before the worker resumes. Missing rights, unexpected token properties or API failure terminate the case; no linked-token, account, credential, wider-ACL or privileged-process fallback exists.

Workers start suspended with the existing AppContainer and child-process attributes. Before resume, the host binds each retained process handle to PID, creation FILETIME, compiled-image hash, User SID and package SID, and reads the primary AppContainer token, Low integrity, zero capabilities, non-elevation and disabled debug privilege. Own-job membership must be true and peer-job membership false; both queries must succeed. Both workers coexist before either can be settled.

[UpdateProcThreadAttribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute) supplies the security capabilities and child-process restriction. The restriction is also observed on the created process. Each private job must report active-process limit 1, kill-on-close, no breakaway and no silent breakaway. C12 passes no inheritable target, process, token or job handles to workers. [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) provide lifetime management, with process security separately configured; ordinary notification delivery alone is insufficient evidence of completion.

Each task's canary is a single-link ordinary 32-byte file with verified owner, protected DACL and Low label. A initially contains uppercase `A`, B uppercase `B`. Eight initial fresh-open probes cover A→A, A→B, B→A and B→B, each once for read and once for write. Own operations must transfer 32 expected bytes; own writes change content to lowercase `a`/`b`, with worker readback and a subsequent host snapshot. Cross opens must fail with exact `ERROR_ACCESS_DENIED=5`. Missing paths, sharing violations and other failures do not demonstrate denial.

| Case | A termination | Required observation |
| --- | --- | --- |
| `normal` | Parent publishes a normal command | Nonce/PID/command-bound acknowledgment, retained-handle wait signaled, exit 0 |
| `cancelled` | Parent publishes a cancellation command | Matching acknowledgment, wait signaled, exit 1223 |
| `killed` | Parent calls `TerminateJobObject` on A's private job | No cooperative acknowledgment, wait signaled, exit `0xC120`/49440 |

[TerminateJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-terminatejobobject) applies termination to the associated processes; its return is not substituted for the retained-process wait and job accounting. A terminal job must report active 0, total 1 and an empty observed PID set.

Only after A cleanup does the host re-read B's process/token/own-job identity, unchanged file identity/security and existing profile folder. A's job handle is already closed: B's later record explicitly has `peer_job_query_ok: false`, `in_peer_job: null`; it cannot attest a new query against A's retired job. Initial peer-membership queries must still succeed and be false. A new parent command releases B's fresh two-probe challenge: read lowercase `b`, write lowercase `c`, and verify the content transition. B closes normally, with its own acknowledgment and independent cleanup. Each complete case therefore contains eight initial and two later probes.

## 3. Cleanup claim

The host settles known workers, observes empty jobs and records closure of their retained process, thread and job handles. It calls `DeleteAppContainerProfile` only for profiles freshly created by this invocation, then checks the previously obtained profile-folder path for absence with error 2 or 3. Its owned canary/control/report channels and fixture directories must also be absent.

[DeleteAppContainerProfile](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-deleteappcontainerprofile) operates for the current user and returns success even for a nonexistent profile. Open storage handles can prevent complete removal; a failure leaves profile state undetermined. C12 therefore requires both successful creation/deletion results and resulting folder absence. It does not establish absence of every registry/registration surface, another user's profile or persistent service-profile state.

The runner does not repair a failed result, guess profile paths or recursively erase an unsuccessful fixture. Partial logs and the failure remain evidence. Public binary report copies retained outside task fixtures are diagnostic artifacts, declared before execution; deleting a task's live report channel does not delete its retained evidence copy. Build outputs and evidence remain until the disposable runner is retired.

## 4. Raw protocol and independent checks

Native CLI:

```text
h3_task_lifecycle.exe --lab <fresh-fixture-root> <existing-evidence-dir> <normal|cancelled|killed> <source-sha40>
```

Stdout is strict UTF-8 NDJSON, with contiguous `seq` starting at 1 and closed per-event field sets. A final LF is required; LF and CRLF are accepted, blank lines and bare CR rejected. A complete stream has 37 events:

| Stage | Required events, in order |
| --- | --- |
| Bind | `start`; profiles A/B; initial storage A/B; suspended process A/B; ready job A/B |
| Initial access | Start controls A/B; eight actor/target/operation probes; storage A/B after writes |
| Close A | Case-specific control; terminal A; empty job A; cleanup A |
| Retain B | Process B; job B; peer B; `probe_again`; two B own probes; storage B after write |
| Close B | Normal control; terminal B; empty job B; cleanup B; `finish` |

`start` binds case, fresh nonce, source commit, native image, host identity and the `TASK_ONLY`/HOLD/false ceiling. Profile, process, storage and job events bind their observed identities and policies. Probe events carry desired access, actual result/error, byte count, opened file ID, expected-content result, target-path hash and raw-report hash. `finish` requires exact counts, successful cleanup, absent fixture root and elapsed time below 55,000 ms. An `error`, malformed record, missing event or contradictory binding cannot pass.

The offline validator is invoked from the exact source checkout:

```text
python -B -m continuityos.h3.task_lifecycle_lab --log native.stdout.log --case normal --source <sha40> --image <sha256>
```

Its JSON schema is `continuityos.h3.task-lifecycle-trace/v1`. Exit 0 requires `TRACE_COMPLETE`; incomplete/invalid input returns exit 1 and `TRACE_INCOMPLETE`/`TRACE_INVALID`. Argument and input-read failures also produce fixed-code JSON and exit 1. Accepted input is limited to 1 MiB and 128 events; the CLI reads one extra byte to detect oversize. It checks the declared trace and hash references, but neither executes Windows nor opens the referenced binary reports. Its `report_references_verified` remains false; authenticity and execution provenance remain unverified. One invocation does not evaluate the three-case suite or consume a nonce: replay protection is unimplemented, and the same valid bytes can pass again.

The PowerShell runner separately verifies the actual retained report bytes. Allowed files are `A-ready.bin`, `B-ready.bin`, `A-initial.bin`, `B-initial.bin`, `B-peer_after.bin`, `B-ack.bin`, plus `A-ack.bin` only in normal/cancelled cases. Each is exactly 336 bytes, little endian, packed:

| Region | Exact layout |
| --- | --- |
| Header, 48 bytes | `C12R`; seven uint32 fields: version 1, length 336, task 0/1, PID, phase, count, command; 16-byte nonce |
| Four rows, 72 bytes each | Ten uint32 fields: target, operation, opened, I/O success, error, bytes, volume, file-index high/low, content match; 32-byte path hash |

Ready/initial/peer-after/ack phases are 0/1/2/3, with counts 0/4/2/0. Commands are zero except A's cancelled acknowledgment, 1223. Unused rows are all zero. The runner compares every used row, header binding and report digest with the accepted events, requires expected reports and rejects an A acknowledgment in the killed case. All three cases must use distinct native nonces on the same exact source/image. This establishes byte consistency, not trusted OS attestation or protection against a malicious host forging both representations.

## 5. Runner, evidence and stop conditions

The runner requires Windows x64, the `win22` image, GitHub-hosted environment markers and attempt 1. These are execution guards; provider receipts must separately bind the real run. Exact committed HEAD, tracked inputs and a clean worktree are checked, then rechecked with source/image hashes and file identities.

Git's canonical source blobs and Windows working files are distinct byte identities when checkout converts LF to CRLF. The first run's six working-file hashes and byte counts were independently reproduced by that exact single transformation from its committed blobs. Reconciliation must verify both inventories and the transformation; it must not describe CRLF working files as byte-identical to the reviewed LF blobs.

Build and evidence use a fresh protected ordinary directory below `RUNNER_TEMP`, outside the repository. Each native fixture is a separate fresh direct child `cos-h3-c12-fixture-<wrapper-nonce>-<case>` of `RUNNER_TEMP`. No ancestor permission widening is permitted. Unsupported traversal or creation is failure. The C compiler uses `/W4 /WX /O2 /MT /DUNICODE /D_UNICODE`, linking Advapi32, Bcrypt, Userenv, Ole32 and `delayimp.lib`, with `/DELAYLOAD:USERENV.dll /DELAYLOAD:OLE32.dll`; no B0/MIDL build is involved. Microsoft's [delay-load option](https://learn.microsoft.com/en-us/cpp/build/reference/delayload-delay-load-import?view=msvc-170) defers a specified DLL until its first imported call and requires `delayimp.lib` with the default helper. Host calls remain required; a delayed-load failure remains a captured failure, with no custom hook or fallback.

Compiler/linker/dumpbin paths, versions and hashes, link policy, source files and compiled artifacts are recorded. The runner derives `dumpbin.exe` from the captured compiler directory, verifies its hash, and captures [`DUMPBIN /IMPORTS`](https://learn.microsoft.com/en-us/cpp/build/reference/imports-dumpbin?view=msvc-170), which reports direct ordinary and delayed imports, without establishing transitive dependencies or runtime loads. This capture has a 15-second limit and shared 262,144-byte budget; complete capture and exit 0 are required. Raw streams, command metadata and `native-imports.json` bind the exact image/tool hashes and exit. Image identity and tool hash are rechecked afterward. Partial output survives failure. Import interpretation remains `NOT_EVALUATED` in the runner: a verifier must examine actual import sections before claiming the requested link effect. Neither those sections nor a successful run can identify which, if either, DLL in this pair caused the previous initialization failure.

The copied C10 C# capture drains stdout/stderr concurrently under one shared 1 MiB retained-byte budget and verifies termination. Positive byte/exit, overflow and timeout fixtures run before native execution. Each native invocation has a 60-second wrapper deadline; the native active/hard budgets are 45/55 seconds. Capture may spend bounded additional time confirming termination and draining pipes. Compile is limited to 120 seconds and each validator to 15. These are provisional lab bounds, not product SLAs. Timeout, truncation, stream/decode failure or unconfirmed termination cannot pass; unconfirmed controller termination blocks later cases, which still receive `NOT_RUN` receipts.

The workflow pins checkout/setup-python/upload actions to full commit SHAs, checks out the exact PR head, disables credential persistence and grants only `contents: read`. Explicit allowlists retain raw stdout/stderr, capture metadata, all three case results, validator JSON, binary frames and measured hashes. Curation, manifest creation and upload run even after failure. Missing evidence remains listed; it is never manufactured. `C12_TASK_LAB_PASS` requires all three cases, complete validated traces, matching raw frames, stable source and successful capture fixtures; any case failure fails the job.

### Failure diagnostics

Failure-only records use the existing bounded host stderr capture, schema `continuityos.h3.task-lifecycle-failure/v1`; successful stdout remains the same 37-event contract. Report-wait records distinguish path construction, read/metadata, frame binding, save/hash, absence without waiting, active budget, report deadline and non-timeout process wait. Aggregate labels do not identify an individual failing API beyond their declared scope.

Before the host's emergency termination, it queries only each original retained process handle. Records include the observed wait result and valid wait error, checked raw DWORD exit value, creation-time query and its match to the initial binding. A live process may report `STILL_ACTIVE`; that is not a terminal observation. Diagnostic snapshots precede the main cleanup's kill calls and cannot turn a failed case into success.

The controlled worker distinguishes token-read failures using fixed **stage-only exit values**, not encoded Win32 errors:

| Exit | Failed stage |
| --- | --- |
| 161 | OpenProcessToken |
| 162 | TokenUser retrieval |
| 163 | TokenIntegrityLevel retrieval |
| 164 | TokenAppContainerSid retrieval |
| 165 | TokenCapabilities retrieval |
| 166 | TokenPrivileges retrieval |
| 167 | User/integrity SID validation or user SID copy |
| 168 | TokenType retrieval |
| 169 | TokenIsAppContainer retrieval |
| 170 | TokenElevation retrieval |
| 171 | LookupPrivilegeValueW for SeDebugPrivilege |
| 172 | User SID hash |
| 173 | AppContainer SID validation/copy |
| 174 | Token handle close |

Exit 90 covers arguments or constructed worker paths; 91 covers report publication; 92 covers command/deadline handling; 189 is an unrecognized token-read stage; 190 is a measured token-contract mismatch. Normal/cancelled exits remain 0/1223, and forced termination remains 49440. Other raw values, including loader failures, are retained without being relabeled as one of these controlled stages. An exit alone supplies no full Win32 error for a token stage.

**Next frontier:** the implementation author supplies a frozen candidate; an independent verifier reviews its exact source, negative fixtures and actual hosted receipts. Preconditions are a verified baseline and the declared disposable scope. Acceptance is the bounded suite above, with retained failures. Stop for source drift, shared identities, privilege fallback, unknown termination, incorrect denial, residue, failed byte binding or any attempted promotion into production authority. Installation lifecycle and persistent-profile decisions require their own later contract and evidence.
