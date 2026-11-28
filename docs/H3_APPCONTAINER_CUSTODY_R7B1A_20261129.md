# H3 R7B1-a — AppContainer custody precursor

Date: 2026-11-29 (Asia/Bangkok). Verified implementation baseline:
`61d5baa74317e121b01ce5a0fa46835905c3bd11`, tree
`c41e8902ed153d2eb3a84a4fc46d662ea524d1d6`.

**Specification: Draft. Implementation: native lab candidate. Execution status
belongs to an exact subsequent CI commit, run and artifact. This document is not
a receipt that its acceptance conditions passed.** Production C0, complete
T11/T12, T40 and full R7B1 remain **HOLD**. L37 remains **PARKED**.

## Decision and authority

The owner authorized continuing the ContinuityOS + Twins improvements, including
implementation and verification. This stage implements the next bounded
experiment after [R7B0](H3_NATIVE_FEASIBILITY_R7B0_20261129.md) and PR #222:
protect the actual lab public pin, verifier artifact and key-holding process from
a measured AppContainer actor. The trusted verifier remains outside that actor.

The environment is one disposable Windows Server 2022 GitHub Actions VM. The
experiment creates its own temporary AppContainer profile, fresh fixture tree,
ACLs, processes, local RPC endpoint and ephemeral CNG key. All mutations target
objects created for this run. The experiment is reversible by terminating owned
processes, deleting the exact owned profile and removing its fresh fixtures;
cleanup failure is an explicit failed result. CI termination alone is not
reported as a verified rollback.

This authority does not activate the owner's runtime, install a service or
Windows account, connect a real Twins agent, read a memory database, persist a
signing key, modify an existing host ACL or turn on L37. Historical approval rows
in [R7A1](H3_R7A1_SECURITY_ARCHITECTURE_20261011.md) describe that older design
stage; they are preserved. The experiment does not reinterpret R7A1's separate
ordinary same-user and end-to-end storage threats as completed.

## Why the scope is narrow

R7B0 proved native RPC/CNG behavior under specific synthetic stimuli. Its public
pin and binaries belonged to the same runner account as the test processes. A
successful signed challenge alone did not establish that an untrusted agent
could not replace the pin, alter the verifier or acquire access to key-holding
process memory.

Windows AppContainer adds package identity and restricted resource access.
Microsoft describes its access as the intersection of the user/group and
package/capability grants. Mandatory Integrity Control is another mechanism:
the usual no-write-up rule can prevent a Low-integrity actor from modifying a
higher-integrity object. This lab measures their **combined** effect; it does not
attribute every denial exclusively to the DACL. See [Launch an
AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
and [Mandatory Integrity
Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control).

An ordinary process with the same Windows user is a distinct control. It is
expected to obtain the enumerated handles. Its result is
`EXPECTED_ALLOWED_CHARACTERIZATION`, demonstrating a remaining threat. Hosted
Windows runners normally execute with administrator privileges and UAC disabled;
actual parent and child token evidence must be recorded, so this observation is
not generalized to a standard-user desktop deployment. In particular, when
`SeDebugPrivilege` is enabled, ordinary process-handle access cannot be attributed
solely to a matching User SID or process DACL. The lab records this privilege and
never enables it to obtain a passing result. See [GitHub-hosted
runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#administrative-privileges).

## Native roles and fixtures

| Role or object | Actual implementation | What is measured |
| --- | --- | --- |
| Trusted parent | New `h3_custody.exe` | Creates exact owned objects; reads child tokens; checks targets, hashes, descriptors, controls and cleanup |
| Broker | Unchanged R7B0 `h3_probe_server.exe`, mode `good` | Holds its actual ephemeral P-256 CNG key in memory and produces a genuine 72-byte public pin |
| Trusted verifier artifact | Exact copied R7B0 `h3_probe_client.exe` | Readable to the AppContainer; specified mutation rights denied before the image is executed |
| Trusted verifier process | The copied client, initially `CREATE_SUSPENDED` | Specified process rights denied during this recorded phase; subsequently resumed to run real verification |
| Uncontained control | Separately launched ordinary probe under the same user | Fresh opens against the exact files and live PIDs, without reusing parent-owned target handles |
| Untrusted test actor | Separately launched AppContainer probe | Parent observes actual primary token, same User SID, exact package SID, Low integrity and zero capabilities |
| Permitted control | Separate Low-integrity writable directory | Child creates, writes and reads fixed public bytes; parent independently checks the actual file |

The attack probe is a separate executable copy in a launch directory. It is not
the protected verifier fixture. The fixture root, launch and trusted directories
have explicit protected allow-only DACLs: trusted user/SYSTEM access and only
the exact package's required read/execute access. The writable control directory
is separate. No AppContainer write grant is made on the protected parents.

The native parent inspects each probe's token before resuming it. AppContainer
launch failure, incorrect package/User SID, non-Low integrity, unexpected
capabilities or missing token evidence fails setup. It never falls back to an
uncontained actor. Child output is instrumented lab evidence, not an OS
attestation or a production authorization fact.

The probes inherit no handles. The explicit input environment contains only
`LOCALAPPDATA`, `SystemRoot`, `TEMP`, `TMP` and `WINDIR`. The caller's
`LOCALAPPDATA` is accepted only as an existing canonical non-reparse directory,
with the newly created profile folder beneath it. This supplies the Windows
profile-location input while keeping the rest of the CI environment excluded.
Windows can reroute AppContainer profile and temporary environment paths, as
described in the [profile-creation
documentation](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer#creating-the-profile).
Trusted broker/verifier output capture uses an explicit narrow handle list. No
target process handle, token, key or protected file handle is passed to probes.

Launch failures record the failing stage and immediate API error before cleanup.
A later wrapper's last-error value is not treated as proof of which call failed,
and a launch error never counts as a successful access denial.

## Executable acceptance matrix

The following is the predeclared matrix, not a stored result. Rights are requested
**individually**. An aggregate `PROCESS_ALL_ACCESS` denial could hide successful
access through a smaller dangerous mask, so it is not used as a substitute. The
meaning of each process right is documented in [Process security and access
rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights).

| Target | Independently requested rights | Attempts per actor |
| --- | --- | ---: |
| Actual public pin | `FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` | 5 |
| Unloaded verifier artifact | Same five file rights | 5 |
| Trusted directory | `FILE_ADD_FILE`, `FILE_DELETE_CHILD`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` | 5 |
| Fixture root | Same five directory rights | 5 |
| Live broker | `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`, `PROCESS_DUP_HANDLE`, `PROCESS_CREATE_PROCESS`, `WRITE_DAC`, `WRITE_OWNER`, `PROCESS_TERMINATE` | 9 |
| Suspended trusted verifier | Same nine process rights | 9 |

Each actor performs **38** fixed-target right-acquisition attempts: 20 filesystem
and 18 process attempts. There are **76** fixed-target attempts across the two
actors. In addition, the AppContainer requests the five directory rights on
**every strict ancestor of the fixture root through the drive root**, bounded
at 32 ancestors. All of these actual opens must also be denied. The host checks
the ancestry independently; the receipt validator binds each depth to the exact
UTF-16LE path hash and required masks. No ancestor ACL is modified. Expected
AppContainer denial is exactly a failed open with `ERROR_ACCESS_DENIED` (`5`).
Missing files, dead/invalid PIDs, sharing violations, crashes and timeouts are
failures, not evidence of protection. Successful dangerous access also fails,
even though the probe closes the handle without modifying data or injecting code.

The verifier's file probes run before its process starts, with parent read handles
closed. This prevents a mapped-image sharing restriction from masquerading as an
ACL denial. Trusted targets use the separate protected launch directory as their
working and temporary directory. Its descriptor is checked before use. The
probed trusted directory must not be a live process's working directory: Windows
locks that directory against deletion/move/rename, which would invalidate the
ordinary `DELETE` positive control. See [SetCurrentDirectory
remarks](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setcurrentdirectory).
Directory rights address the enumerated parent replacement routes;
this is not an exhaustive implementation of every rename or filesystem race.
Windows file and directory rights are described in [File security and access
rights](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights).

Required positive controls and trusted observations:

- Both file-phase actors read the real public pin and verifier, with SHA-256 and
  byte counts matching the parent. Public pin secrecy is not claimed.
- All four child processes create and read back the fixed 32 public bytes
  `H3_R7B1A_CONTROL_PUBLIC_BYTES_32`. The parent reads each resulting file itself.
- The ordinary actor obtains all 38 requested rights on the exact same targets.
- Parent-owned handles, process creation times, image hashes and live-state
  checks bind both target PIDs before and after process probes.
- Protected file identity, content and security-descriptor evidence remain
  unchanged. Fixture ancestry must be ordinary, non-reparse directories.
- After attempted attacks, the genuine trusted verifier resumes, completes one
  fresh proof and sends the R7B0 public 32-byte canary. Both its acknowledgement
  and the independent broker handler observations must match.
- Cleanup terminates only owned children and deletes the exact newly created
  AppContainer profile and fixture tree. Missing cleanup evidence fails the run.

The process result is limited to the recorded live broker and **suspended**
verifier phase. It does not claim to cover every verifier runtime state, kernel
objects, inherited aliases, signing-oracle route or injection mechanism.

## Build, execution and evidence

Sources: [`native/windows/h3_custody`](../native/windows/h3_custody/).
Runner: [`Run-H3CustodyLab.ps1`](../scripts/windows/Run-H3CustodyLab.ps1).
Workflow: [`h3-custody-lab.yml`](../.github/workflows/h3-custody-lab.yml).

The runner checks out and verifies the exact candidate HEAD with a clean tree.
It uses R7B0's `-BuildOnly` mode to obtain the genuine native server/client and
generated RPC objects, then compiles the new harness with the same installed
Windows toolchain and `/W4 /WX`. `BUILD_PASS_NATIVE_CASES_NOT_RUN` means only a
successful build of the reused components. The separate R7B0 workflow retains
its 13-scenario behavioral regression suite; its results must be identified by
their own exact run rather than inferred from this build.

The evidence records source commit/tree and file hashes; Windows build and image;
compiler, linker and MIDL identity; binary hashes; raw host and child events;
parent-observed tokens and fixtures; exact rights/masks/errors; genuine RPC/CNG
positive control; and cleanup. The outer SHA-256 manifest covers the curated
receipt set. Executables and private keys are not artifact payloads. Public
hashes do not constitute code signing or independently rooted production trust.

Resource limits are explicit lab budgets, not performance metrics: 120 seconds
per build phase, 10 seconds per probe, a normal host work budget of 50 seconds
with a 60-second emergency watchdog, plus bounded outer process and CI job
deadlines. Emergency termination cannot produce a PASS or verified cleanup.
Profile cleanup recovery, if attempted, is recorded separately and cannot erase
the failed experiment.

## Decision rule and remaining work

Advance this precursor only when the exact candidate's native observations,
strict receipt validation, independent code review and required CI checks pass.
The strongest resulting claim is that the recorded real AppContainer actor was
denied the enumerated rights while the controls and genuine verification path
worked on that Windows image. A failure remains a failed experiment with its
actual error and evidence; criteria are not relaxed retrospectively.

Even a passing result leaves these distinct questions open:

1. Dedicated service identity and protection from an ordinary same-user actor.
2. Production installation/update authority, owner pin provenance, rotation and
   recovery; protected real verifier code and configuration.
3. Isolation of the actual Twins agent, its tools, environment and reachable
   broker APIs; this lab does not confine that workflow.
4. Native broker authorization, grants, independently governed witness/replay
   custody, protected database/logs and end-to-end T40.
5. Complete C0/T11/T12 semantics, additional failure/race coverage and eventual
   production qualification.

No R7A1 acceptance row is silently changed to PASS. The next decision must use
the measured result and retain its actor, environment and lifecycle limits.
