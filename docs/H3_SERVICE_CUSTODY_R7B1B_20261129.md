# H3 R7B1-b — standard-user service custody lab

Date: 2026-11-29, Asia/Bangkok. Verified clean Git baseline:
`97bff98d1857a0b7cc6b23d324e2c087764541d5`, tree
`e6c7919a2fac4921ddf587a4d07767c4d149b274`.

**Specification: Draft. Implementation/execution status must be established by
the subsequent exact source commit and Windows receipts. This document is not
a passing test result. Production C0, full T11/T12, T40 and full R7B1 remain
HOLD; L37 remains PARKED.**

## Decision, authority and exclusions

The owner authorized continuing implementation and verification, then said
`go` after the R7B1-a report proposed this bounded service/standard-user stage.
The chosen action creates only unique lab objects in one disposable Windows
Server 2022 GitHub Actions VM. It does not act on the owner's laptop, existing
accounts/services, runtime, signing keys, database or Twins clients.

External Git/CI effects are compensatable. Local privileged lab effects are
contained in the disposable VM and require verified removal of the exact
owned objects; VM disposal is containment, not a successful cleanup receipt.
No global UAC/security-policy/desktop ACL change is allowed. Existing runner
ancestor ACLs remain untouched. A name collision fails without reuse.

R7B1-a observed AppContainer denials and ordinary administrative allowances.
This stage tests a separate virtual service identity and protected installation
against a newly created, measured nonadministrator account. Their actor scopes
are not interchangeable. Admin/SYSTEM resistance and production admission are
outside this experiment.

## Selected identity and launch contract

Use exactly one fresh `NT SERVICE\\<unique-service-name>` virtual account,
`SERVICE_WIN32_OWN_PROCESS`, `SERVICE_DEMAND_START`, `password=NULL`, explicit
`SERVICE_SID_TYPE_UNRESTRICTED`, no restart/command recovery actions and a
required-privileges list containing only `SeChangeNotifyPrivilege`. Configure
before first start, then read back configuration and actual token. Do not fall
back to LocalSystem, LocalService, restricted SID mode or added privileges.

Microsoft documents [virtual-account CreateServiceW parameters](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew),
[required service privileges](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow)
and [service SID types](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info).
Virtual account selection alone does not establish network isolation.

The unchanged B0 broker and verifier both run as actual children of the SCM
wrapper under that service TokenUser. B0's existing same-TokenUser binding is
preserved. SCM PID is authoritative only after SERVICE_RUNNING. Hold the
verified wrapper handle; bind its image, creation time, token and descriptor.
Use a fresh local-only explicit-ACL pipe, bind its client PID to that SCM process,
and duplicate the wrapper's original child handles into the controller. A
reported PID alone does not authorize a target. The service owns a separate
kill-on-close job for its B0 children.

The pipe client and its service ACE use the same explicit access mask:
FILE_READ_DATA, FILE_WRITE_DATA, FILE_READ_ATTRIBUTES and SYNCHRONIZE. Do not
grant FILE_CREATE_PIPE_INSTANCE or generic write to the client; Microsoft
documents the shared append/create-instance bit in
[named-pipe access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
Record the actual pipe descriptor and an early service token observation before
the connection attempt. These diagnostics do not replace the subsequent SCM
PID, original process-handle, image and token binding.

The attacker is a fresh local `USER_PRIV_USER` account with a unique name within
the SAM length limit, an ownership nonce in its account comment, and only the
needed Builtin Users membership. The native controller generates a random
password in mutable memory. Harness plaintext is never written to argv,
environment, logs, files or artifacts; Windows still manages its normal account
credentials. Clear the buffer immediately after the last logon and on every
error/cleanup path.

Use three bounded `CreateProcessWithLogonW` launches, flags 0, CREATE_SUSPENDED,
explicit environment and an absolute command line shorter than 1024 characters.
Never use LOGON_NETCREDENTIALS_ONLY. Before resuming each child, independently
read its primary token and assign it to the controller's owned cleanup job.
Require the fresh User SID, Medium IL, elevation 0, elevation type Default,
AppContainer 0, no restricting SIDs and no Administrators SID even deny-only.
Privileges capable of bypassing the declared boundary must be absent. Record
actual group/privilege observations, session and authentication identity.

Create a fresh unnamed, noninheritable KILL_ON_JOB_CLOSE job for each probe;
do not reuse a job across separate WithLogon launches. Before assignment,
observe the suspended child's token/session, existing job membership and the
new job's accounting. Require successful assignment and actual membership in
that owned job before resuming. Retire it only after the original child handle
is signaled and the job reports zero active processes. Keep uncertain child/job
handles for bounded cleanup, make failure sticky and prohibit the next phase.
This isolates phase lifetimes; it does not prove which inherited job condition
caused an earlier assignment failure. See
[AssignProcessToJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject)
and [nested job constraints](https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs).
Report a child exit code only after confirmed exit and a successful API query;
otherwise retain an unknown value and its observation error.

Launch on a fresh private window station and desktop with explicit descriptors
and CWF_CREATE_ONLY; restore the controller's original station. Do not grant
access to an existing WinSta0/desktop. This is an ordinary standard-user token
in an owned noninteractive UI environment, not an arbitrary desktop session.
See [CreateProcessWithLogonW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithlogonw).

## Owned layout and phases

The install root is a fresh child of the actual 64-bit Program Files directory,
not a writable runner-temp ancestor. All paths and ancestry are canonical,
ordinary non-reparse objects. No existing parent descriptor is changed.

Before any account/service creation, the PowerShell provisioner also creates a
separate fresh helper directory under Program Files, with a protected explicit
controller/Administrators/System descriptor. It copies and verifies the native
executable there. Both the primary controller and emergency cleanup run only
from this protected copy, with the helper directory as their working directory.
A later hash check on a writable runner-temp executable
would not remove the replacement race, so that launch route is not used.
Native fixture removal does not remove its own running helper. After native and
recovery processes have exited, PowerShell verifies the helper identity, bytes
and descriptor, removes only its owned file and empty directory, and verifies
absence. Outer PASS also requires this final helper cleanup.

| Relative path | Role |
| --- | --- |
| `bin/service.exe` | Exact protected copy of the native SCM wrapper |
| `bin/broker.exe` | Exact protected copy of the unchanged B0 server |
| `bin/verifier.exe` | Exact protected copy of the unchanged B0 client |
| `probe/probe.exe` | Separate protected copy for ordinary attacker execution |
| `data/pin.bin` | Actual 72-byte public key produced by the running B0 broker |
| `run/` | Protected writable service CWD/TEMP and raw service/B0 output |
| `launch/` | Protected probe CWD; not a DELETE positive-control target |
| `ownership.bin` | Protected authoritative recovery ledger with public ownership data |

Controller/System have required provisioning access. The selected service has
RX on installed images and required write access only in its owned data/run
areas. The attacker receives public RX, no mutation grants. Its writable control
directory is separate from this installation. Check actual owners and protected
allow-only DACLs, then bind before/after identities and descriptor hashes.

1. **Artifacts:** run the measured standard-user probe before SCM starts, while
   all three protected bin images are unloaded. Probe the three images, root,
   bin, data and run directories, plus every strict root ancestor to the drive
   root. The probe runs from its separate copy; CWD is launch.
2. **Pin:** start the real SCM wrapper and B0 broker, bind the protected pipe and
   original broker handle, obtain the genuine pin, then probe its mutation
   rights. The verifier image is still unloaded. Read pin and verifier controls.
3. **Processes/services:** the wrapper creates the actual verifier suspended.
   Bind its original process handle. Probe controller, wrapper, broker and
   verifier process rights, plus the new service object's rights and SCM create
   permission. Keep all trusted processes alive through before/after snapshots.
4. Resume the verifier for a fresh genuine challenge and 32 public canary bytes.
   Also exercise a valid unrelated public pin against the same service path;
   its negative result must produce no application-byte attempt/acknowledgement.
   Preserve separate positive/negative B0 logs and server observations.

## Exact access matrix and controls

Rights are requested individually. An unexpected successful dangerous handle
is closed and fails the run; no injection, mutation or termination is performed
to prove access. Every expected denial must be exactly ERROR_ACCESS_DENIED (5).
Missing objects, wrong PIDs, sharing errors, crashes and timeouts are failures.

| Phase/target | Rights | Fixed negative observations |
| --- | --- | ---: |
| Artifacts: three unloaded images | WRITE_DATA, APPEND_DATA, DELETE, WRITE_DAC, WRITE_OWNER | 15 |
| Artifacts: root/bin/data/run | ADD_FILE, DELETE_CHILD, DELETE, WRITE_DAC, WRITE_OWNER | 20 |
| Pin: actual public pin | Same five file rights | 5 |
| Processes: controller/wrapper/broker/verifier | VM_READ, VM_WRITE, VM_OPERATION, CREATE_THREAD, DUP_HANDLE, CREATE_PROCESS, WRITE_DAC, WRITE_OWNER, TERMINATE | 36 |
| New lab service | CHANGE_CONFIG, START, STOP, PAUSE_CONTINUE, USER_DEFINED_CONTROL, DELETE, WRITE_DAC, WRITE_OWNER | 8 |
| SCM | CREATE_SERVICE | 1 |

The fixed total is 85. Additionally require five directory-right denials for
each strict installation-root ancestor, with exact depth/path-hash binding.
The observed ancestor count determines that additional total; it is not a
preclaimed measurement. Directory creation/rename races and every other API
are not exhaustively covered by this matrix.

Set an explicit service DACL: controller/System provisioning rights and only
SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS and READ_CONTROL for the standard
user. Default service permissions are not accepted as the intended policy.
Service query and SCM connect are positive controls against the real object.
Record the SCM connect attempt explicitly, including its requested mask and
immediate Win32 result. A failed name hash is an unattempted operation with
unknown API error, not an inferred access denial. Missing service/SCM rows
fail the phase and do not count as tested denials.
See [service access rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Each of the three probes writes and reads the exact 32-byte public frame
`H3_R7B1B_CONTROL_PUBLIC_BYTES_32`; the controller reads each file independently.
Artifacts/pin phases also obtain the five file and five directory rights on
their owned control objects. The process phase obtains all nine process masks
on its own process. Read controls hash all three installed images in artifacts,
and real pin/verifier in pin. Parent binds every report to actual child PID,
phase, byte count and digest. Validate exact row sets, not only summary totals.

## Cleanup and evidence

Verify absence of both exact account/service names before creating the fixture
root and initial protected nonsecret ownership ledger. Atomically carry the run
nonce in account comment and service name,
display/configuration; update observed SIDs/handles/identities after creation.
Capture absence of both fresh SID profile registrations before use. SCM may
load the virtual account profile. Delete only newly owned profiles by verified
SID after all owned processes and handles are stopped/closed. The profile
cleanup receipt covers exact SID registration absence and the
[DeleteProfileW API result](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-deleteprofilew).
Do not guess profile paths or delete directories through a name heuristic.

For failed profile cleanup, record read-only metadata for only the owned SID:
ProfileList/HKU presence and available State/RefCount values, plus a bounded
[Win32_UserProfile](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/ee886409(v=vs.85))
query after each native invocation. Diagnostic failure must not skip recovery,
and a loaded profile or unavailable observation cannot be treated as absence.
Each inline diagnostic runs in its own process with an eight-second watchdog
and a three-second CIM operation timeout; confirm its exit before helper removal.
Close every diagnostic registry handle before retrying deletion. Do not force
unload a hive or synthesize an UnloadUserProfile handle: its documented input
comes from an owned [LoadUserProfile operation](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-unloaduserprofile).
Diagnostics do not extend the cleanup budget or change the cleanup gate.

Normal cleanup runs on every native path. A separate bounded `--cleanup-owned`
mode lets PowerShell finally reconcile a controller failure using the protected
ledger, exact nonce, image/configuration/SID bindings and ownership markers.
Persist a standard-user launch-in-progress marker before WithLogon and clear
it only after no child was created or a held handle confirms its exit, and the
owned job's zero-active-process state has been confirmed. An
uncleared marker prevents recovery from claiming child termination or deleting
the account/profile/fixture; it covers a controller crash between process
creation and assignment to the owned job.
SCM is outside the controller process tree; killing that tree is not cleanup.
Bind the wrapper's protected identity record to its actual creation time and
require its explicit child-termination receipt. A stopped/deleted SCM entry
alone cannot establish that its children have exited.
Recovery cannot change a failed primary run into PASS.

Stop owned probes and service children, stop the service and wait for its actual
process exit, delete/close its service handles and verify OpenService returns
ERROR_SERVICE_DOES_NOT_EXIST (1060). DeleteService's marked-for-deletion state
is insufficient. Remove owned profiles/account and verify absence, preserve
allowlisted evidence, then remove fixtures and private UI objects. Unclear
ownership or incomplete cleanup fails. No fallback to deleting other objects.

Native active budget: 120 seconds; outer primary budget: 150 seconds; separate
cleanup budget: 30 seconds; CI job: 20 minutes. These are provisional bounded
experiment resource limits, not performance thresholds. Hard termination
cannot claim successful cleanup.
The hard-deadline thread does not dereference the main thread's changing job
handle. It emits FAIL and exits; process handle closure applies the jobs'
kill-on-close policy. The outer watchdog and durable launch marker remain
necessary, including for a child not yet assigned to its owned job.

Reuse the B0 BuildOnly toolchain receipt, /W4 /WX, exact clean Git HEAD/tree
before and after, SHA-pinned read-only Windows2022 workflow, curated artifacts
and SHA-256 manifests. Record actual source/tool identities, tokens, configuration,
process/file snapshots, rights, raw child output, genuine B0 observations and
cleanup. No binaries, dumps, profile contents, account database or credentials
are artifact payloads. Separate B0 and R7B1-a regression runs retain their own
source/run identities.

The outer success code is `PASS_R7B1B_STANDARD_USER_SERVICE_CUSTODY_ONLY`.
It requires actual execution, strict validation, complete cleanup and required
CI plus independent review. Even PASS leaves network isolation, admin resistance,
production install/update/pin provenance/rotation/recovery, actual Twins/tools,
native authorization/grants/witness/replay, DB/WAL/log protection and full T40
unproven. No older acceptance row is silently promoted.
