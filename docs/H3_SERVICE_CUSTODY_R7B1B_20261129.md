# H3 R7B1-b — standard-user service custody lab

Date: 2026-11-29, Asia/Bangkok. Verified clean Git baseline:
`97bff98d1857a0b7cc6b23d324e2c087764541d5`, tree
`e6c7919a2fac4921ddf587a4d07767c4d149b274`.

C06 characterization revision starts from the separately verified clean
candidate `dc5e0c0c5d42e30d0400fceb1ff912253df7ab06`, tree
`e6b4539f71541b609b1b2286352d9f9f6aa76c56`. Earlier candidate source and sealed
results retain their own identities. C06 does not revise an earlier manifest.

C07 query-only Authz revision starts from verified clean candidate
`4fdfed4c63d577d98ecbfd006a060caaa66bd4ba`, tree
`adfbcca4ac88435940b462ae15c00a6bf214d6a0`. The new method responds to a measured
token-access prerequisite failure in C06. It retains C06's exact source and
failed/incomplete results under their original identities.

C08 bounded observation revision starts from verified clean candidate
`6190dd646a222d8ee3584fc836f15cc03098fcfa`, tree
`af96ee03b0ab97771be178c2479451d668e906e4`. It observes the RPC call boundary
and existing profile-service events after C07 established an offline/actual
SCM disagreement. The sealed C06/C07 payload remains byte-identical.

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
Each after-exit diagnostic sequence has an eight-second execution budget:
at most two seconds for the native exact-LUID observer below, followed by the
remaining budget, capped at six seconds, for CIM. The CIM operation timeout is
three seconds. Observer timeout skips the remaining diagnostic sequence and
does not skip recovery. Each child retains the existing separate five-second
termination-confirmation grace after an execution timeout; eight seconds is
not an absolute wall-clock bound. The existing output-drain deadline is a
separate five seconds. Confirm every diagnostic child's exit before
helper removal.
Close every diagnostic registry handle before retrying deletion. Do not force
unload a hive or synthesize an UnloadUserProfile handle: its documented input
comes from an owned [LoadUserProfile operation](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-unloaduserprofile).
Diagnostics do not extend the cleanup budget or change the cleanup gate.

### C06: bounded characterization of the two unresolved failures

[Attempt05](https://github.com/bitmaster162/continuityos/actions/runs/46200185250)
observed an actual `OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT)`
failure with immediate error 5, before the nine service/SCM matrix rows. It
also observed error 32 from owned service-profile deletion, with that exact
profile still loaded after primary and recovery. Those failures remain
authoritative for their candidate/run. C06 adds observations to distinguish
possible causes; it does not add a policy repair or a new PASS definition.

Read the existing SCM security descriptor twice through separate handles
opened with `SC_MANAGER_CONNECT | READ_CONTROL`: before fixture setup and
immediately before the suspended processes probe is resumed. Request exactly
OWNER, GROUP and DACL. Preserve the actual self-relative bytes, bounded to
8192, as lossless hex chunks of at most 512 bytes with length, digest, phase
and API/close results. Record the actual owner, group and DACL properties;
do not require this existing OS object to have the fixture's owner or protected
DACL policy. `QueryServiceObjectSecurity` does not support mandatory-label
queries, so no label/SACL observation is claimed. Descriptor equality is an
observation, not proof of the cause of a later denial or a policy guarantee.
See [SCM descriptor query](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceobjectsecurity).

Against the second descriptor, call `AccessCheck` with CONNECT mask 1 and the
SCM generic mapping `{0x20014, 0x20022, 0x20009, 0xF003F}`. Duplicate the exact
held suspended probe process token as a query-only impersonation token; do not
create a different logon or install this token on a thread. Bind original and
duplicate SID, AuthenticationId, SessionId, group/privilege observations and
token kinds. A new duplicate TokenId is expected and is not required to match.
Record the API return separately from AccessStatus, GrantedAccess and used
privileges; undefined or unattempted outputs remain null. Close both token
handles before ResumeThread. No offline result replaces the original real SCM
call. See [AccessCheck](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-accesscheck)
and [SCM mapping](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Immediately before that unchanged child SCM call, read the calling thread's
token with `OpenThreadToken(TOKEN_QUERY, OpenAsSelf=TRUE)`. Only
`ERROR_NO_TOKEN` establishes absence of a thread token. Other errors leave the
effective thread-token state unknown; an available token is observed and
closed. Diagnostic failure still permits the original SCM attempt to run.
Offline ALLOW with real error 5 localizes a difference in the actual access
path but does not establish a particular RPC, label or impersonation cause.
A present thread token can be a complete diagnostic observation, but cannot
establish that the service/SCM rights were exercised by the measured ordinary
primary token. Full runtime PASS therefore separately requires confirmed
absence of a thread token at this call; characterization completion does not
satisfy that actor-admission condition.

After confirmed primary and recovery exit, the protected helper's new
`--observe-logon-session <expected-service-SID> <HH:LL>` mode queries exactly
the original service AuthenticationId from the parent-bound service token in
protected primary stdout. Require the nonce/configuration/SID binding and the
same actual service PID; reuse that original identity after recovery. Missing
bound identity is NOT_ATTEMPTED, never a guessed LUID or a fresh session lookup.
This mode opens no token/process, SCM, registry, profile or account handles and
does not enumerate sessions. It calls
[LsaGetLogonSessionData](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-lsagetlogonsessiondata),
records raw NTSTATUS and its Win32 mapping, checks structure size before
reading fields, matches the returned LUID and SID, and frees every returned
buffer before emitting the observation. No account names, domains, profile
paths or password-related timestamps from the structure are exported.

`PRESENT_MATCHED` requires a valid matching result and successful buffer
release. `SESSION_NOT_FOUND` requires raw `STATUS_NO_SUCH_LOGON_SESSION`
`0xC000005F`, mapped error 1312 and no returned buffer. Other errors, short
structures, unexpected NULL success, mismatched identity or release failures
remain explicit errors/unknowns. Neither conclusive state establishes profile
absence. A surviving original session may indicate surviving token references;
the query does not identify their holder. An absent original session with a
loaded profile does not exclude another session for that SID or a separate
profile-service state. See [LSA session lifetime](https://learn.microsoft.com/en-us/windows/win32/secauthn/lsa-logon-sessions)
and [NTSTATUS definitions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55).

SCM documents loading the profile during service startup; the considered
contract does not promise unload within this lab's budget after service exit.
That lifecycle assumption is unproven, not a reason to relax the cleanup gate.
See [service startup](https://learn.microsoft.com/en-us/windows/win32/services/starting-services-on-demand).

Validate the C06 observations even when primary exits unsuccessfully. Keep a
separate characterization result from the original runtime verdict; incomplete
diagnostics cannot be called complete. All 85 fixed matrix checks, controls,
full B0, after snapshots, cleanup budgets and complete cleanup remain required
for runtime PASS. No global SCM DACL, security policy, extra group/privilege,
fallback service identity, forced hive unload or guessed-path deletion is part
of this revision.

### C07: query-only Authz contrast after the measured C06 prerequisite failure

[C06 execution](https://github.com/bitmaster162/continuityos/actions/runs/46203357783)
compiled and ran. Its same-held-process `TOKEN_QUERY` observation succeeded,
but `OpenProcessToken(TOKEN_QUERY | TOKEN_DUPLICATE)` returned error 5 before
the offline `DuplicateTokenEx` or `AccessCheck` calls. Those two calls were
unattempted, not observed denials. The real child SCM call independently
returned error 5 with no calling-thread token. Both SCM descriptor snapshots
were identical, with ordinary allow ACEs granting CONNECT to enabled source
groups; static ACE matching is not a measured access-engine result.

C06 also observed exact `STATUS_NO_SUCH_LOGON_SESSION` for the original bound
service AuthenticationId after both primary and recovery exits. Subsequent
exact-SID profile queries in both sequences still reported Loaded=true, and
profile deletion failed with error 32. These were sequential observations, not
an atomic snapshot. They contradict the hypothesis that this original LSA
session remained alive at the query times; another session, the profile holder
and asynchronous profile-service behavior remain unobserved.

C07 adds a distinct `AUTHZ_QUERY_ONLY` observation against the same held
suspended process and the actual second SCM descriptor. Open its token with
exactly `TOKEN_QUERY`, observe source SID, AuthenticationId, SessionId and raw
groups/privileges, and retain actual held PID/creation binding. The
[Authz context-from-token API](https://learn.microsoft.com/en-us/windows/win32/api/authz/nf-authz-authzinitializecontextfromtoken)
documents this access requirement. No extra privilege, token-duplication right,
new logon, impersonation or child input file is introduced.

Create the Authz resource manager with only `AUTHZ_RM_FLAG_NO_AUDIT`, NULL
callbacks and no name. This applies only to the in-memory diagnostic resource
manager; no system audit policy is changed and no SeAuditPrivilege is enabled.
Create the client context from the exact source token with flags 0. Read back
the documented UserSid, GroupsSids, RestrictedSids and Privileges classes with
bounded buffer/count validation and explicit set comparisons. AuthenticationId
provenance remains the source TokenStatistics. The Authz AuthenticationId,
Source, All and ServerContext classes are reserved and must not be queried;
the resource-manager Identifier is not a logon identity. See
[resource manager parameters](https://learn.microsoft.com/en-us/windows/win32/api/authz/nf-authz-authzinitializeresourcemanager)
and [context information classes](https://learn.microsoft.com/en-us/windows/win32/api/authz/ne-authz-authz_context_information_class).

The supported diagnostic descriptor contains actual OWNER/GROUP/DACL and
ordinary allow/deny ACEs with concrete access masks. Unsupported callback,
object-dependent, conditional or generic-mask semantics leave this method
incomplete rather than being silently approximated. Preserve the original
descriptor bytes and SHA-256; do not edit the OS object or substitute a new
DACL. The source actor remains the measured unrestricted non-AppContainer
standard user.

Call `AuthzAccessCheck` with flags 0, desired CONNECT mask 1, no audit event,
principal-self substitution, object-type list, optional descriptors or cached
results. Allocate one-element reply arrays. A non-NULL cached-result output
would change the request to MAXIMUM_ALLOWED and is not allowed here. Record
API success/error independently from reply Error and GrantedAccessMask;
unattempted or failed API outputs remain null. For this exact request,
error 0 with granted mask 1 is an observed ALLOWED result, error 5 with granted
mask 0 is DENIED, and any other combination remains UNKNOWN. See
[AuthzAccessCheck](https://learn.microsoft.com/en-us/windows/win32/api/authz/nf-authz-authzaccesscheck)
and [reply semantics](https://learn.microsoft.com/en-us/windows/win32/api/authz/ns-authz-authz_access_reply).

The supplied descriptor does not contain an observed SACL or mandatory label.
With NO_AUDIT, SACL evaluation is NOT_REQUESTED/null; initialized storage zero
is not an observation. Free the context, resource manager and query token,
record each attempted release result, and finish before ResumeThread.

Characterization schema v2 names Authz as the active method and preserves the
legacy Win32 observer and its raw prerequisite failure separately. A successful
Authz measurement does not retroactively complete C06's unattempted
AccessCheck. The actual child SCM call, immediate thread observation and all
runtime gates remain in force. Full runtime admission still requires the
ordinary-actor no-thread-token condition, all 85 fixed checks, full B0, final
snapshots and complete cleanup. Authz ALLOWED with real SCM DENIED would record
a bounded disagreement between the offline engine and the real call; it would
not identify the actual server/RPC/mandatory-policy cause or repair the profile.

### C08: immediate RPC and profile-service observations

[C07 execution](https://github.com/bitmaster162/continuityos/actions/runs/46205179902)
completed the query-only Authz contrast: source and context identities matched,
and Authz granted CONNECT mask 1 against the measured SCM descriptor. The
unchanged ordinary child call still returned error 5 with no calling-thread
token. These are sequential observations; the actual server security context
and the cause of the difference remain unobserved. The controller's separate
TOKEN_DUPLICATE open failure concerns access to the token object and does not
by itself explain the child's SCM result.

C07 again observed the original bound service logon session absent and a later
exact-SID CIM result with Loaded=true and refCount=null, while DeleteProfileW
returned error 32. The inspected owned lifecycle closes service/child process,
thread, pipe and SCM handles before profile deletion. No owned LoadUserProfile
call or PROFILEINFO.hProfile exists in this harness. Adding an arbitrary
UnloadUserProfile call is not an established remedy: its documented argument
is the handle returned by LoadUserProfile. See
[UnloadUserProfile](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-unloaduserprofile).

C08 therefore adds observations at the two unobserved boundaries. It is not a
claim of remediation and does not replace the C07 Authz or actual-access
observations.

For SCM, inspect the current thread's existing RPC extended-error chain before
the single unchanged OpenSCManagerW call. End that enumeration before the call.
After a failed real call, save GetLastError immediately, then start the post
enumeration before logging or another Win32 operation can overwrite the
extended error information. Use a fixed cap of eight post records, preserve
actual start/count/next/end statuses and missing-record flags, and distinguish
empty, failed, truncated and complete observations. Read numeric fields and
parameter types without exporting computer names, strings, pointers or binary
contents. Copy scalar observations before ending the borrowed-data lifetime.
See [enumeration ordering](https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcerrorstartenumeration)
and [record parameters and ownership](https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcerrorgetnextrecord).

Do not clear the thread's RPC error information or enable its propagation.
Microsoft reserves explicit caller clearing for cases not used by this probe;
see [RpcErrorClearInformation](https://learn.microsoft.com/en-us/windows/win32/api/rpcasync/nf-rpcasync-rpcerrorclearinformation).
A nonempty or unobserved pre-chain prevents attributing a later chain solely to
this call. A confirmed empty pre-chain followed by a new post-chain only locates
that information within the API-call boundary; it does not establish the
underlying SCM, RPC or policy cause. An empty post-chain does not exclude RPC.
Preserve DetectionLocation as a raw number; historical Windows XP code tables
do not establish its meaning on the measured Windows2022 image.
Extended error data is best-effort and version-dependent, so no access decision,
cleanup action or primary success condition depends on its contents. See
[RPC extended-error reliability](https://learn.microsoft.com/en-us/windows/win32/rpc/reliability-of-extended-error-information).

For profiles, read only the existing Application and User Profile Service
Operational logs from immediately before the primary process-start call through
the observed recovery termination. These outer timestamps bound the run; they
do not claim the exact kernel process-creation or exit time.
Microsoft identifies these as the first diagnostics for profile load/unload
problems; see [profile event troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/troubleshoot-user-profiles-events).
Do not enable Diagnostic/ETW logging, alter a channel, or change a service or
policy. Limit each channel to 256 provider events plus a truncation sentinel,
each matched XML to 32768 UTF-8 bytes and total output to 524288 bytes. Use a
separate five-second event-observer execution budget with the existing separate
five-second termination and output-drain limits. Existing primary, recovery,
cleanup and LSA/CIM budgets are unchanged.

Bind retained raw XML through exact structured event-data equality to the
measured owned service SID or unique service account. Preserve channel, provider,
record ID, UTC and activity metadata, and count unbound rows separately. A
System/Execution process ID identifies the event emitter; it is not evidence of
a profile holder. Do not infer identity from substring matching or export
unrelated event bodies. Missing or disabled channels, empty results, unbound
rows, query/parse failures, caps and timeout remain distinct. Completeness is
limited to the selected provider, channels, time window and binding rule.
Events written after the read cutoff remain unobserved. An empty owned selection
does not prove that no unload attempt occurred.

Validate these observations separately even when the primary run fails. New
observers must terminate and preserve evidence ownership; their success cannot
convert a failed primary/recovery result into PASS. Full ordinary-actor
admission, all 85 fixed denials, positive controls, complete B0, final stability
snapshots and full owned cleanup remain required. Neither a profile event nor
an RPC record changes C0, full R7B1, T11/T12 or T40 production acceptance.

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

## C09: preserve literal ProfSvc JSON timestamps

C08 source `cab486ef613772692f467417468023ca855fe6b3`, run `46209300602`,
retained canonical timestamp strings in the event worker's original stdout.
The worker exited successfully and retained one exact-owned-SID XML event,
but the parent observation failed with `ProfSvc observation time is not
canonical UTC.` Its recorded `INVALID_OR_FAILED` / `schema_valid=false`
status remains historical evidence and is not rewritten.

The parent used `ConvertFrom-Json -AsHashtable` before a validator that
requires literal strings. PowerShell's default timestamp conversion produces
`DateTime` values; this source-backed reconstruction explains the mismatch,
although C08 did not record the intermediate CLR types. See Microsoft's
[ConvertFrom-Json contract](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/convertfrom-json?view=powershell-7.5).
The `DateKind` parameter starts at PowerShell 7.5; C09 keeps the existing
PowerShell 7.2 minimum.

C09 preserves the four root timestamps and every retained event's
`time_created_utc` directly from the existing `JsonDocument` before disposal.
Require JSON String values and matching array shapes, then copy the decoded
literal values with `GetString`; do not reconstruct timestamps from converted
`DateTime` objects. The existing duplicate-key rejection, UTC syntax,
identity/window, chronology, raw XML, digest and counter checks remain in force.
[JsonElement.GetString](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonelement.getstring?view=net-6.0)
does not stringify non-string JSON values.

This is a parent parser repair. The event worker, native probe/controller,
workflow, identities, access policy, budgets, cleanup and full admission
expression remain unchanged. A new exact-source Windows run must validate
the repaired path; a valid observation cannot promote failed SCM access or
incomplete profile cleanup. The C08 retained event and empty RPC error chains
do not establish either failure's cause or a profile holder.
