# Isolated virtual-service profile lifecycle — C10

Date: 2026-11-29, Asia/Bangkok.

Specification: **Draft**. Implementation: source candidate; execution remains
**UNVERIFIED** until exact-commit Windows receipts exist. This diagnostic cannot
admit full R7B1, C0, T11, T12 or T40. L37 remains PARKED.

## Decision and verified baseline

This separate diagnostic branch starts from master
97bff98d1857a0b7cc6b23d324e2c087764541d5, tree
e6c7919a2fac4921ddf587a4d07767c4d149b274. Local and GitHub reference readbacks
verified the baseline before material edits. Four new source paths are added;
existing baseline paths are unchanged.

The existing service-custody experiment remains at C09
03671ccd4ee2908a20246426b1ce14987fb669f7 in draft PR224. Its actual SCM CONNECT
error5, incomplete76/85 denial matrix and failed profile cleanup are not
repaired or promoted by this comparison. The original85 denials, positives,
B0, wrong-pin, token observations and complete cleanup requirements remain.
This diagnostic does not execute that functional contract.

The owner authorized continued implementation and verification. Effects are
limited to a new draft branch/PR and one disposable GitHub-hosted Windows2022
candidate. Repository/CI effects are compensatable; owned lab objects require
cleanup evidence. VM disposal is containment, not cleanup success.

## One question and limits

Can a minimal service under the same virtual-account model leave its profile
present and make DeleteProfile return ERROR_SHARING_VIOLATION32 after the
service process has exited and retained handles are closed, within the
original cleanup budget?

Omitted components are B0 broker/verifier, ordinary-user logons and probes,
Authz, RPC EEI, CIM and profile-event workers. A dormant ordinary local account
remains solely to preserve the original service-object DACL. It is never
logged on and launches no process.

A matching failure shows that the omitted pipeline as a group is not necessary
for this failure phenotype in the isolated configuration. It does not prove
the same internal cause as C09, identify a holder, demonstrate permanent
retention or establish universal Windows behavior. Success leaves omitted
behavior, timing and measured configuration differences as candidates; it
does not identify one culprit.

The early SCM alternative was deferred: the existing artifacts probe occurs
after service creation/configuration and before service start. An added call
there would only partition pre-start versus later phase/logon state, not test
whether creating the service is necessary for the SCM failure.

## Source-backed lifecycle boundary

Microsoft documents that SCM loads a service account's profile. DeleteService
describes removal of the service database entry after the service stops and
its open handles close. The reviewed contract provides no bounded
profile-unload guarantee.

- [Service user accounts](https://learn.microsoft.com/en-us/windows/win32/services/service-user-accounts)
- [DeleteService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice)
- [DeleteProfileW](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-deleteprofilew)

UnloadUserProfile requires the profile handle supplied by LoadUserProfile.
This experiment did not acquire that ownership handle and does not fabricate
one by opening a registry key. It never calls LoadUserProfile,
UnloadUserProfile, RegUnLoadKey, force-unload or guessed directory deletion.

- [LoadUserProfileW](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-loaduserprofilew)
- [UnloadUserProfile](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-unloaduserprofile)

Absence of a guarantee in these reviewed contracts does not prove that
Windows never unloads a stopped service's profile.

## Preserved identity and configuration

Names are fresh and nonce-bound; collisions fail. The service uses
NT SERVICE plus its unique name, NULL password, SERVICE_WIN32_OWN_PROCESS,
SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_SID_TYPE_UNRESTRICTED,
required privileges containing only SeChangeNotifyPrivilege and zero recovery
actions. Configuration is read back.

The dormant account has a random in-memory password that never crosses the
runner interface or enters a ledger, argument, environment, log or artifact.
Its nonce comment and SID bind cleanup. It belongs to Builtin Users and is
never used for logon. Removing this SAM account does not claim removal of
the NT SERVICE SID namespace.

The protected service descriptor retains three allow ACEs: SYSTEM/controller
SERVICE_ALL_ACCESS; dormant SID SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS and
READ_CONTROL. Owner is the controller. No alternate identity, added privilege,
global SCM descriptor change or policy modification is allowed.

- [CreateServiceW virtual accounts](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)
- [Required service privileges](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow)
- [Service SID types](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)

## Minimal service and protected recovery

Service mode registers a control handler, reports status, waits for a bounded
stop event and exits. It opens no ledger/profile/payload file, starts no
children and emits no service file. The controller binds the actual SCM PID
to an original process handle, creation time, exact image and measured token.
A reported PID alone does not authorize a target.

A fresh directory under actual64-bit Program Files is named
ContinuityOS_H3_ProfileIsolation_ followed by the nonce. It contains only
profile-isolation.exe and ownership.bin. Initial owner is the elevated
non-System controller; protected ACEs give SYSTEM/controller full access.
After SID lookup the native controller adds only read/execute for the exact
service/dormant SIDs to directory/executable. The ledger retains only the
two full-control ACEs.

The runner verifies explicit masks, object type, reparse-free ancestry,
single-link identity, source hash and allowed entries. The executable is
copied and checked before privileged execution; runner-temp build output is
never directly used as service/recovery image.

The fixed-size, versioned ledger contains ownership/configuration identity
and no password. Two slots preserve a prior complete record after a torn
update. Checksums establish byte integrity, not independent provenance.
Recovery additionally verifies nonce, source revision, controller, image and
owned service/account configuration before acting.

Primary cleanup confirms the original service process handle is signaled.
Recovery either observes that exact PID/creation handle signaled or records
the original PID absent or reused; those latter methods are exit inferences,
not observations on the original handle. Cleanup closes retained
token/process/SCM/registry handles before DeleteProfile. Relevant close
failures stay visible and prevent a conclusive result. Exact HKU/ProfileList
snapshots close keys before deletion attempts. Their presence is registry
evidence, not CIM Loaded. The service authentication LUID is captured at
binding; an unqueried later state remains UNOBSERVED.

## Bounds and capture

Original fixture bounds remain: native active120s, service90s, cleanup25s,
outer primary150s, recovery30s, build120s. Termination and output drain have
separate5s allowances. The10-minute workflow limit adds CI containment.
These are experiment cost/containment limits, not universal Windows thresholds
or performance claims. The cleanup value governs the native retry/wait
deadline; synchronous Windows calls and subsequent account/receipt work can
extend measured elapsed time. Outer process deadlines provide containment.
Only first/last deletion errors and attempt count are retained, so the evidence
does not claim that every intermediate attempt returned the terminal error.

Native commands use argument arrays without a shell. Concurrent stdout/stderr
capture enforces a shared1MiB retained-byte cap. Overflow terminates that
child process tree and invalidates capture. Raw bytes and SHA-256 are retained
separately from UTF-8 interpretation. Three benign controller-side fixtures
check exact bytes/exit, overflow termination and timeout termination before
any account/service is created.

Killing a controller process tree does not establish SCM service exit. Native
lifecycle, original-handle observation and bounded owned recovery establish
that separately. No timeout inflation or identical retry is authorized.
A later candidate requires a concrete defect and recorded correction or a
new discriminating work order.

## Outcome interpretation

| Outcome | Required evidence | Decision ceiling |
|---|---|---|
| PROFILE_CLEANUP_REPRODUCED | Exact source/config/token/ownership; profile created; wrapper exited; handles closed; primary/recovery terminal32; exact hive/list persist; service and dormant SAM account absent | STOP_OR_REDESIGN this ephemeral route on this runner within these budgets |
| PROFILE_CLEANUP_DELAYED | Valid primary32; recovery confirms exact profile absence and owned cleanup, with deletion attempted or profile already absent | Retain primary failure; delay or primary lifetime remains a candidate |
| PROFILE_CLEANUP_SUCCEEDED | Primary confirms exact profile absence and owned cleanup, with deletion attempted or profile already absent; recovery confirms final state | Investigate omitted behavior/timing; no functional R7B1 admission |
| INVALID_OR_INCOMPLETE | Missing binding, profile never created, setup failure, timeout, unknown termination, observer error or inconsistent evidence | No causal inference; retain failure and missing proof |

Cleanup failure keeps a nonzero native/runner exit even when characterization
is valid. Delayed cleanup is not primary-run PASS. Characterization validity
and cleanup success are separate fields.

Conclusive comparison requires exact identity-event counts and exact profile
role/stage multisets for both phases. Additional binding, privilege, account,
configuration or profile-state observations cannot be silently ignored.

The workflow checks out exact head without persisted credentials, scans the
complete Git index and uploads an explicit receipt allowlist with manifest.
Recovery requires confirmed controller termination. Helper removal additionally
requires exact owned service/process/account closure; it cannot promote a
remaining profile to successful cleanup.

Original PR224 and sealed C08/C09 evidence remain unchanged. Independent source
review precedes one Windows candidate; independent raw-evidence review precedes
the final decision.
