# C14: bounded early-entry observation

Specification: RC. Implementation at work-order freeze: Unimplemented.

## Frozen work order

Baseline: C13 `79c9ec73ee26a04b35c9a78259599a94cb176741`, tree
`84b7e21240a74246319a934a0e124a9e8fd89da4`, draft PR #228.
Robert's continuation mandate and earlier approval authorize isolated source
work, a draft PR and the bounded disposable CI experiment. They do not supply
test results or production acceptance. L37 remains PARKED.

Question: does either member of one new controlled A/B pair emit the reserved
early-wmain exit marker? This is an observation of the newly instrumented image.
It does not establish where the C12/C13 image failed.

Before implementation, adopt marker `0x0000c141` (49473) and a per-actor
sequential wait budget of 6000 milliseconds, bounded further by the inherited
45000 ms active and 55000 ms hard controller limits. These are provisional
experiment parameters, not product guarantees. The marker differs from
STILL_ACTIVE (259), the existing worker/argument exits, KILL_EXIT (49440), and
emergency/watchdog exits 94/95/96. Both original handles are observed even if A
has already failed; A's failure must not short-circuit B's wait.

## Change and execution boundary

- Add `--entry-marker` dispatch before `worker()` in the same `wmain`; return
  the marker through the normal CRT. Keep /MT, /O2, /W4, /WX, normal entry point,
  linked libraries and USERENV/OLE32 delay imports.
- Add `--entry-lab` controller mode with the one case `entry`. The new runner
  mode is `EntryProbe`; the existing Lifecycle mode retains its C12 contract.
  This branch's workflow explicitly selects EntryProbe and executes one pair.
- Keep fixture creation, copied image, environment, CreateProcessAsUser flags,
  no handle inheritance, restricted primary token, AppContainer with zero
  capabilities, Low IL, child restriction, separate Jobs, suspended token and
  image checks, and cleanup. No service, registry, WER, ACL policy, startup,
  owner memory/database, schedule, merge or production change is authorized here.
- Record both observations before any normal/emergency termination or cleanup.
  Use the original handles returned by process creation; never reopen by PID.
  A distinct cleanup-boundary event separates evidence from containment.
- Reuse the existing bounded byte capture and native build recipe. Bind exact
  source, image digest, command, process exit, raw output bytes and provider run.
  Retain UNKNOWN/UNVERIFIED for anything not established by those observations.

## Interpretation and completion

For each actor, positive evidence requires WAIT_OBJECT_0, successful exit/time
queries, creation identity equal to its suspended observation, original PID and
image binding, and exit 49473 observed before host termination. Every other exit
or timeout is ENTRY_NOT_OBSERVED with root cause UNKNOWN. Query/binding failures
make evidence incomplete or invalid. A return from wmain also goes through CRT
teardown, so absence of the marker does not prove absence of entry.

Evidence completeness, marker presence and cleanup are independent fields.
A complete negative observation may finish the experiment with zero markers;
it must never become C12 TRACE_COMPLETE, lifecycle PASS or runtime admission.
All outputs preserve runtime_admission=HOLD, production_can_execute=false.
Offline validation does not authenticate input bytes or constitute a new run.

Before publishing, check malformed/duplicate events, changed bindings, wrong
exit codes, timeout races, query failures, early-A/late-B observations, premature
cleanup, partial capture, false summaries and authority promotion. Execute one
first-attempt Windows2022/x64 GitHub-hosted run only after source review. A new
runtime experiment after that result requires a changed question/work order.

Compensatable effects: branch/PR commits and CI records. Containment: disposable
runner, original process handles, inherited watchdog and cleanup, no owner
machine execution. Technical verifier is a separate reviewing agent; Robert is
the acceptance owner. The bounded pass condition is coherent, source-bound
observations of both actors with verified cleanup; marker count may be zero.

## Primary references

- Microsoft GetExitCodeProcess: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getexitcodeprocess
- Microsoft WaitForSingleObject: https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject
- Microsoft process termination: https://learn.microsoft.com/en-us/windows/win32/procthread/terminating-a-process

These references define API semantics. They do not identify the cause of the
observed C13 exits. The limits and marker above are explicit experiment choices.

## Implementation clarifications before execution

The document was renamed from `H3_ENTRY_PROBE_C14_20261129.md` to this path
without changing the frozen work-order payload, to avoid broad `docs/H3*`
triggers launching unrelated native experiments. Ordinary product/review CI is
separate from the single C14 pair and may run for this source change.

The native C12 path remains in source. C13's actor preparation intentionally
recognizes only its previously reviewed native-byte profiles. Lifecycle mode
therefore checks that allowlist before compilation or native execution and
rejects this unqualified C14 image. EntryProbe explicitly skips Application
event collection; no C13 requalification or additional three-pair run is claimed.

Mode selection is case-insensitive consistently with PowerShell ValidateSet;
`entryprobe` and `EntryProbe` select the same one-pair experiment.
