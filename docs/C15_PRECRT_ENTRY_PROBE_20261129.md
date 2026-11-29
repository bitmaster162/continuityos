# C15: bounded pre-CRT custom-entry observation

Specification: RC. Implementation before Windows characterization: candidate.
Runtime admission: HOLD. Production execution: false. L37: PARKED.

## Baseline and question

Baseline is C14 commit `cd2fcb487ddef1cc83dc86f72880ae1431181979`,
tree `072d51a3cb5c22db889d9386c82e23b2eb266079`, draft PR #229.
C14 observed two source-bound workers through their original process handles.
Both exited `0xC0000142`; neither emitted the reserved early-`wmain` marker.
C14 did not identify a module or a root cause.

C15 asks a narrower question: can the same constrained worker image family reach a
custom PE entrypoint that bypasses CRT startup and `wmain`? The result separates
transfer to a custom entrypoint from the later CRT/`wmain` path. It does not by
itself distinguish every loader phase, DLL initializer, mitigation or policy.

## Exact source-changing experiment

The native source defines `h3_precrt_entry`, a no-return function that calls only
`ExitProcess(0x0000c142)`. The controller image remains linked normally. A second
companion image is linked from the exact same object file through the MSVC `cl.exe`
link driver, preserving its standard-library defaults, with:

`/SUBSYSTEM:CONSOLE /ENTRY:h3_precrt_entry /OPT:NOREF`

The companion retains `/MACHINE:X64`, the `/MT`-compiled source object,
`/OPT:NOREF` to retain function-level COMDATs from that included object, the
Advapi32/Bcrypt/Userenv/Ole32/delayimp links, and the existing USERENV/OLE32 delay
loads. Because this is a link-only invocation, it explicitly supplies the static
CRT closure `libcmt/libvcruntime/libucrt/oldnames` and `kernel32` rather than
assuming compiler-driver defaults. The normal and companion imported-DLL name sets must match before native
execution. Raw import, header and object-symbol captures are retained. Matching
DLL names do not prove identical function imports or successful DLL initialization.

The custom entrypoint does not parse arguments, initialize the CRT, invoke
`wmain`, use standard I/O, allocate memory or access owner data. The controller
passes an inert `--precrt-marker` command line only to preserve explicit launch
content; the companion ignores it.

Marker `0x0000c142` (49474) is distinct from C14's `0x0000c141`, STILL_ACTIVE,
KILL_EXIT and controller emergency exits. Each actor has a sequential 6000 ms
wait, bounded by the inherited active and hard controller deadlines.

## Containment and evidence

The controller preserves the C14 boundary: disposable GitHub-hosted Windows2022
x64, first attempt, fresh runner-temporary paths, restricted primary token,
AppContainer with zero capabilities, Low IL, child-process restriction, separate
jobs, suspended launch, no inherited handles and original-handle observation.

The companion image must be an ordinary file in the controller build directory.
Its bytes are copied into the isolated launch directory and verified before
resume. Both A and B are measured while suspended. Both original process handles
are observed even if A exits immediately. Evidence for both actors is written
before emergency cleanup. Cleanup must remove profiles, fixture storage and jobs
and close process, thread and job handles.

A positive actor result requires identity-bound process times, successful exit
queries, WAIT_OBJECT_0 and exact exit 49474 before host termination. Timeout or
another exit is `PRECRT_ENTRY_NOT_OBSERVED`; query or identity failures are
incomplete. A complete negative pair is a valid experiment result.

## Interpretation ceiling

If the custom marker is observed, Windows transferred control to the custom PE
entrypoint for that exact companion image under the declared launch conditions.
This supports the inference that loader processing necessary to invoke that
entrypoint completed, while C14's later normal CRT/`wmain` path did not produce
its marker. It does not prove which CRT operation failed.

If the marker is absent and the exact image exits `0xC0000142`, transfer to the
custom entrypoint was not observed. The boundary is then before or at custom
entrypoint invocation for that image. The result still does not name a failing
DLL, initializer, loader component or policy check; `root_cause=UNKNOWN` remains.

The experiment never promotes C12 lifecycle, production admission, service
activation, owner database access or schedule changes. Application-event
collection is intentionally not repeated. No unchanged-source rerun is allowed
merely to seek a different outcome.

## Verification before publication

- Closed-schema synthetic tests cover both markers, mixed results, unrelated
  exits, timeouts, PID/creation/image substitution, query failure, premature
  cleanup, false marker counts, malformed JSON and authority promotion.
- PowerShell syntax, exact source inventory and secret scan must pass.
- The object symbol capture must include `h3_precrt_entry`.
- The companion header capture must contain a nonzero entry point.
- Controller and companion imported-DLL name sets must match.
- One source-bound Windows run must retain either positive or negative result,
  package hashes and cleanup receipts without an unchanged-source rerun.

## Primary API references

- Microsoft PE entry point linker option: `/ENTRY`
- Microsoft `ExitProcess`
- Microsoft `CreateProcessAsUserW`
- Microsoft `WaitForSingleObject`
- Microsoft `GetExitCodeProcess`

These APIs define mechanics only. They do not establish the cause of the C14 or
C15 process exits.
