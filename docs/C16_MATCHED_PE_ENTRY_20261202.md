# C16 — matched PE entry observation, work order

Status: Draft, offline prerequisite only. Baseline C15 552526b04cf253d8e862e6d67765be6fc8127e94; C15 run 46917799751, artifact 15625615786. C15 both actors returned 0xC0000142, marker absent. Separately linked images differed in length; equal DLL-name sets do not prove equivalent imports, code, TLS, or startup.

## Experimental contract

- Disposable hosted Windows x64 only. One normally linked, unsigned console PE32+ image with retained h3_precrt_entry, exact source/object/link command, linker map and image digest. No production file patching or signature/checksum removal. Preserve original entry RVA. Independently bind custom entry RVA to exactly one linker-map symbol in file-backed RX code and verify linked disassembly; map/source custody must be verified, not inferred from a name.
- Derive companion from the single image by changing only AddressOfEntryPoint (four-byte field; possibly fewer than four changed bytes). Verify equal length and every other byte. Reject signed/checksummed/unsupported PE rather than weakening the gate. No separate linking as substitute.
- Positive controls: ordinary disposable launches of normal image in diagnostic wmain marker mode and companion in custom entry mode. Expected exact exit markers 0xC141 and 0xC142; require original-handle identity, bounded capture, termination and no extra output. If either fails, stop before AppContainer characterization.
- Compare normal and companion under identical inherited AppContainer/job/storage/token policy in two bounded, independently cleaned A/B pairs; no weakening of isolation or owner environment. Retain both outcomes before cleanup. Preserve launch-order and image/path differences as potential confounders. No unchanged-source rerun to seek a different answer.
- Only marker observation establishes diagnostic branch reachability. A different exit/timeout is negative marker observation, not proof of a particular loader component, CRT exclusion, or a general OS behavior. A positive ordinary control with absent contained markers supports a scoped launch-context difference.
- New run/case schemas and evidence must distinguish image equivalence, symbol provenance, control results, contained actor results, cleanup and admission. Hash all retained bytes and bind exact source, run/attempt and actor. Source-only tests must remain mandatory in checkout and not fail in the isolated wheel suite.
- Current implementation slice is pure offline pair construction/verification and synthetic malformed-image tests. No native invocation, map binding, harness integration, workflow change, or C16 CI in this slice.

Runtime HOLD, production_can_execute=false, root_cause=UNKNOWN, L37 PARKED, other inherited gates unchanged. No merge, release, client attachment or owner-system changes.

## C16 offline provenance slice

The map parser checks one exact MSVC symbol/object row, preferred image base, section coordinates, normal entry and custom VA against supplied hashes. Its positive-control validator checks two closed, ordered receipts bound to distinct image hashes, source, run and attempt, original-handle identities, exact exit markers and empty complete streams. Both functions are offline only; caller-supplied hashes and receipt assertions do not establish origin authenticity or prove execution. No live linker map, disassembly, original-handle capture implementation or native positive control has been validated yet. Unsupported map syntax fails closed. The C15 workflow is unchanged.
