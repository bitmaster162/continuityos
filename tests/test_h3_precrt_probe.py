"""Synthetic C15 pre-CRT contract/adversarial fixtures, not Windows execution evidence."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from continuityos.h3 import precrt_probe as probe

SOURCE, CONTROLLER, IMAGE = "4" * 40, "7" * 64, "8" * 64
CONTEXT = dict(expected_source=SOURCE, expected_controller=CONTROLLER, expected_image=IMAGE)


def sha(value: str | bytes) -> str:
    return hashlib.sha256(value.encode("ascii") if isinstance(value, str) else value).hexdigest()


def encode(rows, newline=b"\n"):
    return newline.join(json.dumps(row, separators=(",", ":"), allow_nan=False).encode() for row in rows) + newline


def renumber(rows):
    for index, row in enumerate(rows, 1):
        row["seq"] = index


def find(rows, event, task=None):
    return next(row for row in rows if row["event"] == event and (task is None or row.get("task") == task))


def build_trace(exits=(49474, 49474), waits=(0, 0)):
    """All identities are invented. Actual C15 outputs must be read independently."""
    rows, nonce = [], "ab" * 16
    pids = {"A": 2101, "B": 2102}
    creations = {"A": "01dd000000002101", "B": "01dd000000002102"}
    sids = {"A": "S-1-15-2-11-12-13-14-15-16-17", "B": "S-1-15-2-21-22-23-24-25-26-27"}

    def emit(event, **values):
        rows.append(dict(event=event, seq=len(rows) + 1, **values))

    emit("start", schema="continuityos.h3.precrt-probe-native/v1", case="precrt", nonce=nonce,
         source_sha=SOURCE, image_sha256=IMAGE, host_pid=1001, host_user_sha256=sha("host"),
         host_integrity_rid=12288, host_elevated=True, scope="TASK_ONLY", runtime_admission="HOLD",
         production_can_execute=False, controller_image_sha256=CONTROLLER, marker_exit_code=49474,
         wait_budget_ms=6000, probe_stage="custom_pe_entry", crt_bypassed=True,
         link_entrypoint="h3_precrt_entry")
    for task in ("A", "B"):
        emit("profile", task=task, profile_name=f"H3TaskC12.{nonce}.{task}", package_sid=sids[task],
             folder_sha256=sha("profile" + task), created=True, folder_present=True)
    for task, suffix in (("A", "a"), ("B", "b")):
        emit("storage", task=task, phase="before_probes", path_sha256=sha("storage" + task),
             file_id="00000001000000000000000" + suffix, security_sha256=sha("security" + task),
             content_sha256=sha(task * 32), bytes=32, links=1, owner_valid=True, dacl_valid=True,
             integrity_rid=4096, reparse=False)
    for task in ("A", "B"):
        emit("process", task=task, phase="initial", pid=pids[task], creation_filetime=creations[task],
             image_sha256=IMAGE, user_sid_sha256=sha("host"), package_sid=sids[task], primary=True,
             appcontainer=True, capabilities=0, integrity_rid=4096, elevated=False, debug_enabled=False,
             own_job_query_ok=True, peer_job_query_ok=True, in_own_job=True, in_peer_job=False,
             child_creation_restricted=True, wait_result=258, suspended=True)
    for task, exit_code, wait in zip(("A", "B"), exits, waits):
        emit("precrt_observation", task=task, pid=pids[task], image_sha256=IMAGE,
             wait_budget_ms=6000, effective_wait_ms=6000, wait_result=wait, wait_error_valid=False,
             wait_error=0, exit_query_ok=True, exit_code=exit_code, exit_code_hex=f"{exit_code:08x}",
             exit_query_error=0, creation_bound=True, bound_creation_filetime=creations[task],
             times_query_ok=True, observed_creation_filetime=creations[task], creation_matches=True,
             times_query_error=0, pre_termination=True, marker_observed=wait == 0 and exit_code == 49474,
             observation_elapsed_ms=6010 if wait == 258 else 12)
    emit("precrt_cleanup_boundary", observations_recorded=2, host_termination_may_follow=True)
    for task in ("A", "B"):
        emit("cleanup", task=task, profile_created=True, delete_hresult=0, profile_absent=True,
             profile_query_error=2, storage_absent=True, control_absent=True, reports_absent=True,
             fixture_remove_ok=True, job_empty=True, process_handle_closed=True, thread_handle_closed=True,
             job_handle_closed=True)
    emit("finish", case="precrt", status="C15_PRECRT_PROBE_COMPLETE", initial_probes=0, peer_probes=0,
         cleanup_complete=True, root_absent=True, root_query_error=3, elapsed_ms=15000,
         scope="TASK_ONLY", runtime_admission="HOLD", production_can_execute=False,
         precrt_observations=2, marker_count=sum(w == 0 and x == 49474 for x, w in zip(exits, waits)))
    return rows


class PreCrtProbeTests(unittest.TestCase):
    def check(self, rows):
        return probe.validate_trace(encode(rows), **CONTEXT)

    def ceiling(self, result):
        self.assertEqual(result["runtime_admission"], "HOLD")
        self.assertIs(result["production_can_execute"], False)
        self.assertIs(result["native_execution_performed"], False)
        self.assertEqual(result["root_cause"], "UNKNOWN")
        self.assertEqual(result["artifact_authenticity"], "UNVERIFIED")
        self.assertEqual(result["execution_provenance"], "UNVERIFIED")
        self.assertEqual(result["c12_lifecycle"], "NOT_EVALUATED")
        self.assertEqual(result["l37"], "PARKED")
        self.assertEqual(result["replay_protection"], "NOT_IMPLEMENTED")
        self.assertEqual(result["probe_stage"], "CUSTOM_PE_ENTRY")
        self.assertEqual(result["custom_entrypoint"], "h3_precrt_entry")
        self.assertIs(result["crt_startup_bypassed"], True)
        self.assertEqual(result["c14_entry_result"], "ENTRY_NOT_OBSERVED_BOTH")

    def reject(self, rows, error=None, status=None):
        result = self.check(rows)
        self.assertNotEqual(result["status"], "OBSERVATION_COMPLETE", result)
        if error:
            self.assertEqual(result["error"], error)
        if status:
            self.assertEqual(result["status"], status)
        self.assertEqual(result["marker_count"], 0)
        self.ceiling(result)
        return result

    def test_complete_pair_and_mixed_positive_have_exact_counts(self):
        for exits, count in (((49474, 49474), 2), ((0xC0000142, 49474), 1), ((49474, 94), 1)):
            with self.subTest(exits=exits):
                result = self.check(build_trace(exits))
                self.assertEqual(result["status"], "OBSERVATION_COMPLETE", result)
                self.assertEqual(result["actor_count"], 2)
                self.assertEqual(result["marker_count"], count)
                self.assertTrue(result["cleanup_complete"])
                self.assertEqual(result["observed_records"], 13)
                self.ceiling(result)

    def test_unrelated_exit_values_are_complete_negative_without_cause_inference(self):
        for code in (0, 30, 91, 94, 95, 96, 259, 1223, 49440, 0xC0000142):
            with self.subTest(code=code):
                result = self.check(build_trace((code, code)))
                self.assertEqual(result["status"], "OBSERVATION_COMPLETE", result)
                self.assertEqual(result["marker_count"], 0)
                self.assertEqual([row["observation"] for row in result["observations"]],
                                 ["PRECRT_ENTRY_NOT_OBSERVED", "PRECRT_ENTRY_NOT_OBSERVED"])
                self.ceiling(result)

    def test_early_a_failure_does_not_erase_late_b_or_timeout_observation(self):
        result = self.check(build_trace((0xC0000142, 259), (0, 258)))
        self.assertEqual(result["status"], "OBSERVATION_COMPLETE", result)
        self.assertEqual(result["actor_count"], 2)
        self.assertEqual(result["observations"][1]["wait_result"], 258)

    def test_timeout_followed_by_marker_exit_is_complete_negative(self):
        result = self.check(build_trace((49474, 49474), (258, 258)))
        self.assertEqual(result["status"], "OBSERVATION_COMPLETE", result)
        self.assertEqual(result["marker_count"], 0)

    def test_timeout_cannot_claim_positive_even_with_marker_exit(self):
        rows = build_trace((49474, 49474), (258, 0))
        find(rows, "precrt_observation", "A")["marker_observed"] = True
        find(rows, "finish")["marker_count"] = 2
        self.reject(rows, "MARKER_CLAIM", "INVALID")

    def test_marker_flag_cannot_hide_or_invent_exact_exit(self):
        for exit_code, flag in ((49474, False), (49440, True), (0, True), (0xC0000142, True)):
            rows = build_trace((exit_code, 0))
            find(rows, "precrt_observation", "A")["marker_observed"] = flag
            self.reject(rows, "MARKER_CLAIM", "INVALID")

    def test_observation_bindings_cannot_change_pid_image_or_bound_creation(self):
        for field, value in (("pid", 2102), ("image_sha256", "9" * 64),
                             ("bound_creation_filetime", "01dd000000009999")):
            rows = build_trace()
            find(rows, "precrt_observation", "A")[field] = value
            self.reject(rows, "OBSERVATION_BINDING", "INVALID")

    def test_creation_match_is_recomputed_and_missing_identity_never_positive(self):
        rows = build_trace()
        find(rows, "precrt_observation", "A")["observed_creation_filetime"] = "01dd000000009999"
        self.reject(rows, "CREATION_MATCH_CLAIM", "INVALID")
        find(rows, "precrt_observation", "A").update(creation_matches=False, marker_observed=False)
        self.reject(rows, "OBSERVATION_INCOMPLETE", "INCOMPLETE")

    def test_query_failures_and_exhausted_active_budget_remain_incomplete(self):
        for update in (dict(exit_query_ok=False, exit_query_error=5, marker_observed=False),
                       dict(times_query_ok=False, times_query_error=5, creation_matches=False, marker_observed=False),
                       dict(effective_wait_ms=0, marker_observed=False),
                       dict(creation_bound=False, creation_matches=False, marker_observed=False),
                       dict(wait_result=0xFFFFFFFF, wait_error_valid=True, wait_error=6, marker_observed=False)):
            with self.subTest(update=update):
                rows = build_trace()
                find(rows, "precrt_observation", "A").update(update)
                self.reject(rows, "OBSERVATION_INCOMPLETE", "INCOMPLETE")

    def test_successful_queries_cannot_have_error_or_inconsistent_exit_representation(self):
        for update, error in ((dict(wait_error_valid=True), "WAIT_ERROR_BINDING"),
                              (dict(wait_error=5), "WAIT_ERROR_BINDING"),
                              (dict(exit_query_error=5), "QUERY_ERROR_BINDING"),
                              (dict(times_query_error=5), "QUERY_ERROR_BINDING"),
                              (dict(exit_code_hex="0000c120"), "EXIT_REPRESENTATION")):
            rows = build_trace()
            find(rows, "precrt_observation", "A").update(update)
            self.reject(rows, error, "INVALID")

    def test_frozen_experiment_parameters_cannot_be_replaced_with_still_active(self):
        for field, value in (("marker_exit_code", 259), ("marker_exit_code", 49440), ("wait_budget_ms", 5999)):
            rows = build_trace(); rows[0][field] = value
            self.reject(rows, "EXPERIMENT_PARAMETERS", "INVALID")
        for field, value in (("wait_budget_ms", 6001), ("effective_wait_ms", 6001)):
            rows = build_trace(); find(rows, "precrt_observation", "B")[field] = value
            self.reject(rows, "WAIT_BUDGET", "INVALID")

    def test_wait_budget_is_not_an_invented_scheduler_overhead_threshold(self):
        rows = build_trace()
        find(rows, "precrt_observation", "A")["observation_elapsed_ms"] = 7000
        self.assertEqual(self.check(rows)["status"], "OBSERVATION_COMPLETE")
        find(rows, "finish")["elapsed_ms"] = 55000
        self.reject(rows, "HARD_BUDGET_EXCEEDED", "INCOMPLETE")

    def test_sequential_observation_durations_cannot_exceed_total_host_duration(self):
        rows = build_trace()
        find(rows, "finish")["elapsed_ms"] = 1
        self.reject(rows, "ELAPSED_BINDING", "INVALID")

    def test_complete_order_requires_both_handles_and_cleanup_after_observations(self):
        for mutation in (lambda r: r.pop(8), lambda r: r.__setitem__(8, copy.deepcopy(r[7])),
                         lambda r: r.__setitem__(slice(8, 11), [r[10], r[9], r[8]])):
            rows = build_trace(); mutation(rows); renumber(rows)
            self.reject(rows, "EVENT_ORDER", "INVALID")

    def test_valid_prefix_is_incomplete_and_extra_records_invalid(self):
        for stop in (1, 6, 8, 9, 10, 12):
            self.reject(build_trace()[:stop], "MISSING_RECORDS", "INCOMPLETE")
        rows = build_trace(); rows.append(copy.deepcopy(rows[-1])); renumber(rows)
        self.reject(rows, "EVENT_COUNT", "INVALID")

    def test_boundary_and_pretermination_claims_are_enforced(self):
        rows = build_trace(); find(rows, "precrt_observation", "B")["pre_termination"] = False
        self.reject(rows, "TERMINATION_PRECEDES_OBSERVATION", "INVALID")
        for update in (dict(observations_recorded=1), dict(host_termination_may_follow=False)):
            rows = build_trace(); find(rows, "precrt_cleanup_boundary").update(update)
            self.reject(rows, "CLEANUP_BOUNDARY", "INVALID")

    def test_false_finish_counts_and_c12_probe_promotion_are_rejected(self):
        for update in (dict(marker_count=0), dict(precrt_observations=1), dict(initial_probes=8), dict(peer_probes=2)):
            rows = build_trace(); find(rows, "finish").update(update)
            self.reject(rows, "FINISH_COUNTS", "INVALID")
        rows = build_trace(); find(rows, "finish")["status"] = "C12_TASK_LIFECYCLE_PASS"
        self.reject(rows, "EVENT_VALUE", "INVALID")

    def test_unclean_or_incomplete_finish_never_completes(self):
        rows = build_trace(); find(rows, "cleanup", "B")["job_empty"] = False
        self.reject(rows, "CLEANUP_INCOMPLETE", "INCOMPLETE")
        for update in (dict(cleanup_complete=False), dict(root_absent=False),
                       dict(status="C15_PRECRT_PROBE_INCOMPLETE")):
            rows = build_trace(); find(rows, "finish").update(update)
            self.reject(rows, "FINISH_INCOMPLETE", "INCOMPLETE")

    def test_inherited_process_security_gates_and_identity_aliases_are_checked(self):
        for update in (dict(appcontainer=False), dict(primary=False), dict(capabilities=1),
                       dict(integrity_rid=8192), dict(child_creation_restricted=False),
                       dict(in_peer_job=True), dict(suspended=False), dict(debug_enabled=True)):
            rows = build_trace(); find(rows, "process", "B").update(update)
            self.reject(rows, "PROCESS_CONTRACT", "INCOMPLETE")
        rows = build_trace(); find(rows, "process", "B")["pid"] = 2101
        self.reject(rows, "PID_ALIAS", "INVALID")
        for field in ("package_sid", "folder_sha256"):
            rows = build_trace(); find(rows, "profile", "B")[field] = find(rows, "profile", "A")[field]
            self.reject(rows, "PROFILE_ALIAS", "INVALID")

    def test_profiles_storage_and_source_bindings_are_required(self):
        for event, task, update, error in (
            ("profile", "A", dict(created=False), "PROFILE_NOT_CREATED"),
            ("storage", "A", dict(content_sha256="f" * 64), "STORAGE_CONTENT"),
            ("storage", "B", dict(dacl_valid=False), "STORAGE_CONTRACT"),
            ("process", "A", dict(image_sha256="f" * 64), "PROCESS_BINDING")):
            rows = build_trace(); find(rows, event, task).update(update)
            self.reject(rows, error)
        for update in (dict(source_sha="f" * 40), dict(image_sha256="f" * 64)):
            rows = build_trace(); rows[0].update(update)
            self.reject(rows, "CONTEXT_MISMATCH", "INVALID")

    def test_controller_and_precrt_declarations_are_context_bound(self):
        for field, value in (("controller_image_sha256", "6" * 64),
                             ("probe_stage", "wmain_dispatch"),
                             ("crt_bypassed", False),
                             ("link_entrypoint", "mainCRTStartup")):
            rows = build_trace(); rows[0][field] = value
            expected = ("CONTEXT_MISMATCH" if field == "controller_image_sha256" else
                        "EVENT_VALUE" if field in {"probe_stage", "link_entrypoint"} else
                        "EXPERIMENT_PARAMETERS")
            self.reject(rows, expected, "INVALID")

    def test_native_error_never_promotes_complete_summary(self):
        rows = build_trace()
        rows.insert(9, dict(event="error", reason="ENTRY_OBSERVATION", win32_error=13))
        renumber(rows)
        self.reject(rows, "NATIVE_ERROR", "INCOMPLETE")

    def test_closed_schema_strict_scalars_and_authority_fields(self):
        for field, value in (("pid", True), ("wait_result", 0.0), ("exit_code", -1),
                             ("marker_observed", 1), ("exit_code_hex", "0000C141")):
            rows = build_trace(); find(rows, "precrt_observation", "A")[field] = value
            self.reject(rows, "EVENT_VALUE", "INVALID")
        rows = build_trace(); rows[0]["extra"] = "ignore me"
        self.reject(rows, "EVENT_FIELDS", "INVALID")
        for field, value in (("runtime_admission", "PASS"), ("production_can_execute", True)):
            rows = build_trace(); find(rows, "finish")[field] = value
            self.reject(rows, "EVENT_VALUE", "INVALID")
        for value in (True, 1.0, 3):
            rows = build_trace(); rows[0]["seq"] = value
            self.reject(rows, "EVENT_SEQUENCE", "INVALID")

    def test_duplicate_json_nonfinite_utf8_and_truncated_bytes_are_rejected(self):
        raw = encode(build_trace())
        for data, error in ((raw.replace(b'"seq":1,', b'"seq":1,"seq":1,', 1), "DUPLICATE_JSON_FIELD"),
                            (raw.replace(b'"host_pid":1001', b'"host_pid":NaN'), "NONFINITE_NUMBER"),
                            (b"\xff\n", "INVALID_UTF8"), (raw[:-1], "FINAL_LF_REQUIRED"),
                            (b"\n", "NDJSON_LINE")):
            result = probe.validate_trace(data, **CONTEXT)
            self.assertEqual(result["status"], "INVALID", result)
            self.assertEqual(result["error"], error)
            self.ceiling(result)

    def test_input_size_record_budget_and_invalid_expected_context(self):
        for raw, error in ((b"x" * (probe.MAX_RAW_BYTES + 1), "RAW_BYTES_LIMIT"),
                           (b"{}\n" * 33, "EVENT_BUDGET"), (b"", "RAW_BYTES_LIMIT")):
            self.assertEqual(probe.validate_trace(raw, **CONTEXT)["error"], error)
        self.assertEqual(probe.validate_trace(encode(build_trace()), expected_source=True,
                                             expected_controller=CONTROLLER, expected_image=IMAGE)["error"], "EXPECTED_CONTEXT")

    def test_exact_byte_hashes_and_replay_cannot_claim_authenticity(self):
        rows = build_trace(); before = copy.deepcopy(rows)
        for newline in (b"\n", b"\r\n"):
            raw = encode(rows, newline)
            first = probe.validate_trace(raw, **CONTEXT)
            self.assertEqual(first["status"], "OBSERVATION_COMPLETE", first)
            self.assertEqual(first["raw_sha256"], sha(raw))
            self.assertEqual(first, probe.validate_trace(raw, **CONTEXT))
            self.ceiling(first)
        self.assertEqual(rows, before)

    def test_cli_complete_negative_incomplete_invalid_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "native.stdout.log"
            args = [sys.executable, "-B", "-m", "continuityos.h3.precrt_probe", "--log", str(log),
                    "--source", SOURCE, "--controller", CONTROLLER, "--image", IMAGE]
            for raw, expected in ((encode(build_trace((0xC0000142, 0xC0000142))), 0),
                                  (encode(build_trace()[:8]), 1), (b"{}\n", 2)):
                log.write_bytes(raw)
                result = subprocess.run(args, capture_output=True, check=False)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(result.stderr, b"")
                self.ceiling(json.loads(result.stdout))
                self.assertEqual(log.read_bytes(), raw)
            log.unlink()
            result = subprocess.run(args, capture_output=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["error"], "LOG_READ_ERROR")
            result = subprocess.run(args[:-2], capture_output=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["error"], "ARGUMENTS")


class PreCrtSourceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parents[1]
        paths = (
            cls.root / "native/windows/h3_task_lifecycle.c",
            cls.root / "scripts/windows/Run-H3TaskLifecycleLab.ps1",
            cls.root / ".github/workflows/h3-task-lifecycle-lab.yml",
        )
        if (
            not (cls.root / ".git").exists()
            and not (cls.root / "continuityos").exists()
            and not any(path.exists() for path in paths)
        ):
            raise unittest.SkipTest("source-only C15 contracts are absent from the isolated wheel suite")
        cls.native, cls.runner, cls.workflow = (
            path.read_text(encoding="utf-8") for path in paths
        )

    def test_controller_dispatches_precrt_runner_mode(self):
        wmain = self.native[self.native.index("int wmain(int argc"):]
        dispatch = 'if (argc > 1 && wcscmp(argv[1], L"--precrt-lab") == 0) return run_lab(argc, argv);'
        self.assertEqual(wmain.count(dispatch), 1)
        self.assertLess(wmain.index(dispatch), wmain.index("return 30;"))
        self.assertIn("@('--precrt-lab',", self.runner)

    def test_custom_entrypoint_bypasses_wmain_dispatch(self):
        definition = "__declspec(noreturn) void WINAPI h3_precrt_entry(void)"
        self.assertEqual(self.native.count(definition), 1)
        self.assertIn("ExitProcess((UINT)PRECRT_MARKER_EXIT);", self.native)
        self.assertLess(self.native.index(definition), self.native.index("int wmain(int argc"))
        wmain = self.native[self.native.index("int wmain(int argc"):]
        self.assertNotIn("--precrt-marker", wmain)
        self.assertIn("wcsrchr(controller_dir, L'\\\\');", self.native)
        self.assertIn("wcsrchr(worker_dir, L'\\\\');", self.native)

    def test_controller_and_companion_share_object_and_link_libraries(self):
        self.assertIn('/Fo"$object" /Fe"$binary"', self.runner)
        self.assertIn('cl.exe /nologo /Fe`"$precrt`" `"$object`" /link /WX /MACHINE:X64', self.runner)
        self.assertIn('/ENTRY:h3_precrt_entry /OPT:NOREF', self.runner)
        self.assertNotIn('link.exe /nologo /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:h3_precrt_entry', self.runner)
        required = ("Advapi32.lib", "Bcrypt.lib", "Userenv.lib", "Ole32.lib", "delayimp.lib")
        normal = next(line for line in self.runner.splitlines() if line.startswith("cl.exe "))
        companion = next(line for line in self.runner.splitlines() if "/ENTRY:h3_precrt_entry" in line and "cl.exe /nologo" in line)
        for library in required:
            self.assertIn(library, normal)
            self.assertIn(library, companion)
        for library in ("libcmt.lib", "libvcruntime.lib", "libucrt.lib", "oldnames.lib", "kernel32.lib"):
            self.assertIn(library, companion)
        self.assertIn("Get-ImportedDllNames $imports.stdout", self.runner)
        self.assertIn("Compare-Object $controllerDlls $precrtDlls", self.runner)

    def test_workflow_selects_one_precrt_pair_and_retains_inspection(self):
        self.assertIn("-Mode PreCrtProbe", self.workflow)
        self.assertIn("foreach($case in @('precrt'))", self.workflow)
        for name in ("precrt-image.json", "precrt-imports-command.json",
                     "precrt-headers-command.json", "precrt-symbols-command.json"):
            self.assertIn(name, self.workflow)
        self.assertIn("h3-precrt-probe-${{ github.run_id }}-${{ github.run_attempt }}", self.workflow)
        self.assertIn("runtime_admission='HOLD'", self.workflow)
        self.assertIn("production_can_execute=$false", self.workflow)


if __name__ == "__main__":
    unittest.main()
