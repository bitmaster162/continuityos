"""Independent synthetic C12 observation fixtures; no Windows execution evidence."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from continuityos.h3.task_lifecycle_lab import validate_trace

SOURCE = "2" * 40
IMAGE = "7" * 64


def _sha(value: str | bytes) -> str:
    return hashlib.sha256(value.encode("ascii") if isinstance(value, str) else value).hexdigest()


def encode_trace(rows: list[dict], newline: bytes = b"\n") -> bytes:
    return newline.join(json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
                        for row in rows) + newline


def build_trace(case: str = "normal") -> list[dict]:
    """Invent a contract fixture; every PID, SID, identity and evidence hash is synthetic."""
    if case not in ("normal", "cancelled", "killed"):
        raise ValueError("unsupported synthetic fixture case")
    nonce = {"normal": "01", "cancelled": "02", "killed": "03"}[case] * 16
    pids = {"A": 2001, "B": 2002}
    creation = {"A": "01dd000000002001", "B": "01dd000000002002"}
    packages = {"A": "S-1-15-2-11-12-13-14-15-16-17", "B": "S-1-15-2-21-22-23-24-25-26-27"}
    file_ids = {"A": "00000001000000000000000a", "B": "00000001000000000000000b"}
    rows: list[dict] = []

    def emit(event: str, **fields) -> None:
        rows.append({"event": event, "seq": len(rows) + 1, **fields})

    def storage(task: str, phase: str, content: str) -> None:
        emit("storage", task=task, phase=phase, path_sha256=_sha("storage-" + task), file_id=file_ids[task],
             security_sha256=_sha("storage-security-" + task), content_sha256=_sha(content.encode("ascii") * 32),
             bytes=32, links=1, owner_valid=True, dacl_valid=True, integrity_rid=4096, reparse=False)

    def process(task: str, phase: str) -> None:
        emit("process", task=task, phase=phase, pid=pids[task], creation_filetime=creation[task],
             image_sha256=IMAGE, user_sid_sha256=_sha("host-user"), package_sid=packages[task],
             primary=True, appcontainer=True, capabilities=0, integrity_rid=4096, elevated=False,
             debug_enabled=False, own_job_query_ok=True, peer_job_query_ok=phase == "initial", in_own_job=True,
             in_peer_job=False if phase == "initial" else None,
             child_creation_restricted=True, wait_result=258, suspended=phase == "initial")

    def job(task: str, phase: str) -> None:
        emit("job", task=task, phase=phase, active=0 if phase == "terminal" else 1, total=1,
             observed_pid=0 if phase == "terminal" else pids[task], pid_set_match=True, limit_active=1,
             kill_on_close=True, breakaway=False, silent_breakaway=False)

    def control(task: str, command: str) -> None:
        emit("control", task=task, command=command, alive_before=True, succeeded=True, win32_error=0)

    def probe(actor: str, target: str, phase: str, operation: str) -> None:
        own = actor == target
        emit("probe", actor=actor, target=target, phase=phase, operation=operation, actor_pid=pids[actor],
             desired_access=2147483648 if operation == "read" else 1073741824,
             target_path_sha256=_sha("storage-" + target), opened=own, io_ok=own,
             win32_error=0 if own else 5, bytes=32 if own else 0, file_id=file_ids[target] if own else "",
             content_match=own, report_sha256=_sha(f"synthetic-report:{case}:{actor}:{phase}"))

    def terminal(task: str, requested: str) -> None:
        emit("terminal", task=task, requested=requested, pid=pids[task], creation_filetime=creation[task],
             wait_result=0, exit_code={"normal": 0, "cancelled": 1223, "killed": 49440}[requested],
             ack_present=requested != "killed", ack_command="" if requested == "killed" else requested)

    def cleanup(task: str) -> None:
        emit("cleanup", task=task, profile_created=True, delete_hresult=0, profile_absent=True,
             profile_query_error=2, storage_absent=True, control_absent=True, reports_absent=True,
             fixture_remove_ok=True, job_empty=True, process_handle_closed=True, thread_handle_closed=True,
             job_handle_closed=True)

    emit("start", schema="continuityos.h3.task-lifecycle-native/v1", case=case, nonce=nonce, source_sha=SOURCE,
         image_sha256=IMAGE, host_pid=1001, host_user_sha256=_sha("host-user"), host_integrity_rid=12288,
         host_elevated=True, scope="TASK_ONLY", runtime_admission="HOLD", production_can_execute=False)
    for task in ("A", "B"):
        emit("profile", task=task, profile_name=f"H3TaskC12.{nonce}.{task}", package_sid=packages[task],
             folder_sha256=_sha("profile-folder-" + task), created=True, folder_present=True)
    for task in ("A", "B"):
        storage(task, "before_probes", task)
    for task in ("A", "B"):
        process(task, "initial")
    for task in ("A", "B"):
        job(task, "ready")
    for task in ("A", "B"):
        control(task, "start")
    for actor in ("A", "B"):
        for target in ("A", "B"):
            for operation in ("read", "write"):
                probe(actor, target, "initial", operation)
    for task in ("A", "B"):
        storage(task, "after_probes", task.lower())
    control("A", "terminate_job" if case == "killed" else case)
    terminal("A", case)
    job("A", "terminal")
    cleanup("A")
    process("B", "peer_after")
    job("B", "peer_after")
    emit("peer", task="B", pid=pids["B"], creation_filetime=creation["B"], profile_present=True,
         profile_folder_sha256=_sha("profile-folder-B"), storage_identity_unchanged=True, process_identity_unchanged=True)
    control("B", "probe_again")
    for operation in ("read", "write"):
        probe("B", "B", "peer_after", operation)
    storage("B", "peer_after", "c")
    control("B", "normal")
    terminal("B", "normal")
    job("B", "terminal")
    cleanup("B")
    emit("finish", case=case, status="C12_TASK_LIFECYCLE_PASS", initial_probes=8, peer_probes=2,
         cleanup_complete=True, root_absent=True, root_query_error=3, elapsed_ms=4321,
         scope="TASK_ONLY", runtime_admission="HOLD", production_can_execute=False)
    return rows


def _row(rows: list[dict], event: str, **criteria) -> dict:
    return next(row for row in rows if row["event"] == event and all(row[k] == v for k, v in criteria.items()))


def _renumber(rows: list[dict]) -> None:
    for seq, row in enumerate(rows, 1):
        row["seq"] = seq


class TraceContractTests(unittest.TestCase):
    def check(self, rows: list[dict], *, case: str = "normal") -> dict:
        return validate_trace(encode_trace(rows), expected_case=case, expected_source=SOURCE, expected_image=IMAGE)

    def assert_ceiling(self, report: dict) -> None:
        self.assertEqual(report["scope"], "C12_TASK_ONLY_OFFLINE_TRACE_CHECK")
        self.assertIs(report["production_can_execute"], False)
        self.assertIs(report["native_execution_performed"], False)
        self.assertIs(report["report_references_verified"], False)
        self.assertIs(report["suite_evaluated"], False)
        self.assertEqual(report["artifact_authenticity"], "UNVERIFIED")
        self.assertEqual(report["execution_provenance"], "UNVERIFIED")
        self.assertEqual(report["replay_protection"], "NOT_IMPLEMENTED")
        self.assertEqual(report["full_c11_lifecycle"], "NOT_EVALUATED")
        self.assertEqual(report["persistent_profile_acceptance"], "NOT_ESTABLISHED")
        self.assertIs(report["C10_cleanup"], False)
        self.assertEqual(report["SCM_CONNECT5"], "UNRESOLVED")
        for key in ("runtime_admission", "full_r7b1", "production_c0", "t11", "t12", "t40"):
            self.assertEqual(report[key], "HOLD")
        self.assertEqual(report["l37"], "PARKED")
        self.assertNotIn("MODEL_COMPLETE", json.dumps(report))

    def assert_rejected(self, rows: list[dict], code: str | None = None, *, case: str = "normal") -> dict:
        result = self.check(rows, case=case)
        self.assertNotEqual(result["status"], "TRACE_COMPLETE")
        self.assertTrue(result["error"])
        if code is not None:
            self.assertEqual(result["error"], code)
        self.assert_ceiling(result)
        return result

    def test_three_independent_synthetic_cases_have_exact_complete_order_and_permanent_ceiling(self):
        nonces = set()
        for case in ("normal", "cancelled", "killed"):
            with self.subTest(case=case):
                rows = build_trace(case)
                self.assertEqual(len(rows), 37)
                result = self.check(rows, case=case)
                self.assertEqual(result["status"], "TRACE_COMPLETE", result)
                self.assertIsNone(result["error"])
                self.assertEqual(result["observed_records"], 37)
                self.assertEqual(set(result["report_references"]), {"A-initial.bin", "B-initial.bin", "B-peer_after.bin"})
                self.assertEqual(len(set(result["report_references"].values())), 3)
                nonces.add(result["nonce"])
                self.assert_ceiling(result)
        self.assertEqual(len(nonces), 3)

    def test_exact_raw_bytes_are_hashed_without_mutating_the_fixture(self):
        rows = build_trace()
        before = copy.deepcopy(rows)
        for newline in (b"\n", b"\r\n"):
            with self.subTest(newline=newline):
                raw = encode_trace(rows, newline)
                result = validate_trace(raw, expected_case="normal", expected_source=SOURCE, expected_image=IMAGE)
                self.assertEqual(result["status"], "TRACE_COMPLETE")
                self.assertEqual(result["raw_sha256"], _sha(raw))
                self.assertEqual(result["raw_bytes"], len(raw))
        self.assertEqual(rows, before)

    def test_replayed_consistent_trace_still_cannot_claim_replay_protection(self):
        rows = build_trace()
        self.assertEqual(self.check(rows), self.check(rows))
        self.assert_ceiling(self.check(rows))

    def test_external_case_source_and_image_bindings_are_required(self):
        raw = encode_trace(build_trace())
        for values in (("cancelled", SOURCE, IMAGE), ("normal", "3" * 40, IMAGE), ("normal", SOURCE, "8" * 64)):
            with self.subTest(values=values):
                result = validate_trace(raw, expected_case=values[0], expected_source=values[1], expected_image=values[2])
                self.assertEqual(result["error"], "CONTEXT_MISMATCH")
                self.assert_ceiling(result)
        result = validate_trace(raw, expected_case=True, expected_source=SOURCE, expected_image=IMAGE)
        self.assertEqual(result["error"], "EXPECTED_CONTEXT")
        self.assert_ceiling(result)

    def test_complete_summary_cannot_hide_missing_duplicate_or_reordered_steps(self):
        rows = build_trace()
        rows.pop(14)
        _renumber(rows)
        self.assert_rejected(rows, "EVENT_ORDER")
        rows = build_trace()
        rows[14] = copy.deepcopy(rows[13])
        _renumber(rows)
        self.assert_rejected(rows, "EVENT_ORDER")
        rows = build_trace()
        first = rows.index(_row(rows, "cleanup", task="A"))
        second = rows.index(_row(rows, "peer", task="B"))
        rows[first], rows[second] = rows[second], rows[first]
        _renumber(rows)
        self.assert_rejected(rows, "EVENT_ORDER")
        rows = build_trace()
        rows.append(copy.deepcopy(rows[-1]))
        _renumber(rows)
        self.assert_rejected(rows, "EVENT_COUNT")

    def test_truncated_valid_prefix_is_incomplete(self):
        for last in (1, 9, 22, 25, 32, 36):
            with self.subTest(last=last):
                report = self.assert_rejected(build_trace()[:last], "MISSING_RECORDS")
                self.assertEqual(report["status"], "TRACE_INCOMPLETE")

    def test_sequence_numbers_cannot_be_duplicated_skipped_or_boolean(self):
        for value in (True, 2, 99, 3.0):
            with self.subTest(value=value):
                rows = build_trace()
                rows[2]["seq"] = value
                self.assert_rejected(rows, "EVENT_SEQUENCE")

    def test_profile_ownership_nonce_and_fresh_create_are_required(self):
        for field, value, code in (("created", False, "PROFILE_NOT_CREATED"),
                                    ("folder_present", False, "PROFILE_NOT_CREATED"),
                                    ("profile_name", "H3TaskC12." + "ff" * 16 + ".A", "PROFILE_BINDING")):
            with self.subTest(field=field):
                rows = build_trace()
                _row(rows, "profile", task="A")[field] = value
                self.assert_rejected(rows, code)

    def test_profiles_storage_and_pids_cannot_alias(self):
        for field in ("package_sid", "folder_sha256"):
            with self.subTest(profile_field=field):
                rows = build_trace()
                _row(rows, "profile", task="B")[field] = _row(rows, "profile", task="A")[field]
                self.assert_rejected(rows, "PROFILE_ALIAS")
        for field in ("file_id", "path_sha256"):
            with self.subTest(storage_field=field):
                rows = build_trace()
                _row(rows, "storage", task="B", phase="before_probes")[field] = _row(rows, "storage", task="A", phase="before_probes")[field]
                self.assert_rejected(rows, "STORAGE_ALIAS")
        for other_pid in (1001, 2001):
            with self.subTest(other_pid=other_pid):
                rows = build_trace()
                for row in rows:
                    if row.get("task") == "B" and "pid" in row:
                        row["pid"] = other_pid
                    if row.get("actor") == "B":
                        row["actor_pid"] = other_pid
                    if row["event"] == "job" and row["task"] == "B" and row["phase"] != "terminal":
                        row["observed_pid"] = other_pid
                self.assert_rejected(rows, "PID_ALIAS")

    def test_real_token_and_child_job_restriction_claims_must_meet_the_narrow_contract(self):
        changes = {"primary": False, "appcontainer": False, "capabilities": 1, "integrity_rid": 8192,
                   "elevated": True, "debug_enabled": True, "own_job_query_ok": False,
                   "peer_job_query_ok": False, "in_own_job": False, "in_peer_job": True,
                   "child_creation_restricted": False, "wait_result": 0, "suspended": False}
        for field, value in changes.items():
            with self.subTest(field=field):
                rows = build_trace()
                _row(rows, "process", task="A", phase="initial")[field] = value
                self.assert_rejected(rows, "PROCESS_CONTRACT")

    def test_host_elevation_is_recorded_but_medium_integrity_minimum_is_checked(self):
        for elevated in (True, False):
            rows = build_trace()
            rows[0]["host_elevated"] = elevated
            rows[0]["host_integrity_rid"] = 8192
            self.assertEqual(self.check(rows)["status"], "TRACE_COMPLETE")
        rows[0]["host_integrity_rid"] = 8191
        self.assert_rejected(rows, "HOST_INTEGRITY")

    def test_closed_peer_job_is_explicitly_unobserved_only_after_successful_cleanup(self):
        for query_ok, membership in ((True, False), (False, False), (True, None), (False, True)):
            with self.subTest(query_ok=query_ok, membership=membership):
                rows = build_trace()
                _row(rows, "process", task="B", phase="peer_after").update(
                    peer_job_query_ok=query_ok, in_peer_job=membership)
                self.assert_rejected(rows, "PEER_JOB_OBSERVATION")
        rows = build_trace()
        _row(rows, "process", task="A", phase="initial").update(peer_job_query_ok=False, in_peer_job=None)
        self.assert_rejected(rows, "PROCESS_CONTRACT")
        rows = build_trace()
        _row(rows, "cleanup", task="A")["job_handle_closed"] = False
        self.assert_rejected(rows, "CLEANUP_INCOMPLETE")

    def test_process_package_user_and_image_bindings_cannot_be_substituted(self):
        for field, value in (("package_sid", "S-1-15-2-31-32-33-34-35-36-37"),
                              ("user_sid_sha256", "f" * 64), ("image_sha256", "f" * 64)):
            with self.subTest(field=field):
                rows = build_trace()
                _row(rows, "process", task="A", phase="initial")[field] = value
                self.assert_rejected(rows, "PROCESS_BINDING")
        for field, value in (("pid", 6002), ("creation_filetime", "01dd000000006002")):
            with self.subTest(peer_field=field):
                rows = build_trace()
                _row(rows, "process", task="B", phase="peer_after")[field] = value
                self.assert_rejected(rows, "PROCESS_IDENTITY_CHANGED")

    def test_writes_must_have_the_declared_new_content_observed_by_host(self):
        for task, phase, incorrect in (("A", "after_probes", "A"), ("B", "after_probes", "B"),
                                       ("B", "peer_after", "b")):
            with self.subTest(task=task, phase=phase):
                rows = build_trace()
                _row(rows, "storage", task=task, phase=phase)["content_sha256"] = _sha(incorrect.encode("ascii") * 32)
                self.assert_rejected(rows, "STORAGE_CONTENT_TRANSITION")

    def test_file_identity_path_and_descriptor_must_stay_bound_across_writes(self):
        for field, value in (("file_id", "f" * 24), ("path_sha256", "f" * 64), ("security_sha256", "f" * 64)):
            for phase in ("after_probes", "peer_after"):
                with self.subTest(field=field, phase=phase):
                    rows = build_trace()
                    _row(rows, "storage", task="B", phase=phase)[field] = value
                    self.assert_rejected(rows, "STORAGE_IDENTITY_CHANGED")

    def test_storage_reparse_links_acl_owner_and_size_are_not_inferred_from_summary(self):
        for field, value in (("reparse", True), ("links", 2), ("owner_valid", False), ("dacl_valid", False),
                              ("integrity_rid", 8192), ("bytes", 31)):
            with self.subTest(field=field):
                rows = build_trace()
                _row(rows, "storage", task="A", phase="before_probes")[field] = value
                self.assert_rejected(rows, "STORAGE_CONTRACT")

    def test_job_state_membership_limits_and_descendant_count_are_checked(self):
        for phase, field, value in (("ready", "active", 2), ("ready", "total", 2), ("ready", "observed_pid", 2002),
                                   ("ready", "pid_set_match", False), ("ready", "limit_active", 2),
                                   ("ready", "kill_on_close", False), ("ready", "breakaway", True),
                                   ("ready", "silent_breakaway", True), ("terminal", "active", 1),
                                   ("terminal", "observed_pid", 2001)):
            with self.subTest(phase=phase, field=field):
                rows = build_trace()
                _row(rows, "job", task="A", phase=phase)[field] = value
                self.assert_rejected(rows, "JOB_CONTRACT")

    def test_every_control_requires_live_target_and_successful_call(self):
        for field, value in (("alive_before", False), ("succeeded", False), ("win32_error", 5)):
            with self.subTest(field=field):
                rows = build_trace("killed")
                _row(rows, "control", task="A", command="terminate_job")[field] = value
                self.assert_rejected(rows, "CONTROL_FAILED", case="killed")

    def test_case_label_does_not_replace_the_actual_control_and_acknowledgement(self):
        rows = build_trace("killed")
        _row(rows, "control", task="A", command="terminate_job")["command"] = "normal"
        self.assert_rejected(rows, "EVENT_ORDER", case="killed")
        for case, changes in (("normal", {"ack_present": False, "ack_command": ""}),
                               ("cancelled", {"ack_command": "normal"}),
                               ("killed", {"ack_present": True, "ack_command": "normal"})):
            with self.subTest(case=case):
                rows = build_trace(case)
                _row(rows, "terminal", task="A").update(changes)
                self.assert_rejected(rows, "TERMINAL_CONTRACT", case=case)

    def test_terminal_requires_original_identity_signaled_handle_and_expected_exit(self):
        for field, value, code in (("pid", 9999, "TERMINAL_BINDING"),
                                    ("creation_filetime", "01dd000000009999", "TERMINAL_BINDING"),
                                    ("requested", "cancelled", "TERMINAL_BINDING"),
                                    ("wait_result", 258, "TERMINAL_CONTRACT"), ("exit_code", 259, "TERMINAL_CONTRACT")):
            with self.subTest(field=field):
                rows = build_trace()
                _row(rows, "terminal", task="A")[field] = value
                self.assert_rejected(rows, code)

    def test_probes_are_bound_to_actor_target_and_separate_requested_right(self):
        for field, value, code in (("actor_pid", 2002, "PROBE_BINDING"),
                                    ("target_path_sha256", _sha("storage-B"), "PROBE_BINDING"),
                                    ("desired_access", 0xC0000000, "PROBE_ACCESS_MASK"),
                                    ("file_id", "f" * 24, "PROBE_OUTCOME")):
            with self.subTest(field=field):
                rows = build_trace()
                _row(rows, "probe", actor="A", target="A", phase="initial", operation="read")[field] = value
                self.assert_rejected(rows, code)

    def test_all_own_reads_writes_and_retained_peer_controls_must_work(self):
        for actor, phase in (("A", "initial"), ("B", "initial"), ("B", "peer_after")):
            for operation in ("read", "write"):
                with self.subTest(actor=actor, phase=phase, operation=operation):
                    rows = build_trace()
                    _row(rows, "probe", actor=actor, target=actor, phase=phase, operation=operation)["io_ok"] = False
                    self.assert_rejected(rows, "PROBE_OUTCOME")

    def test_cross_denials_require_error_five_and_no_open_or_io(self):
        changes = ({"win32_error": error} for error in (0, 2, 3, 32, 87, 1460))
        for change in list(changes) + [{"opened": True}, {"io_ok": True}, {"bytes": 32},
                                       {"content_match": True}, {"file_id": "f" * 24}]:
            with self.subTest(change=change):
                rows = build_trace()
                _row(rows, "probe", actor="A", target="B", phase="initial", operation="write").update(change)
                self.assert_rejected(rows, "PROBE_OUTCOME")

    def test_reports_are_group_consistent_and_different_groups_cannot_reuse_a_hash(self):
        rows = build_trace()
        _row(rows, "probe", actor="A", target="B", phase="initial", operation="write")["report_sha256"] = "f" * 64
        self.assert_rejected(rows, "REPORT_GROUP_MISMATCH")
        for destination in (("B", "initial"), ("B", "peer_after")):
            with self.subTest(destination=destination):
                rows = build_trace()
                original = _row(rows, "probe", actor="A", phase="initial", target="A", operation="read")["report_sha256"]
                for row in rows:
                    if row["event"] == "probe" and (row["actor"], row["phase"]) == destination:
                        row["report_sha256"] = original
                self.assert_rejected(rows, "REPORT_GROUP_ALIAS")

    def test_cleanup_api_success_cannot_hide_profile_storage_handles_or_job_residue(self):
        changes = {"profile_created": False, "profile_absent": False, "profile_query_error": 0,
                   "delete_hresult": 32, "storage_absent": False, "control_absent": False,
                   "reports_absent": False, "fixture_remove_ok": False, "job_empty": False,
                   "process_handle_closed": False, "thread_handle_closed": False, "job_handle_closed": False}
        for field, value in changes.items():
            with self.subTest(field=field):
                rows = build_trace()
                _row(rows, "cleanup", task="A")[field] = value
                self.assert_rejected(rows, "CLEANUP_INCOMPLETE")

    def test_peer_retention_needs_existing_bound_profile_and_current_identity(self):
        for field, value, code in (("pid", 9000, "PEER_BINDING"),
                                    ("creation_filetime", "01dd000000009000", "PEER_BINDING"),
                                    ("profile_folder_sha256", "f" * 64, "PEER_BINDING"),
                                    ("profile_present", False, "PEER_RETENTION_FAILED"),
                                    ("storage_identity_unchanged", False, "PEER_RETENTION_FAILED"),
                                    ("process_identity_unchanged", False, "PEER_RETENTION_FAILED")):
            with self.subTest(field=field):
                rows = build_trace()
                _row(rows, "peer", task="B")[field] = value
                self.assert_rejected(rows, code)

    def test_finish_requires_complete_counts_cleanup_and_provisional_budget(self):
        for field, value, code in (("initial_probes", 7, "FINISH_INCOMPLETE"), ("peer_probes", 1, "FINISH_INCOMPLETE"),
                                    ("cleanup_complete", False, "FINISH_INCOMPLETE"), ("root_absent", False, "FINISH_INCOMPLETE"),
                                    ("root_query_error", 5, "FINISH_INCOMPLETE"),
                                    ("status", "C12_TASK_LIFECYCLE_FAIL", "FINISH_INCOMPLETE"),
                                    ("elapsed_ms", 55000, "HARD_BUDGET_EXCEEDED")):
            with self.subTest(field=field):
                rows = build_trace()
                rows[-1][field] = value
                self.assert_rejected(rows, code)
        rows = build_trace()
        rows[-1]["elapsed_ms"] = 54999
        self.assertEqual(self.check(rows)["status"], "TRACE_COMPLETE")

    def test_native_error_is_incomplete_and_never_echoes_the_reason_as_authority(self):
        rows = build_trace()[:9]
        rows.append({"event": "error", "seq": 10, "reason": "SYNTHETIC_SETUP_FAILURE", "win32_error": 32})
        report = self.assert_rejected(rows, "NATIVE_ERROR")
        self.assertEqual(report["status"], "TRACE_INCOMPLETE")
        self.assertNotIn("SYNTHETIC_SETUP_FAILURE", json.dumps(report))

    def test_closed_schemas_reject_authority_flags_extra_fields_and_missing_fields(self):
        for event in ("start", "profile", "storage", "process", "job", "control", "probe", "terminal", "cleanup", "peer", "finish"):
            for modification in ("extra", "missing"):
                with self.subTest(event=event, modification=modification):
                    rows = build_trace()
                    row = _row(rows, event)
                    if modification == "extra":
                        row["approved"] = True
                    else:
                        row.pop(next(k for k in row if k not in ("event", "seq")))
                    self.assert_rejected(rows, "EVENT_FIELDS")
        for event in ("start", "finish"):
            rows = build_trace()
            _row(rows, event)["production_can_execute"] = True
            self.assert_rejected(rows, "EVENT_VALUE")

    def test_booleans_strings_float_and_out_of_range_numbers_do_not_coerce(self):
        for event, field, value in (("start", "host_pid", True), ("start", "host_elevated", 1),
                                    ("process", "capabilities", False), ("probe", "win32_error", False),
                                    ("probe", "opened", "true"), ("terminal", "exit_code", 0.0),
                                    ("cleanup", "profile_query_error", -1), ("finish", "elapsed_ms", 2**64),
                                    ("process", "pid", 2**32), ("process", "creation_filetime", "0" * 16)):
            with self.subTest(event=event, field=field, value=value):
                rows = build_trace()
                _row(rows, event)[field] = value
                self.assert_rejected(rows, "EVENT_VALUE")

    def test_noncanonical_package_sid_cannot_be_a_valid_identity(self):
        for sid in ("S-1-15-2-01-12-13-14-15-16-17", "S-1-15-2-4294967296-12-13-14-15-16-17",
                     "S-1-15-2-11-12-13-14-15-16", "S-1-5-80-11-12-13-14-15"):
            with self.subTest(sid=sid):
                rows = build_trace()
                _row(rows, "profile", task="A")["package_sid"] = sid
                self.assert_rejected(rows, "EVENT_VALUE")


class TraceParsingTests(unittest.TestCase):
    def check_raw(self, raw) -> dict:
        return validate_trace(raw, expected_case="normal", expected_source=SOURCE, expected_image=IMAGE)

    def test_strict_ndjson_requires_final_lf_and_rejects_blanks_and_bare_cr(self):
        raw = encode_trace(build_trace())
        for changed, code in ((raw[:-1], "FINAL_LF_REQUIRED"), (b"\n" + raw, "NDJSON_LINE"),
                              (raw + b" \n", "NDJSON_LINE"), (raw.replace(b'"event"', b'\r"event"', 1), "NDJSON_LINE")):
            with self.subTest(code=code):
                self.assertEqual(self.check_raw(changed)["error"], code)

    def test_invalid_utf8_json_duplicate_keys_nonfinite_and_nested_fields_fail_closed(self):
        raw = encode_trace(build_trace())
        variants = (
            (b"\xff\n", "INVALID_UTF8"), (b"{\n", "INVALID_JSON"), (b"[]\n", "EVENT_TYPE"),
            (raw.replace(b'"seq":1', b'"seq":1,"seq":1', 1), "DUPLICATE_JSON_FIELD"),
            (raw.replace(b'"host_pid":1001', b'"host_pid":NaN', 1), "NONFINITE_NUMBER"),
            (raw.replace(b'"host_elevated":true', b'"host_elevated":{"value":true}', 1), "EVENT_VALUE"),
        )
        for changed, code in variants:
            with self.subTest(code=code):
                self.assertEqual(self.check_raw(changed)["error"], code)

    def test_raw_budget_event_budget_and_exact_bytes_type_are_enforced(self):
        class BytesSubclass(bytes):
            pass
        for value in (None, "{}", bytearray(b"{}"), BytesSubclass(b"{}\n"), b"", b" " * 1048577):
            with self.subTest(type=type(value).__name__):
                self.assertEqual(self.check_raw(value)["error"], "RAW_BYTES_LIMIT")
        self.assertEqual(self.check_raw(b"{}\n" * 129)["error"], "EVENT_BUDGET")

    def test_error_codes_do_not_contain_untrusted_input_text(self):
        rows = build_trace()
        rows[0]["schema"] = "SYNTHETIC_PRIVATE_VALUE_DO_NOT_ECHO"
        result = self.check_raw(encode_trace(rows))
        self.assertEqual(result["error"], "EVENT_VALUE")
        self.assertNotIn("SYNTHETIC_PRIVATE_VALUE_DO_NOT_ECHO", json.dumps(result))


class TraceCliTests(unittest.TestCase):
    def invoke(self, arguments: list[str], *, cwd: Path | None = None):
        return subprocess.run(
            [sys.executable, "-B", "-m", "continuityos.h3.task_lifecycle_lab", *arguments],
            cwd=cwd or Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=10,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, check=False,
        )

    def arguments(self, path: Path) -> list[str]:
        return ["--log", str(path), "--case", "normal", "--source", SOURCE, "--image", IMAGE]

    def test_cli_complete_incomplete_invalid_emit_one_json_and_never_write_inputs(self):
        for mode in ("complete", "incomplete", "invalid"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="cos-c12-synthetic-") as temp:
                path = Path(temp) / "trace.ndjson"
                rows = build_trace()
                raw = encode_trace(rows if mode != "incomplete" else rows[:25]) if mode != "invalid" else b"[]\n"
                path.write_bytes(raw)
                process = self.invoke(self.arguments(path))
                self.assertEqual(process.returncode, 0 if mode == "complete" else 1, process.stderr)
                self.assertEqual(process.stderr, "")
                self.assertEqual(len(process.stdout.splitlines()), 1)
                report = json.loads(process.stdout)
                self.assertEqual(report["status"], {"complete": "TRACE_COMPLETE", "incomplete": "TRACE_INCOMPLETE", "invalid": "TRACE_INVALID"}[mode])
                self.assertIs(report["production_can_execute"], False)
                self.assertEqual(path.read_bytes(), raw)
                self.assertEqual(list(Path(temp).iterdir()), [path])

    def test_missing_arguments_and_missing_log_have_exit_one_fixed_json_errors(self):
        process = self.invoke([])
        self.assertEqual(process.returncode, 1)
        self.assertEqual(json.loads(process.stdout)["error"], "ARGUMENTS")
        self.assertEqual(process.stderr, "")
        with tempfile.TemporaryDirectory(prefix="cos-c12-no-file-") as temp:
            path = Path(temp) / "synthetic-private-file.ndjson"
            process = self.invoke(self.arguments(path))
            self.assertEqual(process.returncode, 1)
            self.assertEqual(json.loads(process.stdout)["error"], "LOG_READ_ERROR")
            self.assertNotIn(str(path), process.stdout)
            self.assertEqual(process.stderr, "")

    def test_cli_reads_no_more_than_raw_budget_plus_one(self):
        with tempfile.TemporaryDirectory(prefix="cos-c12-overflow-") as temp:
            path = Path(temp) / "oversize.ndjson"
            path.write_bytes(b"x" * (1048576 + 200))
            process = self.invoke(self.arguments(path))
            report = json.loads(process.stdout)
            self.assertEqual(process.returncode, 1)
            self.assertEqual(report["error"], "RAW_BYTES_LIMIT")
            self.assertEqual(report["raw_bytes"], 1048577)
            self.assertIsNone(report["raw_sha256"])
            self.assertEqual(path.stat().st_size, 1048776)

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "POSIX FIFO fixture only")
    def test_cli_rejects_nonregular_fifo_without_blocking_for_a_writer(self):
        with tempfile.TemporaryDirectory(prefix="cos-c12-fifo-") as temp:
            path = Path(temp) / "trace.fifo"
            os.mkfifo(path)
            process = self.invoke(self.arguments(path))
            self.assertEqual(process.returncode, 1)
            self.assertEqual(process.stderr, "")
            self.assertEqual(json.loads(process.stdout)["error"], "LOG_NOT_REGULAR")


if __name__ == "__main__":
    unittest.main()
