"""Independent synthetic scenarios for the C11 offline lifecycle model.

The PIDs, SIDs, hashes and evidence references below are invented fixtures.
Passing these tests establishes no Windows observation, authentic evidence,
installed isolation, runtime permission, or successful real profile deletion.
"""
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

from continuityos.h3.lifecycle_contract import (
    LifecycleContractError,
    process_identity_sha256,
    reconcile,
)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def _encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _fixture_process_identity(pid: int, creation_filetime: str, image_sha: str) -> str:
    # Independent construction from the public wire definition, not the SUT.
    wire = f'[{pid},"{creation_filetime}","{image_sha}"]'.encode("ascii")
    return hashlib.sha256(b"continuityos.h3.process-identity.v1\x00" + wire).hexdigest()


def encode_fixture(plan: dict, observation: dict) -> tuple[bytes, bytes]:
    """Bind a copy of observation to the exact returned plan bytes; no mutation."""
    plan_bytes = _encode(plan)
    bound_observation = copy.deepcopy(observation)
    bound_observation["plan_sha256"] = hashlib.sha256(plan_bytes).hexdigest()
    return plan_bytes, _encode(bound_observation)


def build_fixture(phase: str = "task_close", outcome: str = "normal") -> tuple[dict, dict]:
    """Return an explicitly synthetic two-task lifecycle claim pair.

    task_close closes task-A while task-B remains active. uninstall closes both
    tasks, removes installation resources, and retains governance resources.
    A caller can remove all task-owned rows for a zero-task uninstall fixture.
    """
    if phase not in {"task_close", "uninstall"}:
        raise ValueError("unsupported fixture phase")
    if outcome not in {"normal", "cancelled", "killed"}:
        raise ValueError("unsupported fixture outcome")
    installation_id = "synthetic-installation"
    tasks = [
        {"task_id": "task-A", "disposition": "close", "outcome": outcome,
         "appcontainer_sid": "S-1-15-2-11-12-13-14-15-16-17"},
        {"task_id": "task-B", "disposition": "retain" if phase == "task_close" else "close",
         "outcome": None if phase == "task_close" else outcome,
         "appcontainer_sid": "S-1-15-2-21-22-23-24-25-26-27"},
    ]
    plan = {
        "schema": "continuityos.h3.lifecycle-plan/v1",
        "installation_id": installation_id,
        "source_commit": "1" * 40,
        "operation_id": "synthetic-operation-1",
        "phase": phase,
        "tasks": tasks,
        "resources": [],
    }
    observation = {
        "schema": "continuityos.h3.lifecycle-observation/v1",
        "plan_sha256": "0" * 64,
        "installation_id": installation_id,
        "source_commit": plan["source_commit"],
        "operation_id": plan["operation_id"],
        "phase": phase,
        "resources": [],
        "processes": [],
        "checks": [],
        "probes": [],
    }
    install_kinds = (
        "service_registration", "service_process", "service_profile",
        "profile_hive", "profile_registration", "install_storage",
    )
    governance_kinds = ("replay_store", "disclosure_journal", "ownership_journal")
    task_kinds = (
        "worker_process", "process_tree", "job", "handle_set", "ipc_endpoint",
        "private_storage", "appcontainer_profile",
    )
    identities = {}

    def add_resource(scope: str, owner: str, kind: str, state: str, process=None) -> None:
        resource_id = f"{owner}.{kind}"
        identity = _sha("synthetic-object:" + resource_id)
        if process is not None:
            pid, created, image, wait, exit_code = process
            identity = _fixture_process_identity(pid, created, image)
            observation["processes"].append({
                "resource_id": resource_id, "pid": pid,
                "creation_filetime": created, "image_sha256": image,
                "wait": wait, "exit_code": exit_code,
                "evidence_sha256": _sha("synthetic-process-evidence:" + resource_id),
            })
        identities[(owner, kind)] = identity
        plan["resources"].append({
            "resource_id": resource_id, "kind": kind, "owner_scope": scope,
            "owner_id": owner, "identity_sha256": identity,
        })
        observation["resources"].append({
            "resource_id": resource_id, "identity_sha256": identity,
            "state": state, "evidence_sha256": _sha("synthetic-resource-evidence:" + resource_id),
        })

    for kind in install_kinds:
        state = "present" if phase == "task_close" else "absent"
        process = None
        if kind == "service_process":
            process = (1001, "01dd000000001001", "a" * 64,
                       "running" if phase == "task_close" else "signaled",
                       None if phase == "task_close" else 0)
        add_resource("installation", installation_id, kind, state, process)
    for kind in governance_kinds:
        add_resource("governance", installation_id, kind, "present")
    for task, pid, created in ((tasks[0], 2001, "01dd000000002001"),
                               (tasks[1], 2002, "01dd000000002002")):
        closed = task["disposition"] == "close"
        for kind in task_kinds:
            process = None
            if kind == "worker_process":
                process = (pid, created, "b" * 64, "signaled" if closed else "running",
                           {"normal": 0, "cancelled": 1223, "killed": 0xC000013A}[outcome]
                           if closed else None)
            add_resource("task", task["task_id"], kind, "absent" if closed else "present", process)

    common_checks = (
        "ownership_bound", "inventory_complete", "owned_handles_closed", "ipc_quiescent",
        "task_storage_reconciled", "governance_retained", "no_unowned_mutation",
        "descendants_accounted",
    )
    phase_checks = (
        "worker_boundary_observed", "no_task_secret_in_shared_profile",
        "installation_unchanged", "peer_unchanged",
    ) if phase == "task_close" else (
        "service_registration_absent", "profile_delete_succeeded", "profile_hive_absent",
        "profile_registration_absent", "install_storage_absent",
    )
    observation["checks"] = [
        {"check_id": name, "result": "satisfied", "evidence_sha256": _sha("synthetic-check:" + name)}
        for name in common_checks + phase_checks
    ]
    if phase == "task_close":
        for actor in ("task-A", "task-B"):
            for target in ("task-A", "task-B"):
                for operation in ("read", "write"):
                    observation["probes"].append({
                        "actor_task_id": actor, "target_task_id": target,
                        "actor_process_identity_sha256": identities[(actor, "worker_process")],
                        "target_storage_identity_sha256": identities[(target, "private_storage")],
                        "operation": operation,
                        "outcome": "allowed" if actor == target else "access_denied",
                        "win32_error": 0 if actor == target else 5,
                        "evidence_sha256": _sha(f"synthetic-probe:{actor}:{target}:{operation}"),
                    })
    observation["plan_sha256"] = hashlib.sha256(_encode(plan)).hexdigest()
    return plan, observation


def _find(rows: list[dict], key: str, value: str) -> dict:
    return next(row for row in rows if row[key] == value)


def _resource(plan: dict, kind: str, owner: str = "synthetic-installation") -> dict:
    return next(row for row in plan["resources"] if row["kind"] == kind and row["owner_id"] == owner)


def _observed_resource(plan: dict, observation: dict, kind: str,
                       owner: str = "synthetic-installation") -> dict:
    return _find(observation["resources"], "resource_id", _resource(plan, kind, owner)["resource_id"])


def _process(plan: dict, observation: dict, kind: str, owner: str) -> dict:
    return _find(observation["processes"], "resource_id", _resource(plan, kind, owner)["resource_id"])


class LifecycleScenarioTests(unittest.TestCase):
    def assert_ceiling(self, result: dict) -> None:
        self.assertEqual(result["scope"], "OFFLINE_DECLARED_INVENTORY_ONLY")
        self.assertEqual(result["artifact_authenticity"], "UNVERIFIED")
        self.assertEqual(result["execution_provenance"], "UNVERIFIED")
        self.assertEqual(result["replay_protection"], "NOT_IMPLEMENTED")
        self.assertEqual(result["design_acceptance"], "NOT_ESTABLISHED")
        self.assertIs(result["production_can_execute"], False)
        for field in ("runtime_admission", "full_r7b1", "production_c0", "t11", "t12", "t40"):
            self.assertEqual(result[field], "HOLD", field)
        self.assertEqual(result["l37"], "PARKED")

    def check_complete(self, plan: dict, observation: dict) -> dict:
        result = reconcile(*encode_fixture(plan, observation))
        self.assertEqual(result["schema_status"], "VALID")
        self.assertEqual(result["settlement"], "MODEL_COMPLETE")
        self.assertEqual(result["findings"], [])
        self.assert_ceiling(result)
        return result

    def check_incomplete(self, plan: dict, observation: dict, code: str | None = None) -> dict:
        result = reconcile(*encode_fixture(plan, observation))
        self.assertEqual(result["schema_status"], "VALID")
        self.assertEqual(result["settlement"], "MODEL_INCOMPLETE")
        self.assertTrue(result["findings"])
        if code is not None:
            self.assertIn(code, {row["code"] for row in result["findings"]})
        self.assert_ceiling(result)
        return result

    def check_invalid(self, plan: dict, observation: dict, code: str | None = None) -> None:
        with self.assertRaises(LifecycleContractError) as caught:
            reconcile(*encode_fixture(plan, observation))
        if code is not None:
            self.assertEqual(str(caught.exception), code)

    def test_normal_cancelled_and_killed_task_close_retain_installation_and_peer(self):
        for outcome, expected_exit in (("normal", 0), ("cancelled", 1223), ("killed", 0xC000013A)):
            with self.subTest(outcome=outcome):
                plan, observation = build_fixture(outcome=outcome)
                result = self.check_complete(plan, observation)
                self.assertEqual(result["reported_process_exits"]["task-A.worker_process"], expected_exit)
                self.assertIsNone(result["reported_process_exits"]["task-B.worker_process"])
                retained = set(result["expected_retained_resources"])
                self.assertIn("synthetic-installation.service_profile", retained)
                self.assertIn("task-B.private_storage", retained)
                self.assertNotIn("task-A.private_storage", retained)
                self.assertEqual(retained, set(result["reported_retained_resources"]))
                matrix = {(r["actor_task_id"], r["target_task_id"], r["operation"])
                          for r in observation["probes"]}
                self.assertEqual(matrix, {(a, b, op) for a in ("task-A", "task-B")
                                          for b in ("task-A", "task-B") for op in ("read", "write")})

    def test_uninstall_with_tasks_removes_installation_but_retains_governance(self):
        for outcome in ("normal", "cancelled", "killed"):
            with self.subTest(outcome=outcome):
                plan, observation = build_fixture("uninstall", outcome)
                result = self.check_complete(plan, observation)
                self.assertEqual(result["expected_retained_resources"], [
                    "synthetic-installation.disclosure_journal", "synthetic-installation.ownership_journal",
                    "synthetic-installation.replay_store",
                ])
                self.assertEqual(observation["probes"], [])

    def test_uninstall_with_zero_tasks_is_explicit(self):
        plan, observation = build_fixture("uninstall")
        task_ids = {r["resource_id"] for r in plan["resources"] if r["owner_scope"] == "task"}
        plan["tasks"] = []
        plan["resources"] = [r for r in plan["resources"] if r["resource_id"] not in task_ids]
        for collection in ("resources", "processes"):
            observation[collection] = [r for r in observation[collection] if r["resource_id"] not in task_ids]
        self.check_complete(plan, observation)

    def test_reconciliation_and_binding_do_not_mutate_input_objects(self):
        plan, observation = build_fixture()
        before = copy.deepcopy((plan, observation))
        self.check_complete(plan, observation)
        self.assertEqual((plan, observation), before)

    def test_exact_bytes_are_bound_and_semantic_equivalence_does_not_hide_digest_mismatch(self):
        plan, observation = build_fixture()
        plan_bytes, observation_bytes = encode_fixture(plan, observation)
        result = reconcile(plan_bytes, observation_bytes)
        self.assertEqual(result["plan_sha256"], hashlib.sha256(plan_bytes).hexdigest())
        self.assertEqual(result["observation_sha256"], hashlib.sha256(observation_bytes).hexdigest())
        with self.assertRaisesRegex(LifecycleContractError, "^PLAN_DIGEST_MISMATCH$"):
            reconcile(plan_bytes + b"\n", observation_bytes)

    def test_context_replay_cannot_bind_a_different_operation_source_installation_or_phase(self):
        for field, changed in (("operation_id", "another-operation"), ("source_commit", "2" * 40),
                               ("installation_id", "another-installation"), ("phase", "uninstall")):
            with self.subTest(field=field):
                plan, observation = build_fixture()
                observation[field] = changed
                self.check_invalid(plan, observation, "CONTEXT_MISMATCH")

    def test_profile_scope_cannot_be_renamed_to_hide_retention(self):
        plan, observation = build_fixture()
        resource = _resource(plan, "appcontainer_profile", "task-A")
        resource["owner_scope"] = "installation"
        resource["owner_id"] = plan["installation_id"]
        self.check_invalid(plan, observation, "ENUM_VALUE")
        plan, observation = build_fixture()
        _observed_resource(plan, observation, "appcontainer_profile", "task-A")["state"] = "present"
        self.check_incomplete(plan, observation, "RESOURCE_STATE_UNSATISFIED")

    def test_installation_profile_retention_never_satisfies_uninstall(self):
        for kind in ("service_profile", "profile_hive", "profile_registration"):
            with self.subTest(kind=kind):
                plan, observation = build_fixture("uninstall")
                _observed_resource(plan, observation, kind)["state"] = "present"
                self.check_incomplete(plan, observation, "RESOURCE_STATE_UNSATISFIED")

    def test_failed_delete_api_is_incomplete_even_if_resources_are_reported_absent(self):
        plan, observation = build_fixture("uninstall")
        _find(observation["checks"], "check_id", "profile_delete_succeeded")["result"] = "failed"
        self.check_incomplete(plan, observation, "CHECK_UNSATISFIED")

    def test_deleted_replay_or_disclosure_or_ownership_history_is_not_clean_uninstall(self):
        for phase in ("task_close", "uninstall"):
            for kind in ("replay_store", "disclosure_journal", "ownership_journal"):
                with self.subTest(phase=phase, kind=kind):
                    plan, observation = build_fixture(phase)
                    _observed_resource(plan, observation, kind)["state"] = "absent"
                    self.check_incomplete(plan, observation, "RESOURCE_STATE_UNSATISFIED")

    def test_peer_mutation_or_task_secret_in_shared_profile_is_incomplete(self):
        for check_id in ("peer_unchanged", "no_task_secret_in_shared_profile", "worker_boundary_observed",
                         "no_unowned_mutation", "owned_handles_closed", "descendants_accounted"):
            with self.subTest(check_id=check_id):
                plan, observation = build_fixture()
                _find(observation["checks"], "check_id", check_id)["result"] = "failed"
                self.check_incomplete(plan, observation, "CHECK_UNSATISFIED")
        plan, observation = build_fixture()
        _observed_resource(plan, observation, "private_storage", "task-B")["state"] = "absent"
        self.check_incomplete(plan, observation, "RESOURCE_STATE_UNSATISFIED")

    def test_process_tree_job_handles_and_ipc_must_reconcile_separately(self):
        for kind in ("process_tree", "job", "handle_set", "ipc_endpoint", "private_storage"):
            with self.subTest(kind=kind):
                plan, observation = build_fixture()
                _observed_resource(plan, observation, kind, "task-A")["state"] = "present"
                self.check_incomplete(plan, observation, "RESOURCE_STATE_UNSATISFIED")

    def test_unobserved_resource_check_process_and_probe_stay_incomplete(self):
        for collection, field in (("resources", "state"), ("checks", "result"),
                                  ("processes", "wait"), ("probes", "outcome")):
            with self.subTest(collection=collection):
                plan, observation = build_fixture()
                row = observation[collection][0]
                row[field] = "unknown"
                row["evidence_sha256"] = None
                if collection == "processes":
                    row["exit_code"] = None
                if collection == "probes":
                    row["win32_error"] = None
                result = self.check_incomplete(plan, observation)
                if collection == "resources":
                    self.assertIn(row["resource_id"], result["reported_unknown_resources"])

    def test_nonzero_worker_exit_is_preserved_not_relabelled_as_successful_task(self):
        plan, observation = build_fixture()
        _process(plan, observation, "worker_process", "task-A")["exit_code"] = 37
        result = self.check_complete(plan, observation)
        self.assertEqual(result["reported_process_exits"]["task-A.worker_process"], 37)
        self.assertNotIn("task_succeeded", result)

    def test_pid_absence_timeout_or_running_never_equals_original_handle_signaled(self):
        for wait in ("pid_absent", "timeout", "running", "unknown"):
            with self.subTest(wait=wait):
                plan, observation = build_fixture()
                row = _process(plan, observation, "worker_process", "task-A")
                row["wait"] = wait
                row["exit_code"] = None
                self.check_incomplete(plan, observation, "PROCESS_LIFETIME_UNSATISFIED")

    def test_retained_service_and_peer_must_be_running(self):
        for kind, owner in (("service_process", "synthetic-installation"), ("worker_process", "task-B")):
            with self.subTest(owner=owner):
                plan, observation = build_fixture()
                row = _process(plan, observation, kind, owner)
                row["wait"], row["exit_code"] = "signaled", 0
                self.check_incomplete(plan, observation, "PROCESS_LIFETIME_UNSATISFIED")

    def test_pid_creation_and_image_substitution_break_exact_process_binding(self):
        for field, value in (("pid", 7777), ("creation_filetime", "01dd000000009999"),
                              ("image_sha256", "c" * 64)):
            with self.subTest(field=field):
                plan, observation = build_fixture()
                _process(plan, observation, "worker_process", "task-A")[field] = value
                self.check_invalid(plan, observation, "PROCESS_IDENTITY_MISMATCH")

    def test_distinct_resource_ids_cannot_alias_private_storage(self):
        plan, observation = build_fixture()
        _resource(plan, "private_storage", "task-B")["identity_sha256"] = _resource(
            plan, "private_storage", "task-A")["identity_sha256"]
        self.check_invalid(plan, observation, "RESOURCE_IDENTITY_ALIAS")

    def test_same_pid_creation_cannot_be_two_independent_processes(self):
        plan, observation = build_fixture()
        first = _process(plan, observation, "worker_process", "task-A")
        second = _process(plan, observation, "worker_process", "task-B")
        second["pid"], second["creation_filetime"] = first["pid"], first["creation_filetime"]
        second["image_sha256"] = "c" * 64
        identity = _fixture_process_identity(second["pid"], second["creation_filetime"], second["image_sha256"])
        _resource(plan, "worker_process", "task-B")["identity_sha256"] = identity
        _observed_resource(plan, observation, "worker_process", "task-B")["identity_sha256"] = identity
        for probe in observation["probes"]:
            if probe["actor_task_id"] == "task-B":
                probe["actor_process_identity_sha256"] = identity
        self.check_invalid(plan, observation, "PROCESS_PID_ALIAS")

    def test_prebound_service_and_peer_cannot_share_pid_by_claiming_different_creation(self):
        plan, observation = build_fixture()
        service = _process(plan, observation, "service_process", "synthetic-installation")
        peer = _process(plan, observation, "worker_process", "task-B")
        self.assertEqual((service["wait"], peer["wait"]), ("running", "running"))
        self.assertNotEqual(service["creation_filetime"], peer["creation_filetime"])
        self.assertNotEqual(service["image_sha256"], peer["image_sha256"])
        peer["pid"] = service["pid"]
        identity = _fixture_process_identity(peer["pid"], peer["creation_filetime"], peer["image_sha256"])
        _resource(plan, "worker_process", "task-B")["identity_sha256"] = identity
        _observed_resource(plan, observation, "worker_process", "task-B")["identity_sha256"] = identity
        for probe in observation["probes"]:
            if probe["actor_task_id"] == "task-B":
                probe["actor_process_identity_sha256"] = identity
        self.check_invalid(plan, observation, "PROCESS_PID_ALIAS")

    def test_shared_task_package_identity_does_not_prove_isolation(self):
        plan, observation = build_fixture()
        plan["tasks"][1]["appcontainer_sid"] = plan["tasks"][0]["appcontainer_sid"]
        self.check_invalid(plan, observation, "SHARED_TASK_PACKAGE_SID")

    def test_probe_is_bound_to_exact_actor_process_and_target_storage(self):
        for field, code in (("actor_process_identity_sha256", "PROBE_ACTOR_MISMATCH"),
                             ("target_storage_identity_sha256", "PROBE_TARGET_MISMATCH")):
            with self.subTest(field=field):
                plan, observation = build_fixture()
                observation["probes"][0][field] = "f" * 64
                self.check_invalid(plan, observation, code)

    def test_every_peer_read_write_direction_requires_denial(self):
        for actor, target in (("task-A", "task-B"), ("task-B", "task-A")):
            for operation in ("read", "write"):
                with self.subTest(actor=actor, target=target, operation=operation):
                    plan, observation = build_fixture()
                    row = next(r for r in observation["probes"] if
                               (r["actor_task_id"], r["target_task_id"], r["operation"]) == (actor, target, operation))
                    row["outcome"], row["win32_error"] = "allowed", 0
                    self.check_incomplete(plan, observation, "ACCESS_PROBE_UNSATISFIED")

    def test_both_self_read_write_controls_must_work(self):
        for actor in ("task-A", "task-B"):
            for operation in ("read", "write"):
                with self.subTest(actor=actor, operation=operation):
                    plan, observation = build_fixture()
                    row = next(r for r in observation["probes"] if
                               (r["actor_task_id"], r["target_task_id"], r["operation"]) == (actor, actor, operation))
                    row["outcome"], row["win32_error"] = "access_denied", 5
                    self.check_incomplete(plan, observation, "ACCESS_PROBE_UNSATISFIED")

    def test_error_32_missing_target_or_setup_failure_is_not_access_denial(self):
        for error in (2, 3, 32, 87, 1460):
            with self.subTest(error=error):
                plan, observation = build_fixture()
                row = next(r for r in observation["probes"] if r["actor_task_id"] != r["target_task_id"])
                row["win32_error"] = error
                self.check_invalid(plan, observation, "PROBE_ERROR")
                row["outcome"] = "setup_failed"
                self.check_incomplete(plan, observation, "ACCESS_PROBE_UNSATISFIED")

    def test_missing_probe_process_check_or_resource_is_invalid_not_success(self):
        for collection, code in (("resources", "RESOURCE_SET"), ("processes", "PROCESS_SET"),
                                  ("checks", "CHECK_SET"), ("probes", "PROBE_SET")):
            with self.subTest(collection=collection):
                plan, observation = build_fixture()
                observation[collection].pop()
                self.check_invalid(plan, observation, code)

    def test_incomplete_declared_inventory_cannot_hide_missing_observation(self):
        for kind, owner in (("service_profile", "synthetic-installation"),
                             ("ownership_journal", "synthetic-installation"),
                             ("appcontainer_profile", "task-A"), ("process_tree", "task-A")):
            with self.subTest(kind=kind):
                plan, observation = build_fixture()
                resource_id = _resource(plan, kind, owner)["resource_id"]
                plan["resources"] = [r for r in plan["resources"] if r["resource_id"] != resource_id]
                observation["resources"] = [r for r in observation["resources"] if r["resource_id"] != resource_id]
                self.check_invalid(plan, observation, "MISSING_REQUIRED_RESOURCE")

    def test_duplicate_rows_cannot_fill_the_inventory_or_matrix(self):
        for collection, code in (("resources", "RESOURCE_SET"), ("processes", "PROCESS_SET"),
                                  ("checks", "DUPLICATE_CHECK"), ("probes", "PROBE_SET")):
            with self.subTest(collection=collection):
                plan, observation = build_fixture()
                observation[collection][-1] = copy.deepcopy(observation[collection][0])
                self.check_invalid(plan, observation, code)

    def test_foreign_resource_owner_and_identity_do_not_bind(self):
        plan, observation = build_fixture()
        _resource(plan, "private_storage", "task-A")["owner_id"] = "unknown-task"
        self.check_invalid(plan, observation, "RESOURCE_OWNER")
        plan, observation = build_fixture()
        observation["resources"][0]["identity_sha256"] = "f" * 64
        self.check_invalid(plan, observation, "RESOURCE_IDENTITY_MISMATCH")

    def test_task_dispositions_require_a_live_peer_and_uninstall_requires_all_closed(self):
        plan, observation = build_fixture()
        plan["tasks"][1]["disposition"], plan["tasks"][1]["outcome"] = "close", "normal"
        self.check_invalid(plan, observation, "TWO_TASK_CONTROL_REQUIRED")
        plan, observation = build_fixture("uninstall")
        plan["tasks"][1]["disposition"], plan["tasks"][1]["outcome"] = "retain", None
        self.check_invalid(plan, observation, "UNINSTALL_ACTIVE_TASK")

    def test_known_observations_require_a_well_formed_evidence_reference(self):
        for collection in ("resources", "processes", "checks", "probes"):
            for reference in (None, "", "F" * 64, True):
                with self.subTest(collection=collection, reference=reference):
                    plan, observation = build_fixture()
                    observation[collection][0]["evidence_sha256"] = reference
                    self.check_invalid(plan, observation, "STRING_FORMAT")

    def test_unknown_and_null_are_not_implicit_defaults(self):
        for phase in ("task_close", "uninstall"):
            for collection, field in (("resources", "state"), ("checks", "result"), ("processes", "wait")):
                with self.subTest(phase=phase, collection=collection):
                    plan, observation = build_fixture(phase)
                    observation[collection][0][field] = None
                    self.check_invalid(plan, observation, "ENUM_VALUE")

    def test_exit_code_must_be_observed_only_after_signaled_wait_and_be_a_dword(self):
        for wait, value in (("pid_absent", 0), ("timeout", 0), ("running", 0), ("unknown", 0),
                             ("signaled", None), ("signaled", True), ("signaled", -1),
                             ("signaled", 0x100000000), ("signaled", 0.0)):
            with self.subTest(wait=wait, value=value):
                plan, observation = build_fixture()
                row = _process(plan, observation, "worker_process", "task-A")
                row["wait"], row["exit_code"] = wait, value
                self.check_invalid(plan, observation)

    def test_bool_cannot_masquerade_as_pid_or_win32_error(self):
        for field, collection, value in (("pid", "processes", True), ("win32_error", "probes", False)):
            with self.subTest(field=field):
                plan, observation = build_fixture()
                observation[collection][0][field] = value
                self.check_invalid(plan, observation)

    def test_closed_schemas_reject_added_authority_flags_or_omitted_fields(self):
        for target_name in ("plan", "observation", "task", "resource", "process", "check", "probe"):
            for mutation in ("add", "remove"):
                with self.subTest(target=target_name, mutation=mutation):
                    plan, observation = build_fixture()
                    target = {"plan": plan, "observation": observation, "task": plan["tasks"][0],
                              "resource": plan["resources"][0], "process": observation["processes"][0],
                              "check": observation["checks"][0], "probe": observation["probes"][0]}[target_name]
                    if mutation == "add":
                        target["production_can_execute"] = True
                    else:
                        target.pop(next(iter(target)))
                    self.check_invalid(plan, observation, "OBJECT_FIELDS")

    def test_legacy_or_unknown_schema_cannot_import_an_old_result(self):
        for target in ("plan", "observation"):
            plan, observation = build_fixture()
            (plan if target == "plan" else observation)["schema"] = "continuityos.h3.profile-isolation/v1"
            self.check_invalid(plan, observation, "PLAN_VERSION" if target == "plan" else "OBSERVATION_VERSION")


class LifecycleParsingTests(unittest.TestCase):
    def test_duplicate_json_members_at_top_level_and_nested_are_rejected(self):
        plan, observation = build_fixture()
        plan_bytes, observation_bytes = encode_fixture(plan, observation)
        duplicate_plan = b'{"phase":"task_close",' + plan_bytes[1:]
        duplicate_observation = b'{"phase":"task_close",' + observation_bytes[1:]
        nested_duplicate = observation_bytes.replace(b'"result":"satisfied"',
                                                     b'"result":"failed","result":"satisfied"', 1)
        for candidate_plan, candidate_observation in ((duplicate_plan, observation_bytes),
                                                       (plan_bytes, duplicate_observation),
                                                       (plan_bytes, nested_duplicate)):
            with self.subTest(candidate=(candidate_plan[:25], candidate_observation[:25])):
                with self.assertRaisesRegex(LifecycleContractError, "^DUPLICATE_JSON_FIELD$"):
                    reconcile(candidate_plan, candidate_observation)

    def test_invalid_utf8_nonfinite_numbers_and_nonobject_json_are_rejected(self):
        plan, observation = build_fixture()
        plan_bytes, observation_bytes = encode_fixture(plan, observation)
        for bad in (b"\xff", b"{", b"[]", b"null", b"NaN", b"Infinity", b"-Infinity"):
            for is_plan in (True, False):
                with self.subTest(bad=bad, is_plan=is_plan):
                    with self.assertRaises(LifecycleContractError):
                        reconcile(bad if is_plan else plan_bytes, observation_bytes if is_plan else bad)

    def test_byte_boundaries_and_exact_bytes_type_are_enforced(self):
        plan_bytes, observation_bytes = encode_fixture(*build_fixture())
        class BytesSubclass(bytes):
            pass
        for bad in (None, "{}", bytearray(b"{}"), BytesSubclass(b"{}"), b"", b" " * (128 * 1024 + 1)):
            with self.subTest(type=type(bad).__name__):
                with self.assertRaisesRegex(LifecycleContractError, "^INPUT_BYTES_LIMIT$"):
                    reconcile(bad, observation_bytes)
        with self.assertRaisesRegex(LifecycleContractError, "^INPUT_BYTES_LIMIT$"):
            reconcile(plan_bytes, b" " * (256 * 1024 + 1))

    def test_process_identity_matches_public_domain_separated_definition(self):
        expected = hashlib.sha256(
            b'continuityos.h3.process-identity.v1\x00[1041,"01dd000000001001","'
            + b"d" * 64 + b'"]'
        ).hexdigest()
        self.assertEqual(process_identity_sha256(1041, "01dd000000001001", "d" * 64), expected)
        for pid, creation, image in ((True, "01dd000000001001", "d" * 64),
                                      (0, "01dd000000001001", "d" * 64),
                                      (1, "0" * 16, "d" * 64),
                                      (1, "01DD000000001001", "d" * 64),
                                      (1, "01dd000000001001", "D" * 64)):
            with self.subTest(pid=pid, creation=creation, image=image):
                with self.assertRaises(LifecycleContractError):
                    process_identity_sha256(pid, creation, image)

    def test_sid_noncanonical_or_out_of_range_components_are_rejected(self):
        for sid in ("S-1-15-2-01-12-13-14-15-16-17", "S-1-15-2-4294967296-12-13-14-15-16-17",
                     "S-1-15-2-11-12-13-14-15-16", "S-1-5-80-11-12-13-14-15"):
            with self.subTest(sid=sid):
                plan, observation = build_fixture()
                plan["tasks"][0]["appcontainer_sid"] = sid
                with self.assertRaises(LifecycleContractError):
                    reconcile(*encode_fixture(plan, observation))


class LifecycleCliTests(unittest.TestCase):
    def run_cli(self, mode: str) -> dict:
        plan, observation = build_fixture()
        if mode == "incomplete":
            _find(observation["checks"], "check_id", "ownership_bound")["result"] = "unknown"
        plan_bytes, observation_bytes = encode_fixture(plan, observation)
        if mode == "invalid":
            observation_bytes = b'{"unexpected":true}'
        with tempfile.TemporaryDirectory(prefix="cos-c11-synthetic-") as temp:
            directory = Path(temp)
            plan_path = directory / "plan.json"
            observation_path = directory / "observation.json"
            plan_path.write_bytes(plan_bytes)
            observation_path.write_bytes(observation_bytes)
            before = {p.name: p.read_bytes() for p in directory.iterdir()}
            process = subprocess.run(
                [sys.executable, "-B", "-m", "continuityos.h3.lifecycle_contract", "--plan", str(plan_path),
                 "--observation", str(observation_path)],
                cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=15,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, check=False,
            )
            self.assertEqual(process.returncode, {"complete": 0, "incomplete": 1, "invalid": 2}[mode], process.stderr)
            self.assertEqual(process.stderr, "")
            self.assertEqual(len(process.stdout.splitlines()), 1)
            report = json.loads(process.stdout)
            self.assertEqual(report["runtime_admission"], "HOLD")
            self.assertIs(report["production_can_execute"], False)
            self.assertEqual({p.name: p.read_bytes() for p in directory.iterdir()}, before)
            return report

    def test_cli_complete_emits_one_json_report_and_exit_zero_without_changing_inputs(self):
        self.assertEqual(self.run_cli("complete")["settlement"], "MODEL_COMPLETE")

    def test_cli_incomplete_emits_one_json_report_and_exit_one_without_changing_inputs(self):
        self.assertEqual(self.run_cli("incomplete")["settlement"], "MODEL_INCOMPLETE")

    def test_cli_invalid_emits_one_json_report_and_exit_two_without_changing_inputs(self):
        self.assertEqual(self.run_cli("invalid")["schema_status"], "INVALID")

    def test_cli_missing_input_uses_fixed_error_code_without_leaking_the_path(self):
        with tempfile.TemporaryDirectory(prefix="cos-c11-missing-") as temp:
            missing = Path(temp) / "synthetic-private-path.json"
            process = subprocess.run(
                [sys.executable, "-B", "-m", "continuityos.h3.lifecycle_contract", "--plan", str(missing),
                 "--observation", str(missing)],
                cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=15,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, check=False,
            )
            self.assertEqual(process.returncode, 2)
            self.assertEqual(process.stderr, "")
            self.assertNotIn(str(missing), process.stdout)
            report = json.loads(process.stdout)
            self.assertEqual(report["error"], "INPUT_READ_ERROR")
            self.assertIs(report["production_can_execute"], False)
            self.assertEqual(list(Path(temp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
