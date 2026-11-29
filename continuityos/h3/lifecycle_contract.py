"""C11 bounded OFFLINE reconciliation of a separate lifecycle proposal.

Inputs are untrusted claims. This module does not query Windows, authenticate
evidence, consume a replay nonce, grant authority, or remove any resource.
MODEL_COMPLETE means only that the supplied claims meet this narrow model.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from typing import Any

PLAN_SCHEMA = "continuityos.h3.lifecycle-plan/v1"
OBSERVATION_SCHEMA = "continuityos.h3.lifecycle-observation/v1"
RESULT_SCHEMA = "continuityos.h3.lifecycle-reconciliation/v1"
# Provisional parser/work budgets for this offline experiment, not OS deadlines.
MAX_PLAN_BYTES = 128 * 1024
MAX_OBSERVATION_BYTES = 256 * 1024
MAX_RESOURCES = 128
MAX_TASKS = 16

INSTALLATION_KINDS = frozenset({
    "service_registration", "service_process", "service_profile",
    "profile_hive", "profile_registration", "install_storage",
})
GOVERNANCE_KINDS = frozenset({"replay_store", "disclosure_journal", "ownership_journal"})
TASK_KINDS = frozenset({
    "worker_process", "process_tree", "job", "handle_set", "ipc_endpoint",
    "private_storage", "appcontainer_profile",
})
COMMON_CHECKS = frozenset({
    "ownership_bound", "inventory_complete", "owned_handles_closed",
    "ipc_quiescent", "task_storage_reconciled", "governance_retained",
    "no_unowned_mutation", "descendants_accounted",
})
TASK_CHECKS = COMMON_CHECKS | frozenset({
    "worker_boundary_observed", "no_task_secret_in_shared_profile",
    "installation_unchanged", "peer_unchanged",
})
UNINSTALL_CHECKS = COMMON_CHECKS | frozenset({
    "service_registration_absent", "profile_delete_succeeded",
    "profile_hive_absent", "profile_registration_absent", "install_storage_absent",
})

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_FILETIME = re.compile(r"[0-9a-f]{16}\Z")
_PACKAGE_SID = re.compile(r"S-1-15-2-(?:[0-9]+-){6}[0-9]+\Z")


class LifecycleContractError(ValueError):
    """A closed schema or cross-input binding is invalid; code contains no data."""


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise LifecycleContractError(code)


def _duplicate_free(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        _require(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def _constant(_: str) -> None:
    raise LifecycleContractError("NONFINITE_NUMBER")


def _decode(data: bytes, limit: int) -> Any:
    _require(type(data) is bytes and 0 < len(data) <= limit, "INPUT_BYTES_LIMIT")
    try:
        return json.loads(data.decode("utf-8", errors="strict"),
                          object_pairs_hook=_duplicate_free, parse_constant=_constant)
    except LifecycleContractError:
        raise
    except (ValueError, UnicodeError, RecursionError, OverflowError) as exc:
        raise LifecycleContractError("MALFORMED_JSON") from exc


def _object(value: Any, keys: set[str]) -> dict[str, Any]:
    _require(type(value) is dict and set(value) == keys, "OBJECT_FIELDS")
    return value


def _text(value: Any, pattern: re.Pattern[str]) -> str:
    _require(type(value) is str and len(value) <= 184
             and pattern.fullmatch(value) is not None, "STRING_FORMAT")
    return value


def _enum(value: Any, choices: set[str] | frozenset[str]) -> str:
    _require(type(value) is str and value in choices, "ENUM_VALUE")
    return value


def _integer(value: Any, low: int, high: int) -> int:
    _require(type(value) is int and low <= value <= high, "INTEGER_RANGE")
    return value


def _rows(value: Any, limit: int) -> list[Any]:
    _require(type(value) is list and len(value) <= limit, "ARRAY_LIMIT")
    return value


def _reference(value: Any, *, unknown: bool = False) -> None:
    if value is None and unknown:
        return
    _text(value, _SHA)


def process_identity_sha256(pid: int, creation_filetime: str, image_sha256: str) -> str:
    """Public consistency digest; not proof that a process existed or ran."""
    _integer(pid, 1, 0xFFFFFFFF)
    _text(creation_filetime, _FILETIME)
    _require(creation_filetime != "0" * 16, "ZERO_CREATION_TIME")
    _text(image_sha256, _SHA)
    payload = json.dumps([pid, creation_filetime, image_sha256], separators=(",", ":"))
    return hashlib.sha256(b"continuityos.h3.process-identity.v1\x00" + payload.encode("ascii")).hexdigest()


def _plan(data: bytes) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    plan = _object(_decode(data, MAX_PLAN_BYTES), {
        "schema", "installation_id", "source_commit", "operation_id", "phase",
        "tasks", "resources",
    })
    _require(plan["schema"] == PLAN_SCHEMA, "PLAN_VERSION")
    for key in ("installation_id", "operation_id"):
        _text(plan[key], _ID)
    _text(plan["source_commit"], _COMMIT)
    phase = _enum(plan["phase"], {"task_close", "uninstall"})
    tasks: dict[str, Any] = {}
    package_sids: set[str] = set()
    for task in _rows(plan["tasks"], MAX_TASKS):
        _object(task, {"task_id", "disposition", "outcome", "appcontainer_sid"})
        task_id = _text(task["task_id"], _ID)
        _require(task_id not in tasks and task_id != plan["installation_id"], "TASK_ID_COLLISION")
        disposition = _enum(task["disposition"], {"close", "retain"})
        if disposition == "close":
            _enum(task["outcome"], {"normal", "cancelled", "killed"})
        else:
            _require(task["outcome"] is None, "RETAINED_TASK_OUTCOME")
        sid = _text(task["appcontainer_sid"], _PACKAGE_SID)
        parts = sid.split("-")[4:]
        _require(all(str(int(part)) == part and int(part) <= 0xFFFFFFFF for part in parts),
                 "PACKAGE_SID_COMPONENT")
        _require(sid not in package_sids, "SHARED_TASK_PACKAGE_SID")
        package_sids.add(sid)
        tasks[task_id] = task
    if phase == "task_close":
        _require(len(tasks) == 2 and sorted(t["disposition"] for t in tasks.values())
                 == ["close", "retain"], "TWO_TASK_CONTROL_REQUIRED")
    else:
        _require(all(t["disposition"] == "close" for t in tasks.values()), "UNINSTALL_ACTIVE_TASK")

    resources: dict[str, Any] = {}
    resource_identities: set[str] = set()
    inventory: dict[tuple[str, str], set[str]] = {
        ("installation", plan["installation_id"]): set(),
        ("governance", plan["installation_id"]): set(),
        **{("task", task_id): set() for task_id in tasks},
    }
    for resource in _rows(plan["resources"], MAX_RESOURCES):
        _object(resource, {"resource_id", "kind", "owner_scope", "owner_id", "identity_sha256"})
        resource_id = _text(resource["resource_id"], _ID)
        _require(resource_id not in resources, "DUPLICATE_RESOURCE")
        scope = _enum(resource["owner_scope"], {"installation", "task", "governance"})
        owner_id = _text(resource["owner_id"], _ID)
        _require((scope, owner_id) in inventory, "RESOURCE_OWNER")
        allowed = {"installation": INSTALLATION_KINDS, "governance": GOVERNANCE_KINDS,
                   "task": TASK_KINDS}[scope]
        kind = _enum(resource["kind"], allowed)
        _require(kind not in inventory[(scope, owner_id)], "DUPLICATE_RESOURCE_KIND")
        inventory[(scope, owner_id)].add(kind)
        identity = _text(resource["identity_sha256"], _SHA)
        _require(identity not in resource_identities, "RESOURCE_IDENTITY_ALIAS")
        resource_identities.add(identity)
        resources[resource_id] = resource
    for (scope, _), kinds in inventory.items():
        required = {"installation": INSTALLATION_KINDS, "governance": GOVERNANCE_KINDS,
                    "task": TASK_KINDS}[scope]
        _require(required <= kinds, "MISSING_REQUIRED_RESOURCE")
    return plan, tasks, resources


def reconcile(plan_data: bytes, observation_data: bytes) -> dict[str, Any]:
    """Compare exact separate input bytes; return claims-only settlement status.

    Invalid schemas/bindings raise LifecycleContractError. Well-formed failed or
    unobserved checks remain explicit MODEL_INCOMPLETE results. A forged but
    internally consistent pair can pass this model: authenticity stays UNVERIFIED.
    """
    plan, tasks, resources = _plan(plan_data)
    observation = _object(_decode(observation_data, MAX_OBSERVATION_BYTES), {
        "schema", "plan_sha256", "installation_id", "source_commit", "operation_id",
        "phase", "resources", "processes", "checks", "probes",
    })
    _require(observation["schema"] == OBSERVATION_SCHEMA, "OBSERVATION_VERSION")
    _require(_text(observation["plan_sha256"], _SHA) == hashlib.sha256(plan_data).hexdigest(),
             "PLAN_DIGEST_MISMATCH")
    for key in ("installation_id", "operation_id", "source_commit", "phase"):
        _require(type(observation[key]) is str and observation[key] == plan[key], "CONTEXT_MISMATCH")
    findings: list[dict[str, str]] = []

    def issue(code: str, subject: str) -> None:
        findings.append({"code": code, "subject": subject})

    def expected_state(resource: dict[str, Any]) -> str:
        if resource["owner_scope"] == "governance":
            return "present"
        if resource["owner_scope"] == "installation":
            return "present" if plan["phase"] == "task_close" else "absent"
        return "absent" if tasks[resource["owner_id"]]["disposition"] == "close" else "present"

    observed: dict[str, Any] = {}
    for row in _rows(observation["resources"], MAX_RESOURCES):
        _object(row, {"resource_id", "identity_sha256", "state", "evidence_sha256"})
        resource_id = _text(row["resource_id"], _ID)
        _require(resource_id in resources and resource_id not in observed, "RESOURCE_SET")
        _require(_text(row["identity_sha256"], _SHA) == resources[resource_id]["identity_sha256"],
                 "RESOURCE_IDENTITY_MISMATCH")
        state = _enum(row["state"], {"present", "absent", "unknown"})
        _reference(row["evidence_sha256"], unknown=state == "unknown")
        observed[resource_id] = row
        if state != expected_state(resources[resource_id]):
            issue("RESOURCE_STATE_UNSATISFIED", resource_id)
    _require(observed.keys() == resources.keys(), "RESOURCE_SET")

    process_resources = {key: value for key, value in resources.items()
                         if value["kind"] in {"worker_process", "service_process"}}
    processes: dict[str, Any] = {}
    process_pids: set[int] = set()
    for row in _rows(observation["processes"], MAX_TASKS + 1):
        _object(row, {"resource_id", "pid", "creation_filetime", "image_sha256",
                      "wait", "exit_code", "evidence_sha256"})
        resource_id = _text(row["resource_id"], _ID)
        _require(resource_id in process_resources and resource_id not in processes, "PROCESS_SET")
        identity = process_identity_sha256(row["pid"], row["creation_filetime"], row["image_sha256"])
        _require(identity == process_resources[resource_id]["identity_sha256"], "PROCESS_IDENTITY_MISMATCH")
        # This bounded inventory is bound while its processes coexist, before
        # cleanup. A reused PID belongs to a new operation, not another row.
        _require(row["pid"] not in process_pids, "PROCESS_PID_ALIAS")
        process_pids.add(row["pid"])
        wait = _enum(row["wait"], {"signaled", "running", "pid_absent", "timeout", "unknown"})
        if wait == "signaled":
            _integer(row["exit_code"], 0, 0xFFFFFFFF)
        else:
            _require(row["exit_code"] is None, "UNOBSERVED_EXIT")
        _reference(row["evidence_sha256"], unknown=wait == "unknown")
        required_wait = "signaled" if expected_state(process_resources[resource_id]) == "absent" else "running"
        if wait != required_wait:
            issue("PROCESS_LIFETIME_UNSATISFIED", resource_id)
        processes[resource_id] = row
    _require(processes.keys() == process_resources.keys(), "PROCESS_SET")

    required_checks = TASK_CHECKS if plan["phase"] == "task_close" else UNINSTALL_CHECKS
    checks: set[str] = set()
    for row in _rows(observation["checks"], len(required_checks)):
        _object(row, {"check_id", "result", "evidence_sha256"})
        check_id = _enum(row["check_id"], required_checks)
        _require(check_id not in checks, "DUPLICATE_CHECK")
        checks.add(check_id)
        result = _enum(row["result"], {"satisfied", "failed", "unknown"})
        _reference(row["evidence_sha256"], unknown=result == "unknown")
        if result != "satisfied":
            issue("CHECK_UNSATISFIED", check_id)
    _require(checks == required_checks, "CHECK_SET")

    # This model covers only the declared file read/write matrix. IPC, registry,
    # process-memory and installation access require separate native evidence.
    expected_probes = {(actor, target, operation) for actor in tasks for target in tasks
                       for operation in ("read", "write")} if plan["phase"] == "task_close" else set()
    task_resources = {(r["owner_id"], r["kind"]): r for r in resources.values()
                      if r["owner_scope"] == "task"}
    probes: set[tuple[str, str, str]] = set()
    for row in _rows(observation["probes"], 8):
        _object(row, {"actor_task_id", "target_task_id", "operation", "outcome",
                      "actor_process_identity_sha256", "target_storage_identity_sha256",
                      "win32_error", "evidence_sha256"})
        actor = _text(row["actor_task_id"], _ID)
        target = _text(row["target_task_id"], _ID)
        operation = _enum(row["operation"], {"read", "write"})
        key = (actor, target, operation)
        _require(key in expected_probes and key not in probes, "PROBE_SET")
        _require(_text(row["actor_process_identity_sha256"], _SHA)
                 == task_resources[(actor, "worker_process")]["identity_sha256"], "PROBE_ACTOR_MISMATCH")
        _require(_text(row["target_storage_identity_sha256"], _SHA)
                 == task_resources[(target, "private_storage")]["identity_sha256"], "PROBE_TARGET_MISMATCH")
        probes.add(key)
        outcome = _enum(row["outcome"], {"allowed", "access_denied", "setup_failed", "unknown"})
        if outcome == "allowed":
            _require(type(row["win32_error"]) is int and row["win32_error"] == 0, "PROBE_ERROR")
        elif outcome == "access_denied":
            _require(type(row["win32_error"]) is int and row["win32_error"] == 5, "PROBE_ERROR")
        elif outcome == "setup_failed":
            _integer(row["win32_error"], 1, 0xFFFFFFFF)
        else:
            _require(row["win32_error"] is None, "PROBE_ERROR")
        _reference(row["evidence_sha256"], unknown=outcome == "unknown")
        expected_outcome = "allowed" if actor == target else "access_denied"
        if outcome != expected_outcome:
            issue("ACCESS_PROBE_UNSATISFIED", ":".join(key))
    _require(probes == expected_probes, "PROBE_SET")

    complete = not findings
    return {
        "schema": RESULT_SCHEMA,
        "schema_status": "VALID",
        "settlement": "MODEL_COMPLETE" if complete else "MODEL_INCOMPLETE",
        "scope": "OFFLINE_DECLARED_INVENTORY_ONLY",
        "phase": plan["phase"],
        "installation_id": plan["installation_id"],
        "operation_id": plan["operation_id"],
        "plan_sha256": hashlib.sha256(plan_data).hexdigest(),
        "observation_sha256": hashlib.sha256(observation_data).hexdigest(),
        "expected_retained_resources": sorted(key for key, value in resources.items()
                                               if expected_state(value) == "present"),
        "reported_retained_resources": sorted(key for key, value in observed.items() if value["state"] == "present"),
        "reported_unknown_resources": sorted(key for key, value in observed.items() if value["state"] == "unknown"),
        "reported_process_exits": {key: value["exit_code"] for key, value in sorted(processes.items())},
        "findings": sorted(findings, key=lambda finding: (finding["code"], finding["subject"])),
        "artifact_authenticity": "UNVERIFIED",
        "execution_provenance": "UNVERIFIED",
        "replay_protection": "NOT_IMPLEMENTED",
        "design_acceptance": "NOT_ESTABLISHED",
        "runtime_admission": "HOLD",
        "production_can_execute": False,
        "full_r7b1": "HOLD", "production_c0": "HOLD",
        "t11": "HOLD", "t12": "HOLD", "t40": "HOLD", "l37": "PARKED",
    }


def main(argv: list[str] | None = None) -> int:
    """Read two bounded files and emit a report; never execute input paths/code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--observation", required=True)
    args = parser.parse_args(argv)
    try:
        with open(args.plan, "rb") as stream:
            plan_data = stream.read(MAX_PLAN_BYTES + 1)
        with open(args.observation, "rb") as stream:
            observation_data = stream.read(MAX_OBSERVATION_BYTES + 1)
        result = reconcile(plan_data, observation_data)
    except (OSError, LifecycleContractError) as exc:
        code = str(exc) if isinstance(exc, LifecycleContractError) else "INPUT_READ_ERROR"
        print(json.dumps({"schema": RESULT_SCHEMA, "schema_status": "INVALID",
                          "error": code, "scope": "OFFLINE_DECLARED_INVENTORY_ONLY",
                          "runtime_admission": "HOLD", "production_can_execute": False}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["settlement"] == "MODEL_COMPLETE" else 1


if __name__ == "__main__":
    sys.exit(main())
