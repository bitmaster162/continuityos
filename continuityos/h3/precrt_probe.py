"""Validate one C15 pre-CRT custom-entry observation trace without executing it.

An observed marker belongs only to the custom-entry companion image. Missing
markers do not identify a module or establish a loader root cause.
This parser checks consistency; it does not authenticate a trace or its origin.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from typing import Any

from . import task_lifecycle_lab as base

RESULT_SCHEMA = "continuityos.h3.precrt-probe-trace/v1"
MARKER_EXIT_CODE = 49474
WAIT_BUDGET_MS = 6000
MAX_RAW_BYTES = base.MAX_RAW_BYTES
MAX_EVENTS = 32
_TASKS = ("A", "B")
_ORDER = (
    ("start",), ("profile", "A"), ("profile", "B"),
    ("storage", "A", "before_probes"), ("storage", "B", "before_probes"),
    ("process", "A", "initial"), ("process", "B", "initial"),
    ("precrt_observation", "A"), ("precrt_observation", "B"),
    ("precrt_cleanup_boundary",), ("cleanup", "A"), ("cleanup", "B"), ("finish",),
)
_SCHEMAS = {name: dict(base._SCHEMAS[name]) for name in
            ("start", "profile", "storage", "process", "cleanup", "finish", "error")}
_SCHEMAS["start"].update(
    schema="=continuityos.h3.precrt-probe-native/v1", case="=precrt",
    controller_image_sha256="hex64", marker_exit_code="u32", wait_budget_ms="u32",
    probe_stage="=custom_pe_entry", crt_bypassed="bool", link_entrypoint="=h3_precrt_entry")
_SCHEMAS["storage"]["phase"] = "=before_probes"
_SCHEMAS["process"]["phase"] = "=initial"
_SCHEMAS["finish"].update(
    case="=precrt", status=frozenset({"C15_PRECRT_PROBE_COMPLETE", "C15_PRECRT_PROBE_INCOMPLETE"}),
    precrt_observations="u32", marker_count="u32")
_SCHEMAS["precrt_observation"] = {
    "task": frozenset(_TASKS), "pid": "u32nz", "image_sha256": "hex64",
    "wait_budget_ms": "u32", "effective_wait_ms": "u32", "wait_result": "u32",
    "wait_error_valid": "bool", "wait_error": "u32", "exit_query_ok": "bool",
    "exit_code": "u32", "exit_code_hex": "hex8", "exit_query_error": "u32",
    "creation_bound": "bool", "bound_creation_filetime": "hex16",
    "times_query_ok": "bool", "observed_creation_filetime": "hex16",
    "creation_matches": "bool", "times_query_error": "u32", "pre_termination": "bool",
    "marker_observed": "bool", "observation_elapsed_ms": "u64",
}
_SCHEMAS["precrt_cleanup_boundary"] = {
    "observations_recorded": "u32", "host_termination_may_follow": "bool",
}
_require = base._require
_Issue = base._TraceIssue


def _scalar(value: Any, rule: Any) -> bool:
    if rule == "hex8":
        return type(value) is str and re.fullmatch(r"[0-9a-f]{8}", value) is not None
    return base._valid_scalar(value, rule)


def _report(raw: Any, source: Any, controller: Any, image: Any) -> dict[str, Any]:
    bounded = type(raw) is bytes and len(raw) <= MAX_RAW_BYTES
    return {
        "schema": RESULT_SCHEMA, "status": "INVALID", "error": None, "error_seq": None,
        "case": "precrt", "source_sha": source if base._is_hex(source, 40) else None,
        "controller_image_sha256": controller if base._is_hex(controller, 64) else None,
        "image_sha256": image if base._is_hex(image, 64) else None, "nonce": None,
        "raw_bytes": len(raw) if type(raw) is bytes else None,
        "raw_sha256": hashlib.sha256(raw).hexdigest() if bounded else None,
        "observed_records": 0, "actor_count": 0, "marker_count": 0, "observations": [],
        "cleanup_complete": False, "scope": "C15_PRECRT_ONLY_OFFLINE_TRACE_CHECK",
        "probe_stage": "CUSTOM_PE_ENTRY", "custom_entrypoint": "h3_precrt_entry",
        "crt_startup_bypassed": True, "c14_entry_result": "ENTRY_NOT_OBSERVED_BOTH",
        "root_cause": "UNKNOWN", "artifact_authenticity": "UNVERIFIED",
        "execution_provenance": "UNVERIFIED", "replay_protection": "NOT_IMPLEMENTED",
        "native_execution_performed": False, "runtime_admission": "HOLD",
        "production_can_execute": False, "c12_lifecycle": "NOT_EVALUATED",
        "full_c11_lifecycle": "NOT_EVALUATED", "persistent_profile_acceptance": "NOT_ESTABLISHED",
        "C10_cleanup": False, "SCM_CONNECT5": "UNRESOLVED", "full_r7b1": "HOLD",
        "production_c0": "HOLD", "t11": "HOLD", "t12": "HOLD", "t40": "HOLD", "l37": "PARKED",
    }


def _parse(raw: bytes, result: dict[str, Any]) -> list[dict[str, Any]]:
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_RAW_BYTES, "RAW_BYTES_LIMIT")
    _require(raw.endswith(b"\n"), "FINAL_LF_REQUIRED")
    lines = raw.split(b"\n")[:-1]
    _require(len(lines) <= MAX_EVENTS, "EVENT_BUDGET")
    rows = []
    for seq, line in enumerate(lines, 1):
        if line.endswith(b"\r"):
            line = line[:-1]
        _require(bool(line.strip()) and b"\r" not in line, "NDJSON_LINE", seq=seq)
        try:
            row = json.loads(line.decode("utf-8", errors="strict"),
                             object_pairs_hook=base._unique_object, parse_constant=base._nonfinite)
        except _Issue as exc:
            exc.seq = seq
            raise
        except UnicodeError as exc:
            raise _Issue("INVALID_UTF8", seq=seq) from exc
        except (ValueError, RecursionError, OverflowError) as exc:
            raise _Issue("INVALID_JSON", seq=seq) from exc
        _require(type(row) is dict and type(row.get("event")) is str and row["event"] in _SCHEMAS,
                 "EVENT_TYPE", seq=seq)
        schema = _SCHEMAS[row["event"]]
        _require(set(row) == set(schema) | {"event", "seq"}, "EVENT_FIELDS", seq=seq)
        _require(type(row["seq"]) is int and row["seq"] == seq, "EVENT_SEQUENCE", seq=seq)
        _require(all(_scalar(row[key], rule) for key, rule in schema.items()), "EVENT_VALUE", seq=seq)
        rows.append(row)
        result["observed_records"] = len(rows)
    return rows


def _selector(row: dict[str, Any]) -> tuple[str, ...]:
    if row["event"] == "precrt_cleanup_boundary":
        return (row["event"],)
    return base._selector(row)


def _semantics(rows: list[dict[str, Any]], source: str, controller: str, image: str,
               result: dict[str, Any]) -> None:
    for index, row in enumerate(rows):
        if row["event"] == "error":
            raise _Issue("NATIVE_ERROR", incomplete=True, seq=row["seq"])
        _require(index < len(_ORDER), "EVENT_COUNT", seq=row["seq"])
        _require(_selector(row) == _ORDER[index], "EVENT_ORDER", seq=row["seq"])
    _require(len(rows) == len(_ORDER), "MISSING_RECORDS", incomplete=True)
    by_key = {_selector(row): row for row in rows}
    start, finish = rows[0], rows[-1]
    _require(start["source_sha"] == source and start["controller_image_sha256"] == controller
             and start["image_sha256"] == image, "CONTEXT_MISMATCH", seq=1)
    _require(start["marker_exit_code"] == MARKER_EXIT_CODE and start["wait_budget_ms"] == WAIT_BUDGET_MS
             and start["probe_stage"] == "custom_pe_entry" and start["crt_bypassed"]
             and start["link_entrypoint"] == "h3_precrt_entry", "EXPERIMENT_PARAMETERS", seq=1)
    _require(start["host_integrity_rid"] >= 8192, "HOST_INTEGRITY", incomplete=True, seq=1)
    result["nonce"] = start["nonce"]
    profiles = {task: by_key[("profile", task)] for task in _TASKS}
    processes = {task: by_key[("process", task, "initial")] for task in _TASKS}
    storage = {task: by_key[("storage", task, "before_probes")] for task in _TASKS}
    _require(len({start["host_pid"], processes["A"]["pid"], processes["B"]["pid"]}) == 3, "PID_ALIAS")
    for field in ("package_sid", "folder_sha256"):
        _require(profiles["A"][field] != profiles["B"][field], "PROFILE_ALIAS")
    for field in ("file_id", "path_sha256"):
        _require(storage["A"][field] != storage["B"][field], "STORAGE_ALIAS")
    for task in _TASKS:
        profile, process, initial = profiles[task], processes[task], storage[task]
        _require(profile["profile_name"] == f'H3TaskC12.{start["nonce"]}.{task}',
                 "PROFILE_BINDING", seq=profile["seq"])
        _require(profile["created"] and profile["folder_present"], "PROFILE_NOT_CREATED",
                 incomplete=True, seq=profile["seq"])
        _require(process["image_sha256"] == image
                 and process["user_sid_sha256"] == start["host_user_sha256"]
                 and process["package_sid"] == profile["package_sid"],
                 "PROCESS_BINDING", seq=process["seq"])
        _require(all(process[key] for key in (
            "primary", "appcontainer", "own_job_query_ok", "peer_job_query_ok", "in_own_job",
            "child_creation_restricted", "suspended"))
            and not process["elevated"] and not process["debug_enabled"]
            and process["in_peer_job"] is False and process["capabilities"] == 0
            and process["integrity_rid"] == 4096 and process["wait_result"] == 258,
            "PROCESS_CONTRACT", incomplete=True, seq=process["seq"])
        _require(initial["content_sha256"] == hashlib.sha256(task.encode("ascii") * 32).hexdigest(),
                 "STORAGE_CONTENT", incomplete=True, seq=initial["seq"])
        _require(initial["bytes"] == 32 and initial["links"] == 1 and initial["owner_valid"]
                 and initial["dacl_valid"] and initial["integrity_rid"] == 4096 and not initial["reparse"],
                 "STORAGE_CONTRACT", incomplete=True, seq=initial["seq"])

    observations = []
    for task in _TASKS:
        row, process = by_key[("precrt_observation", task)], processes[task]
        seq = row["seq"]
        _require(row["pid"] == process["pid"] and row["image_sha256"] == process["image_sha256"]
                 and row["bound_creation_filetime"] == process["creation_filetime"],
                 "OBSERVATION_BINDING", seq=seq)
        _require(row["pre_termination"], "TERMINATION_PRECEDES_OBSERVATION", seq=seq)
        _require(row["wait_budget_ms"] == WAIT_BUDGET_MS
                 and row["effective_wait_ms"] <= WAIT_BUDGET_MS, "WAIT_BUDGET", seq=seq)
        _require(row["wait_result"] in {0, 258, 0xFFFFFFFF}, "WAIT_RESULT", seq=seq)
        _require(row["wait_error_valid"] == (row["wait_result"] == 0xFFFFFFFF)
                 and (row["wait_error_valid"] or row["wait_error"] == 0), "WAIT_ERROR_BINDING", seq=seq)
        _require((not row["exit_query_ok"] or row["exit_query_error"] == 0)
                 and (not row["times_query_ok"] or row["times_query_error"] == 0),
                 "QUERY_ERROR_BINDING", seq=seq)
        _require(row["exit_code_hex"] == f'{row["exit_code"]:08x}', "EXIT_REPRESENTATION", seq=seq)
        matches = (row["times_query_ok"] and row["creation_bound"]
                   and row["observed_creation_filetime"] == process["creation_filetime"])
        _require(row["creation_matches"] == matches, "CREATION_MATCH_CLAIM", seq=seq)
        valid = (row["effective_wait_ms"] > 0 and row["creation_bound"] and matches
                 and row["exit_query_ok"] and row["times_query_ok"] and row["wait_result"] in {0, 258})
        marker = valid and row["wait_result"] == 0 and row["exit_code"] == MARKER_EXIT_CODE
        _require(row["marker_observed"] == marker, "MARKER_CLAIM", seq=seq)
        _require(valid, "OBSERVATION_INCOMPLETE", incomplete=True, seq=seq)
        observations.append({
            "task": task, "pid": row["pid"], "creation_filetime": process["creation_filetime"],
            "image_sha256": row["image_sha256"], "wait_result": row["wait_result"],
            "exit_code": row["exit_code"], "exit_code_hex": row["exit_code_hex"],
            "observation": "PRECRT_ENTRY_MARKER_OBSERVED" if marker else "PRECRT_ENTRY_NOT_OBSERVED",
            "complete": True,
        })
    boundary = by_key[("precrt_cleanup_boundary",)]
    _require(boundary["observations_recorded"] == 2 and boundary["host_termination_may_follow"],
             "CLEANUP_BOUNDARY", seq=boundary["seq"])
    for task in _TASKS:
        row = by_key[("cleanup", task)]
        _require(all(row[key] for key in (
            "profile_created", "profile_absent", "storage_absent", "control_absent", "reports_absent",
            "fixture_remove_ok", "job_empty", "process_handle_closed", "thread_handle_closed", "job_handle_closed"))
            and row["delete_hresult"] == 0 and row["profile_query_error"] in {2, 3},
            "CLEANUP_INCOMPLETE", incomplete=True, seq=row["seq"])
    marker_count = sum(row["observation"] == "PRECRT_ENTRY_MARKER_OBSERVED" for row in observations)
    _require(finish["precrt_observations"] == 2 and finish["marker_count"] == marker_count
             and finish["initial_probes"] == 0 and finish["peer_probes"] == 0,
             "FINISH_COUNTS", seq=finish["seq"])
    _require(finish["status"] == "C15_PRECRT_PROBE_COMPLETE" and finish["cleanup_complete"]
             and finish["root_absent"] and finish["root_query_error"] in {2, 3},
             "FINISH_INCOMPLETE", incomplete=True, seq=finish["seq"])
    _require(finish["elapsed_ms"] < base.HARD_BUDGET_MS, "HARD_BUDGET_EXCEEDED",
             incomplete=True, seq=finish["seq"])
    # No artificial wait-overhead tolerance: scheduler delays may exceed the
    # requested wait. The sequential observation durations fit inside the host.
    _require(sum(by_key[("precrt_observation", task)]["observation_elapsed_ms"] for task in _TASKS)
             <= finish["elapsed_ms"], "ELAPSED_BINDING", seq=finish["seq"])
    result.update(actor_count=2, marker_count=marker_count, observations=observations, cleanup_complete=True)


def validate_trace(raw: bytes, *, expected_source: str, expected_controller: str, expected_image: str) -> dict[str, Any]:
    """Check bounded bytes; complete negative results remain valid observations.

Expected hashes bind content consistency only. A matching trace can be replayed;
no result authorizes execution or asserts independently authenticated provenance.
    """
    result = _report(raw, expected_source, expected_controller, expected_image)
    try:
        _require(base._is_hex(expected_source, 40) and base._is_hex(expected_controller, 64)
                 and base._is_hex(expected_image, 64), "EXPECTED_CONTEXT")
        _semantics(_parse(raw, result), expected_source, expected_controller, expected_image, result)
    except _Issue as exc:
        result["status"] = "INCOMPLETE" if exc.incomplete else "INVALID"
        result["error"], result["error_seq"] = exc.code, exc.seq
    else:
        result["status"] = "OBSERVATION_COMPLETE"
    return result


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _Issue("ARGUMENTS")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__, add_help=False)
    for name in ("log", "source", "controller", "image"):
        parser.add_argument("--" + name, required=True)
    args = None
    try:
        args = parser.parse_args(argv)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(args.log, flags), "rb") as stream:
            _require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "LOG_NOT_REGULAR")
            raw = stream.read(MAX_RAW_BYTES + 1)
        result = validate_trace(raw, expected_source=args.source, expected_controller=args.controller, expected_image=args.image)
    except (OSError, _Issue) as exc:
        result = _report(None, args.source if args else None, args.controller if args else None,
                         args.image if args else None)
        result["error"] = exc.code if isinstance(exc, _Issue) else "LOG_READ_ERROR"
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, allow_nan=False))
    return {"OBSERVATION_COMPLETE": 0, "INCOMPLETE": 1, "INVALID": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
