"""Strict offline checking of one bounded C12 native task-lifecycle trace.

TRACE_COMPLETE means only that the supplied trace satisfies this observation
contract. This module neither executes Windows operations nor authenticates
the log or referenced binary reports. It does not produce C11 MODEL_COMPLETE.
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

RESULT_SCHEMA = "continuityos.h3.task-lifecycle-trace/v1"
MAX_RAW_BYTES = 1048576
MAX_EVENTS = 128
HARD_BUDGET_MS = 55000  # Provisional lab bound, not a product latency guarantee.
CASES = frozenset({"normal", "cancelled", "killed"})
_TASK = frozenset({"A", "B"})
_HEX = {n: re.compile(r"[0-9a-f]{" + str(n) + r"}\Z") for n in (16, 24, 32, 40, 64)}
_SID = re.compile(r"S-1-15-2-(?:[0-9]{1,10}-){6}[0-9]{1,10}\Z")
_PROFILE = re.compile(r"H3TaskC12\.[0-9a-f]{32}\.[AB]\Z")
_REASON = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")


def _bools(*names: str) -> dict[str, str]:
    return {name: "bool" for name in names}


_SCHEMAS: dict[str, dict[str, Any]] = {
    "start": {
        "schema": "=continuityos.h3.task-lifecycle-native/v1", "case": CASES,
        "nonce": "hex32", "source_sha": "hex40", "image_sha256": "hex64",
        "host_pid": "u32nz", "host_user_sha256": "hex64", "host_integrity_rid": "u32",
        "host_elevated": "bool", "scope": "=TASK_ONLY", "runtime_admission": "=HOLD",
        "production_can_execute": False,
    },
    "profile": {
        "task": _TASK, "profile_name": "profile", "package_sid": "sid",
        "folder_sha256": "hex64", **_bools("created", "folder_present"),
    },
    "process": {
        "task": _TASK, "phase": frozenset({"initial", "peer_after"}), "pid": "u32nz",
        "creation_filetime": "filetime", "image_sha256": "hex64", "user_sid_sha256": "hex64",
        "package_sid": "sid", "capabilities": "u32", "integrity_rid": "u32", "wait_result": "u32",
        "in_peer_job": "bool_or_null",
        **_bools("primary", "appcontainer", "elevated", "debug_enabled", "own_job_query_ok",
                 "peer_job_query_ok", "in_own_job", "child_creation_restricted", "suspended"),
    },
    "storage": {
        "task": _TASK, "phase": frozenset({"before_probes", "after_probes", "peer_after"}),
        "path_sha256": "hex64", "file_id": "hex24", "security_sha256": "hex64",
        "content_sha256": "hex64", "bytes": "u32", "links": "u32", "integrity_rid": "u32",
        **_bools("owner_valid", "dacl_valid", "reparse"),
    },
    "job": {
        "task": _TASK, "phase": frozenset({"ready", "peer_after", "terminal"}),
        "active": "u32", "total": "u32", "observed_pid": "u32", "limit_active": "u32",
        **_bools("pid_set_match", "kill_on_close", "breakaway", "silent_breakaway"),
    },
    "control": {
        "task": _TASK, "command": frozenset({"start", "probe_again", "normal", "cancelled", "terminate_job"}),
        "win32_error": "u32", **_bools("alive_before", "succeeded"),
    },
    "probe": {
        "actor": _TASK, "target": _TASK, "phase": frozenset({"initial", "peer_after"}),
        "operation": frozenset({"read", "write"}), "actor_pid": "u32nz", "desired_access": "u32",
        "target_path_sha256": "hex64", "win32_error": "u32", "bytes": "u32",
        "file_id": "file_id_or_empty", "report_sha256": "hex64", **_bools("opened", "io_ok", "content_match"),
    },
    "terminal": {
        "task": _TASK, "requested": CASES, "pid": "u32nz", "creation_filetime": "filetime",
        "wait_result": "u32", "exit_code": "u32", "ack_present": "bool",
        "ack_command": frozenset({"normal", "cancelled", ""}),
    },
    "cleanup": {
        "task": _TASK, "delete_hresult": "u32", "profile_query_error": "u32",
        **_bools("profile_created", "profile_absent", "storage_absent", "control_absent",
                 "reports_absent", "fixture_remove_ok", "job_empty", "process_handle_closed",
                 "thread_handle_closed", "job_handle_closed"),
    },
    "peer": {
        "task": "=B", "pid": "u32nz", "creation_filetime": "filetime",
        "profile_folder_sha256": "hex64",
        **_bools("profile_present", "storage_identity_unchanged", "process_identity_unchanged"),
    },
    "finish": {
        "case": CASES, "status": frozenset({"C12_TASK_LIFECYCLE_PASS", "C12_TASK_LIFECYCLE_FAIL"}),
        "initial_probes": "u32", "peer_probes": "u32", "root_query_error": "u32", "elapsed_ms": "u64",
        "scope": "=TASK_ONLY", "runtime_admission": "=HOLD", "production_can_execute": False,
        **_bools("cleanup_complete", "root_absent"),
    },
    "error": {"reason": "reason", "win32_error": "u32"},
}

# The declared order also closes the exact multiset of successful observations.
_ORDER = (
    ("start",), ("profile", "A"), ("profile", "B"),
    ("storage", "A", "before_probes"), ("storage", "B", "before_probes"),
    ("process", "A", "initial"), ("process", "B", "initial"),
    ("job", "A", "ready"), ("job", "B", "ready"),
    ("control", "A", "start"), ("control", "B", "start"),
    ("probe", "A", "initial", "A", "read"), ("probe", "A", "initial", "A", "write"),
    ("probe", "A", "initial", "B", "read"), ("probe", "A", "initial", "B", "write"),
    ("probe", "B", "initial", "A", "read"), ("probe", "B", "initial", "A", "write"),
    ("probe", "B", "initial", "B", "read"), ("probe", "B", "initial", "B", "write"),
    ("storage", "A", "after_probes"), ("storage", "B", "after_probes"),
    ("control", "A", "CASE_COMMAND"), ("terminal", "A"), ("job", "A", "terminal"),
    ("cleanup", "A"), ("process", "B", "peer_after"), ("job", "B", "peer_after"),
    ("peer", "B"), ("control", "B", "probe_again"),
    ("probe", "B", "peer_after", "B", "read"), ("probe", "B", "peer_after", "B", "write"),
    ("storage", "B", "peer_after"), ("control", "B", "normal"),
    ("terminal", "B"), ("job", "B", "terminal"), ("cleanup", "B"), ("finish",),
)


class _TraceIssue(ValueError):
    def __init__(self, code: str, *, incomplete: bool = False, seq: int | None = None):
        super().__init__(code)
        self.code, self.incomplete, self.seq = code, incomplete, seq


def _require(condition: bool, code: str, *, incomplete: bool = False, seq: int | None = None) -> None:
    if not condition:
        raise _TraceIssue(code, incomplete=incomplete, seq=seq)


def _is_hex(value: Any, length: int) -> bool:
    return type(value) is str and len(value) == length and _HEX[length].fullmatch(value) is not None


def _valid_scalar(value: Any, rule: Any) -> bool:
    if rule is False:
        return value is False
    if type(rule) is frozenset:
        return type(value) is str and value in rule
    if rule == "bool":
        return type(value) is bool
    if rule == "bool_or_null":
        return type(value) is bool or value is None
    if rule in {"u32", "u32nz", "u64"}:
        return type(value) is int and (1 if rule == "u32nz" else 0) <= value <= (
            0xFFFFFFFFFFFFFFFF if rule == "u64" else 0xFFFFFFFF)
    if type(value) is not str:
        return False
    if rule.startswith("="):
        return value == rule[1:]
    if rule.startswith("hex"):
        return _is_hex(value, int(rule[3:]))
    if rule == "filetime":
        return _is_hex(value, 16) and value != "0" * 16
    if rule == "file_id_or_empty":
        return value == "" or _is_hex(value, 24)
    if rule == "sid":
        return len(value) <= 85 and _SID.fullmatch(value) is not None and all(
            str(int(part)) == part and int(part) <= 0xFFFFFFFF for part in value.split("-")[4:])
    if rule == "profile":
        return len(value) == 44 and _PROFILE.fullmatch(value) is not None
    if rule == "reason":
        return len(value) <= 64 and _REASON.fullmatch(value) is not None
    return False


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        _require(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def _nonfinite(_: str) -> None:
    raise _TraceIssue("NONFINITE_NUMBER")


def _selector(row: dict[str, Any]) -> tuple[str, ...]:
    event = row["event"]
    if event in {"start", "finish", "error"}:
        return (event,)
    if event == "probe":
        return event, row["actor"], row["phase"], row["target"], row["operation"]
    if event in {"storage", "process", "job"}:
        return event, row["task"], row["phase"]
    if event == "control":
        return event, row["task"], row["command"]
    return event, row["task"]


def _base_report(raw: Any, case: Any, source: Any, image: Any) -> dict[str, Any]:
    bounded_bytes = type(raw) is bytes and len(raw) <= MAX_RAW_BYTES
    return {
        "schema": RESULT_SCHEMA, "status": "TRACE_INVALID", "error": None, "error_seq": None,
        "case": case if type(case) is str and case in CASES else None,
        "source_sha": source if _is_hex(source, 40) else None,
        "image_sha256": image if _is_hex(image, 64) else None,
        "nonce": None, "raw_bytes": len(raw) if type(raw) is bytes else None,
        "raw_sha256": hashlib.sha256(raw).hexdigest() if bounded_bytes else None,
        "observed_records": 0, "scope": "C12_TASK_ONLY_OFFLINE_TRACE_CHECK",
        "report_references": {}, "report_references_verified": False,
        "artifact_authenticity": "UNVERIFIED", "execution_provenance": "UNVERIFIED",
        "replay_protection": "NOT_IMPLEMENTED", "suite_evaluated": False,
        "native_execution_performed": False, "runtime_admission": "HOLD", "production_can_execute": False,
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
            row = json.loads(line.decode("utf-8", errors="strict"), object_pairs_hook=_unique_object,
                             parse_constant=_nonfinite)
        except _TraceIssue as exc:
            exc.seq = seq
            raise
        except UnicodeError as exc:
            raise _TraceIssue("INVALID_UTF8", seq=seq) from exc
        except (ValueError, RecursionError, OverflowError) as exc:
            raise _TraceIssue("INVALID_JSON", seq=seq) from exc
        _require(type(row) is dict and type(row.get("event")) is str and row["event"] in _SCHEMAS,
                 "EVENT_TYPE", seq=seq)
        schema = _SCHEMAS[row["event"]]
        _require(set(row) == set(schema) | {"event", "seq"}, "EVENT_FIELDS", seq=seq)
        _require(type(row["seq"]) is int and row["seq"] == seq, "EVENT_SEQUENCE", seq=seq)
        _require(all(_valid_scalar(row[key], rule) for key, rule in schema.items()), "EVENT_VALUE", seq=seq)
        rows.append(row)
        result["observed_records"] = len(rows)
    return rows


def _semantics(rows: list[dict[str, Any]], expected_case: str, source: str, image: str,
               result: dict[str, Any]) -> None:
    start = rows[0] if rows else None
    if start is not None and start["event"] == "start":
        _require(start["case"] == expected_case and start["source_sha"] == source
                 and start["image_sha256"] == image, "CONTEXT_MISMATCH", seq=1)
        result["nonce"] = start["nonce"]
        _require(start["host_integrity_rid"] >= 8192, "HOST_INTEGRITY", incomplete=True, seq=1)
    for index, row in enumerate(rows):
        if row["event"] == "error":
            raise _TraceIssue("NATIVE_ERROR", incomplete=True, seq=row["seq"])
        _require(index < len(_ORDER), "EVENT_COUNT", seq=row["seq"])
        expected = _ORDER[index]
        if expected == ("control", "A", "CASE_COMMAND"):
            expected = ("control", "A", "terminate_job" if expected_case == "killed" else expected_case)
        _require(_selector(row) == expected, "EVENT_ORDER", seq=row["seq"])
    _require(len(rows) == len(_ORDER), "MISSING_RECORDS", incomplete=True)
    by_key = {_selector(row): row for row in rows}
    profiles = {task: by_key[("profile", task)] for task in ("A", "B")}
    processes = {task: by_key[("process", task, "initial")] for task in ("A", "B")}
    storage = {task: by_key[("storage", task, "before_probes")] for task in ("A", "B")}
    _require(len({start["host_pid"], processes["A"]["pid"], processes["B"]["pid"]}) == 3, "PID_ALIAS")
    for field in ("package_sid", "folder_sha256"):
        _require(profiles["A"][field] != profiles["B"][field], "PROFILE_ALIAS")
    for field in ("file_id", "path_sha256"):
        _require(storage["A"][field] != storage["B"][field], "STORAGE_ALIAS")
    for task, row in profiles.items():
        _require(row["profile_name"] == f'H3TaskC12.{start["nonce"]}.{task}', "PROFILE_BINDING", seq=row["seq"])
        _require(row["created"] and row["folder_present"], "PROFILE_NOT_CREATED", incomplete=True, seq=row["seq"])

    report_groups: dict[tuple[str, str], str] = {}
    for row in rows:
        event, seq = row["event"], row["seq"]
        if event == "process":
            task = row["task"]
            _require(row["image_sha256"] == image and row["user_sid_sha256"] == start["host_user_sha256"]
                     and row["package_sid"] == profiles[task]["package_sid"], "PROCESS_BINDING", seq=seq)
            if row["phase"] == "peer_after":
                _require(all(row[key] == processes["B"][key] for key in
                             ("pid", "creation_filetime", "image_sha256", "user_sid_sha256", "package_sid")),
                         "PROCESS_IDENTITY_CHANGED", seq=seq)
            _require(all(row[key] for key in ("primary", "appcontainer", "own_job_query_ok",
                                               "in_own_job", "child_creation_restricted"))
                     and not any(row[key] for key in ("elevated", "debug_enabled"))
                     and row["capabilities"] == 0 and row["integrity_rid"] == 4096
                     and row["wait_result"] == 258 and row["suspended"] == (row["phase"] == "initial"),
                     "PROCESS_CONTRACT", incomplete=True, seq=seq)
            if row["phase"] == "initial":
                _require(row["peer_job_query_ok"] and row["in_peer_job"] is False,
                         "PROCESS_CONTRACT", incomplete=True, seq=seq)
            else:
                # A's exact job handle has already been closed. NULL would
                # query any job, so preserve this specific non-observation.
                _require(not row["peer_job_query_ok"] and row["in_peer_job"] is None
                         and by_key[("cleanup", "A")]["job_handle_closed"],
                         "PEER_JOB_OBSERVATION", incomplete=True, seq=seq)
        elif event == "storage":
            task, phase = row["task"], row["phase"]
            expected_character = task if phase == "before_probes" else task.lower() if phase == "after_probes" else "c"
            _require(row["content_sha256"] == hashlib.sha256(expected_character.encode("ascii") * 32).hexdigest(),
                     "STORAGE_CONTENT_TRANSITION", incomplete=True, seq=seq)
            _require(row["bytes"] == 32 and row["links"] == 1 and row["owner_valid"] and row["dacl_valid"]
                     and row["integrity_rid"] == 4096 and not row["reparse"], "STORAGE_CONTRACT", incomplete=True, seq=seq)
            _require(all(row[key] == storage[task][key] for key in
                         ("path_sha256", "file_id", "security_sha256", "bytes", "links", "owner_valid",
                          "dacl_valid", "integrity_rid", "reparse")), "STORAGE_IDENTITY_CHANGED", incomplete=True, seq=seq)
        elif event == "job":
            terminal = row["phase"] == "terminal"
            _require(row["active"] == (0 if terminal else 1) and row["total"] == 1
                     and row["observed_pid"] == (0 if terminal else processes[row["task"]]["pid"])
                     and row["pid_set_match"] and row["limit_active"] == 1 and row["kill_on_close"]
                     and not row["breakaway"] and not row["silent_breakaway"], "JOB_CONTRACT", incomplete=True, seq=seq)
        elif event == "control":
            _require(row["alive_before"] and row["succeeded"] and row["win32_error"] == 0,
                     "CONTROL_FAILED", incomplete=True, seq=seq)
        elif event == "probe":
            target, actor = row["target"], row["actor"]
            _require(row["actor_pid"] == processes[actor]["pid"]
                     and row["target_path_sha256"] == storage[target]["path_sha256"], "PROBE_BINDING", seq=seq)
            _require(row["desired_access"] == (0x80000000 if row["operation"] == "read" else 0x40000000),
                     "PROBE_ACCESS_MASK", seq=seq)
            own = actor == target
            _require(row["opened"] == own and row["io_ok"] == own and row["content_match"] == own
                     and row["win32_error"] == (0 if own else 5) and row["bytes"] == (32 if own else 0)
                     and row["file_id"] == (storage[target]["file_id"] if own else ""),
                     "PROBE_OUTCOME", incomplete=True, seq=seq)
            group = actor, row["phase"]
            if group in report_groups:
                _require(row["report_sha256"] == report_groups[group], "REPORT_GROUP_MISMATCH", seq=seq)
            else:
                report_groups[group] = row["report_sha256"]
        elif event == "terminal":
            task = row["task"]
            requested = expected_case if task == "A" else "normal"
            _require(row["requested"] == requested and row["pid"] == processes[task]["pid"]
                     and row["creation_filetime"] == processes[task]["creation_filetime"], "TERMINAL_BINDING", seq=seq)
            _require(row["wait_result"] == 0 and row["exit_code"] == {"normal": 0, "cancelled": 1223, "killed": 49440}[requested]
                     and row["ack_present"] == (requested != "killed")
                     and row["ack_command"] == ("" if requested == "killed" else requested),
                     "TERMINAL_CONTRACT", incomplete=True, seq=seq)
        elif event == "cleanup":
            _require(all(row[key] for key in ("profile_created", "profile_absent", "storage_absent", "control_absent",
                                               "reports_absent", "fixture_remove_ok", "job_empty", "process_handle_closed",
                                               "thread_handle_closed", "job_handle_closed"))
                     and row["delete_hresult"] == 0 and row["profile_query_error"] in {2, 3},
                     "CLEANUP_INCOMPLETE", incomplete=True, seq=seq)
        elif event == "peer":
            _require(row["pid"] == processes["B"]["pid"]
                     and row["creation_filetime"] == processes["B"]["creation_filetime"]
                     and row["profile_folder_sha256"] == profiles["B"]["folder_sha256"], "PEER_BINDING", seq=seq)
            _require(row["profile_present"] and row["storage_identity_unchanged"] and row["process_identity_unchanged"],
                     "PEER_RETENTION_FAILED", incomplete=True, seq=seq)
        elif event == "finish":
            _require(row["case"] == expected_case, "CONTEXT_MISMATCH", seq=seq)
            _require(row["status"] == "C12_TASK_LIFECYCLE_PASS" and row["initial_probes"] == 8 and row["peer_probes"] == 2
                     and row["cleanup_complete"] and row["root_absent"] and row["root_query_error"] in {2, 3},
                     "FINISH_INCOMPLETE", incomplete=True, seq=seq)
            _require(row["elapsed_ms"] < HARD_BUDGET_MS, "HARD_BUDGET_EXCEEDED", incomplete=True, seq=seq)
    _require(len(report_groups) == 3 and len(set(report_groups.values())) == 3, "REPORT_GROUP_ALIAS")
    result["report_references"] = {f"{actor}-{phase}.bin": digest for (actor, phase), digest in sorted(report_groups.items())}


def validate_trace(raw: bytes, *, expected_case: str, expected_source: str,
                   expected_image: str) -> dict[str, Any]:
    """Return a bounded trace report with fixed errors and permanent HOLD ceilings.

    Expected inputs bind consistency only. They are not authenticated provenance
    or a consumed nonce. Replaying a complete trace can produce the same report.
    Binary report hashes are references; this API does not read their bytes.
    """
    result = _base_report(raw, expected_case, expected_source, expected_image)
    try:
        _require(type(expected_case) is str and expected_case in CASES
                 and _is_hex(expected_source, 40) and _is_hex(expected_image, 64), "EXPECTED_CONTEXT")
        rows = _parse(raw, result)
        _semantics(rows, expected_case, expected_source, expected_image, result)
    except _TraceIssue as exc:
        result["status"] = "TRACE_INCOMPLETE" if exc.incomplete else "TRACE_INVALID"
        result["error"], result["error_seq"] = exc.code, exc.seq
    else:
        result["status"] = "TRACE_COMPLETE"
    return result


class _JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _TraceIssue("ARGUMENTS")


def main(argv: list[str] | None = None) -> int:
    """Read one bounded regular log file and print JSON; no execution or writes."""
    parser = _JsonArgumentParser(description=__doc__, add_help=False)
    for name in ("log", "case", "source", "image"):
        parser.add_argument("--" + name, required=True)
    args = None
    try:
        args = parser.parse_args(argv)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(args.log, flags), "rb") as stream:
            _require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "LOG_NOT_REGULAR")
            raw = stream.read(MAX_RAW_BYTES + 1)
        result = validate_trace(raw, expected_case=args.case, expected_source=args.source, expected_image=args.image)
    except (OSError, _TraceIssue) as exc:
        result = _base_report(None, args.case if args else None, args.source if args else None, args.image if args else None)
        result["error"] = exc.code if isinstance(exc, _TraceIssue) else "LOG_READ_ERROR"
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, allow_nan=False))
    return 0 if result["status"] == "TRACE_COMPLETE" else 1


if __name__ == "__main__":
    sys.exit(main())
