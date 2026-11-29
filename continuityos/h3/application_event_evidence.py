"""Bounded offline C13 actor preparation and Application event correlation.

These consistency checks neither execute Windows nor authenticate the producer.
A reported module is an observation, never an established root cause.
The inner query deadline is source-enforced by the collector. Its separate
duration is not captured; index.finished_at_utc includes post-query work.
"""
from __future__ import annotations

import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Mapping
import xml.etree.ElementTree as ET

LIMITS = {
    "max_events": 64, "max_render_bytes": 65536, "max_xml_bytes": 65536,
    "max_total_xml_bytes": 262144, "max_capture_bytes": 65536,
    "lag_seconds": 10, "query_deadline_seconds": 10,
    "collector_deadline_seconds": 30, "evt_next_timeout_ms": 250,
    "max_window_seconds": 300,
}
CASES = ("normal", "cancelled", "killed")
PROVIDERS = [{"name": "Application Error", "event_id": 1000},
             {"name": "Windows Error Reporting", "event_id": 1001}]
NATIVE_PROFILES = {
    (76021, "daff6f7df4cb59fb3b289a7420c02a3aeec3419bf97e97776124d1cd664f1bd1"),
    (77543, "9c2aa056cc2d45846e7b3987d4c53c35fc3b72fb2c687cc3ddda35eaf353b055"),
}
NATIVE_PATH = "native/windows/h3_task_lifecycle.c"
NATIVE_BUDGET = 1048576
JSON_BUDGET = 65536
TICKS = 10000000
EPOCH = date(1601, 1, 1).toordinal()
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
INDEX_KEYS = {
    "schema", "actors_sha256", "source_sha", "image_sha256", "run_id", "query",
    "status", "query_complete", "no_more_items", "started_at_utc",
    "query_started_at_utc", "finished_at_utc", "win32_error", "error_stage",
    "reason", "close_errors", "elapsed_milliseconds", "records",
    "total_xml_bytes", "limits",
}
COLLECTION_STATUSES = {
    "COMPLETE", "ACCESS_DENIED", "CHANNEL_UNAVAILABLE", "QUERY_ERROR", "TIMEOUT",
    "LIMIT_REACHED", "RENDER_ERROR", "WRITE_ERROR", "CLOSE_ERROR",
}


class EvidenceError(ValueError):
    """A fixed public error code, without untrusted content in diagnostics."""


def _need(condition, code):
    if not condition:
        raise EvidenceError(code)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _uint(value, maximum=(1 << 64) - 1, minimum=0):
    return type(value) is int and minimum <= value <= maximum


def _hex(value, length):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _text(raw, maximum):
    _need(type(raw) is bytes and len(raw) <= maximum, "INPUT_BOUND")
    _need(not raw.startswith(b"\xef\xbb\xbf") and b"\0" not in raw, "ENCODING")
    try:
        return raw.decode("utf-8", "strict")
    except UnicodeError as exc:
        raise EvidenceError("ENCODING") from exc


def _json(raw, maximum=JSON_BUDGET):
    try:
        return json.loads(_text(raw, maximum), object_pairs_hook=_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(EvidenceError("JSON_CONSTANT")))
    except EvidenceError:
        raise
    except (ValueError, TypeError, RecursionError) as exc:
        raise EvidenceError("JSON") from exc


def _ndjson(raw):
    text = _text(raw, NATIVE_BUDGET)
    if not text:
        return []
    _need(text.endswith("\n") and "\r" not in text.replace("\r\n", ""), "NDJSON_FRAMING")
    lines = text.splitlines()
    _need(len(lines) <= 128, "NDJSON_BOUND")
    result = []
    for line in lines:
        _need(bool(line) and len(line.encode("utf-8")) <= 16384, "NDJSON_BOUND")
        obj = _json(line.encode("utf-8"))
        _need(type(obj) is dict, "RECORD_TYPE")
        result.append(obj)
    return result


def utc_filetime(value):
    """Parse UTC to integer 100ns ticks; do not round the seventh digit."""
    _need(type(value) is str, "TIME_FORMAT")
    m = re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,7}))?(Z|\+00:00)", value)
    _need(m is not None, "TIME_FORMAT")
    y, mo, d, h, mi, sec = map(int, m.group(1, 2, 3, 4, 5, 6))
    try:
        days = date(y, mo, d).toordinal() - EPOCH
    except ValueError as exc:
        raise EvidenceError("TIME_FORMAT") from exc
    _need(days >= 0 and h < 24 and mi < 60 and sec < 60, "TIME_FORMAT")
    return ((days * 86400 + h * 3600 + mi * 60 + sec) * TICKS
            + int((m.group(7) or "").ljust(7, "0")))


def filetime_utc(value):
    _need(_uint(value), "TIME_RANGE")
    seconds, fraction = divmod(value, TICKS)
    days, seconds = divmod(seconds, 86400)
    try:
        day = date.fromordinal(EPOCH + days)
    except ValueError as exc:
        raise EvidenceError("TIME_RANGE") from exc
    hour, seconds = divmod(seconds, 3600)
    minute, second = divmod(seconds, 60)
    return f"{day.isoformat()}T{hour:02}:{minute:02}:{second:02}.{fraction:07}Z"


def _windows_path(value):
    _need(type(value) is str and 3 <= len(value) <= 1024 and value.isascii(), "PATH_FORM")
    _need(re.match(r"^[A-Za-z]:\\", value) is not None, "PATH_FORM")
    _need(not any(ord(c) < 32 for c in value) and not any(c in value[2:] for c in '/:*?"<>|~'), "PATH_FORM")
    parts = value[3:].split("\\")
    _need(all(x and x not in (".", "..") and x[-1] not in " ." for x in parts), "PATH_FORM")
    return value.lower()  # ASCII only: deliberately not Unicode casefold or path resolution.


def _context(source, image, run_id):
    _need(_hex(source, 40) and _hex(image, 64), "CONTEXT")
    _need(type(run_id) is str and re.fullmatch(r"[1-9][0-9]{0,19}", run_id), "CONTEXT")


def _base(schema, source, image, run_id):
    return {
        "schema": schema, "source_sha": source, "image_sha256": image, "run_id": run_id,
        "runtime_admission": "HOLD", "production_can_execute": False,
        "root_cause": "UNKNOWN", "artifact_authenticity": "UNVERIFIED",
        "execution_provenance": "UNVERIFIED", "native_execution_performed": False,
        "source_bytes_independently_verified": False, "scope": "C13_OFFLINE_EVENT_EVIDENCE",
    }


def _capture(meta, stdout, stderr, budget):
    _need(type(meta) is dict, "CAPTURE_SCHEMA")
    flags = ("started", "timed_out", "termination_verified", "output_truncated", "streams_complete", "utf8_valid")
    _need(all(type(meta.get(k)) is bool for k in flags), "CAPTURE_SCHEMA")
    _need(_uint(meta.get("byte_budget"), budget, 1), "CAPTURE_BOUND")
    _need(_uint(meta.get("observed_bytes")) and _uint(meta.get("elapsed_milliseconds")), "CAPTURE_SCHEMA")
    _need(_uint(meta.get("timeout_seconds"), 60, 1), "CAPTURE_SCHEMA")
    for stream, raw in (("stdout", stdout), ("stderr", stderr)):
        _need(type(raw) is bytes and _uint(meta.get(stream + "_bytes")), "CAPTURE_SCHEMA")
        _need(meta[stream + "_bytes"] == len(raw) and meta.get(stream + "_sha256") == _sha(raw), "CAPTURE_BINDING")
    total = len(stdout) + len(stderr)
    _need(total <= meta["byte_budget"] and meta["observed_bytes"] >= total, "CAPTURE_BOUND")
    if not meta["output_truncated"]:
        _need(meta["observed_bytes"] == total, "CAPTURE_BINDING")
    _need(meta.get("error_type") is None or type(meta["error_type"]) is str, "CAPTURE_SCHEMA")
    _need(type(meta.get("exit_code")) is int, "CAPTURE_SCHEMA")
    return (meta["started"] and meta["termination_verified"] and meta["streams_complete"]
            and meta["utf8_valid"] and not meta["timed_out"] and not meta["output_truncated"]
            and meta.get("error_type") is None)


def prepare(inputs: Mapping[str, bytes], *, expected_source, expected_image, expected_run_id):
    """Prepare identities from immutable snapshots; failed C12 traces are allowed."""
    report = _base("continuityos.h3.application-event-actors/v1", expected_source, expected_image, expected_run_id)
    report.update(status="INVALID", may_collect=False, input_bindings=[], cases=[], actors=[],
                  query=None, limits=dict(LIMITS), reasons=[], native_source_record=None)
    try:
        _context(expected_source, expected_image, expected_run_id)
        _need(type(inputs) is dict and len(inputs) <= 11, "INPUT_SCHEMA")
        allowed = {"event-run.json", "source-files.json"} | {
            f"cases/{c}/native{s}" for c in CASES for s in ("-command.json", ".stdout.log", ".stderr.log")}
        _need(set(inputs) <= allowed, "INPUT_SCHEMA")
        for name in ("event-run.json", "source-files.json"):
            _need(name in inputs, "REQUIRED_INPUT")
        for name, raw in sorted(inputs.items()):
            _need(type(raw) is bytes and len(raw) <= (NATIVE_BUDGET if name.endswith(".log") else JSON_BUDGET), "INPUT_BOUND")
            report["input_bindings"].append({"path": name, "bytes": len(raw), "sha256": _sha(raw)})
        inventory = _json(inputs["source-files.json"])
        _need(type(inventory) is list and 1 <= len(inventory) <= 32, "SOURCE_INVENTORY")
        names = set()
        for item in inventory:
            _need(type(item) is dict and type(item.get("name")) is str and item["name"] not in names, "SOURCE_INVENTORY")
            names.add(item["name"])
            _need(_uint(item.get("bytes"), 1 << 24, 1) and _hex(item.get("sha256"), 64), "SOURCE_INVENTORY")
            if item["name"] == NATIVE_PATH:
                _need((item["bytes"], item["sha256"]) in NATIVE_PROFILES, "NATIVE_SOURCE_PROFILE")
                report["native_source_record"] = {k: item[k] for k in ("name", "bytes", "sha256")}
        _need(report["native_source_record"] is not None, "NATIVE_SOURCE_PROFILE")
        run = _json(inputs["event-run.json"])
        _need(type(run) is dict and run.get("schema") == "continuityos.h3.task-lifecycle-run/v1", "RUN_SCHEMA")
        _need(run.get("expected_source_sha") == run.get("git_head") == expected_source
              and run.get("image_sha256") == expected_image and run.get("run_id") == expected_run_id,
              "RUN_BINDING")
        _need(run.get("git_clean_before") is True and _hex(run.get("git_tree"), 40), "RUN_BINDING")
        _need(type(run.get("cases")) is list and len(run["cases"]) == 3, "CASE_INVENTORY")
        _need([x.get("case") if type(x) is dict else None for x in run["cases"]] == list(CASES), "CASE_INVENTORY")
        unsafe = False
        identities = set()
        windows = []
        evidence_roots = set()
        for case, case_meta in zip(CASES, run["cases"]):
            cr = {"case": case, "status": "UNAVAILABLE", "reasons": []}
            report["cases"].append(cr)
            _need(type(case_meta.get("native_attempted")) is bool, "CASE_SCHEMA")
            if not case_meta["native_attempted"]:
                cr["reasons"].append("NOT_ATTEMPTED")
                continue
            if case_meta.get("controller_termination_verified") is not True:
                unsafe = True
                cr["reasons"].append("CONTROLLER_TERMINATION_UNCONFIRMED")
            pre = f"cases/{case}/native"
            keys = [pre + s for s in ("-command.json", ".stdout.log", ".stderr.log")]
            if not all(k in inputs for k in keys):
                unsafe = True
                cr["reasons"].append("NATIVE_CAPTURE_MISSING")
                continue
            command = _json(inputs[keys[0]])
            usable = _capture(command, inputs[keys[1]], inputs[keys[2]], NATIVE_BUDGET)
            if not command["termination_verified"]:
                unsafe = True
            if not usable:
                cr["reasons"].append("NATIVE_CAPTURE_INCOMPLETE")
                continue
            args = command.get("arguments")
            _need(type(args) is list and len(args) == 5 and args[0] == "--lab"
                  and args[3] == case and args[4] == expected_source, "NATIVE_ARGUMENTS")
            _windows_path(args[1]); _windows_path(args[2]); _windows_path(command.get("executable"))
            suffix = "\\cases\\" + case
            _need(args[2].lower().endswith(suffix), "NATIVE_EVIDENCE_PATH")
            evidence_roots.add(_windows_path(args[2][:-len(suffix)]))
            _need(len(evidence_roots) == 1, "NATIVE_EVIDENCE_ROOT")
            worker_path = args[1] + "\\launch\\h3_task_lifecycle.exe"
            _windows_path(worker_path)
            _need(_windows_path(worker_path) != _windows_path(command["executable"]), "WORKER_PATH")
            start = utc_filetime(command.get("start_call_before_utc"))
            end = utc_filetime(command.get("termination_observed_at_utc"))
            _need(start <= end and end - start <= LIMITS["max_window_seconds"] * TICKS, "NATIVE_WINDOW")
            out, err = _ndjson(inputs[keys[1]]), _ndjson(inputs[keys[2]])
            if not out:
                cr["reasons"].append("INITIAL_RECORDS_MISSING")
                continue
            _need(all(type(e.get("event")) is str and _uint(e.get("seq")) and e["seq"] == i
                      for i, e in enumerate(out, 1)), "NATIVE_SEQUENCE")
            header = out[0]
            _need(header.get("event") == "start" and sum(e["event"] == "start" for e in out) == 1
                  and header.get("schema") == "continuityos.h3.task-lifecycle-native/v1", "NATIVE_HEADER")
            _need(header.get("source_sha") == expected_source and header.get("image_sha256") == expected_image
                  and header.get("case") == case and _hex(header.get("nonce"), 32), "NATIVE_BINDING")
            _need(_uint(command.get("pid"), (1 << 32) - 1, 1) and header.get("host_pid") == command["pid"]
                  and type(header.get("host_pid")) is int, "HOST_BINDING")
            initial, snapshots = {}, {}
            for obj in out:
                if obj["event"] == "process" and obj.get("phase") == "initial":
                    task = obj.get("task")
                    _need(task in ("A", "B") and task not in initial, "DUPLICATE_ACTOR")
                    _need(obj["seq"] == (6 if task == "A" else 7), "INITIAL_SEQUENCE")
                    initial[task] = obj
            for obj in err:
                if obj.get("kind") == "owned_process_before_emergency":
                    task = obj.get("task")
                    _need(obj.get("schema") == "continuityos.h3.task-lifecycle-failure/v1"
                          and task in ("A", "B") and task not in snapshots, "SNAPSHOT_SCHEMA")
                    snapshots[task] = obj
                else:
                    _need(obj.get("kind") == "report_wait" and obj.get("schema") == "continuityos.h3.task-lifecycle-failure/v1", "STDERR_SCHEMA")
            _need(set(snapshots) <= set(initial), "SNAPSHOT_WITHOUT_ACTOR")
            case_actors = []
            for task in ("A", "B"):
                if task not in initial:
                    cr["reasons"].append("ACTOR_" + task + "_MISSING")
                    continue
                obj = initial[task]
                pid, creation = obj.get("pid"), obj.get("creation_filetime")
                _need(_uint(pid, (1 << 32) - 1, 1) and pid != header["host_pid"]
                      and _hex(creation, 16) and int(creation, 16) > 0, "ACTOR_IDENTITY")
                _need(obj.get("image_sha256") == expected_image and start <= int(creation, 16) <= end, "ACTOR_BINDING")
                snapshot = snapshots.get(task)
                if snapshot is not None:
                    _need(type(snapshot.get("pid")) is int and snapshot["pid"] == pid
                          and snapshot.get("bound_creation_filetime") == creation, "SNAPSHOT_BINDING")
                    flags = ("creation_bound", "times_query_ok", "creation_matches", "exit_query_ok", "wait_error_valid")
                    _need(all(type(snapshot.get(k)) is bool for k in flags), "SNAPSHOT_SCHEMA")
                    _need(_uint(snapshot.get("wait_result"), (1 << 32) - 1)
                          and _uint(snapshot.get("exit_code"), (1 << 32) - 1)
                          and _hex(snapshot.get("exit_code_hex"), 8)
                          and int(snapshot["exit_code_hex"], 16) == snapshot["exit_code"], "SNAPSHOT_SCHEMA")
                    for key in ("wait_error", "exit_query_error", "times_query_error"):
                        _need(_uint(snapshot.get(key), (1 << 32) - 1), "SNAPSHOT_SCHEMA")
                    if not all(snapshot[k] for k in ("creation_bound", "times_query_ok", "creation_matches", "exit_query_ok")):
                        cr["reasons"].append("ACTOR_" + task + "_SNAPSHOT_UNVERIFIED")
                        continue
                    _need(snapshot.get("observed_creation_filetime") == creation and snapshot["times_query_error"] == 0
                          and snapshot["exit_query_error"] == 0, "SNAPSHOT_BINDING")
                    _need(snapshot["wait_result"] in (0, 258) and not snapshot["wait_error_valid"]
                          and snapshot["wait_error"] == 0, "SNAPSHOT_WAIT")
                    # Wait and exit queries are sequential, never an atomic process snapshot.
                _need((pid, creation) not in identities, "ACTOR_IDENTITY_ALIAS")
                identities.add((pid, creation))
                actor = {"actor_id": case + ":" + task, "case": case, "task": task,
                         "pid": pid, "creation_filetime": creation, "image_sha256": expected_image,
                         "expected_app_path": worker_path, "path_evidence": "SOURCE_BOUND_DERIVED",
                         "native_start_utc": filetime_utc(start), "native_end_utc": filetime_utc(end),
                         "event_end_utc": filetime_utc(end + LIMITS["lag_seconds"] * TICKS)}
                case_actors.append(actor)
            _need(len({a["pid"] for a in case_actors}) == len(case_actors), "SIMULTANEOUS_PID_ALIAS")
            report["actors"].extend(case_actors)
            if case_actors:
                windows.append((start, end + LIMITS["lag_seconds"] * TICKS))
            cr["status"] = "BOUND" if len(case_actors) == 2 else ("PARTIAL" if case_actors else "UNAVAILABLE")
        if unsafe:
            report.update(status="INELIGIBLE", reasons=["CONTROLLER_TERMINATION_UNCONFIRMED"])
            return report
        if not report["actors"]:
            report.update(status="INELIGIBLE", reasons=["NO_BOUND_ACTORS"])
            return report
        lower, upper = min(w[0] for w in windows), max(w[1] for w in windows)
        if upper - lower > LIMITS["max_window_seconds"] * TICKS:
            report.update(status="INELIGIBLE", reasons=["QUERY_WINDOW_BOUND"])
            return report
        report["query"] = {"channel": "Application", "window_start_utc": filetime_utc(lower),
                           "window_end_utc": filetime_utc(upper), "providers": PROVIDERS}
        report.update(status="READY" if len(report["actors"]) == 6 else "PARTIAL", may_collect=True)
    except EvidenceError as exc:
        report.update(status="INVALID", may_collect=False, reasons=[str(exc)], actors=[], query=None)
    return report


def _one(parent, name, required=True):
    values = parent.findall(NS + name)
    _need(len(values) <= 1 and (bool(values) or not required), "XML_SHAPE")
    return values[0] if values else None



def _scalar(parent, name, required=True, *, attributes=False):
    node = _one(parent, name, required)
    if node is not None:
        _need(len(node) == 0, "XML_SCALAR")
        if attributes:
            _need(not (node.text or "").strip(), "XML_SCALAR")
    return node


def _number(value, bits=64, positive=False):
    _need(type(value) is str, "XML_NUMBER")
    if re.fullmatch(r"0x[0-9a-fA-F]{1,%d}" % (bits // 4), value):
        number = int(value[2:], 16)
    else:
        _need(re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", value) is not None, "XML_NUMBER")
        number = int(value, 10)
    _need((1 if positive else 0) <= number < (1 << bits), "XML_NUMBER")
    return number


def _event(raw):
    text = _text(raw, LIMITS["max_xml_bytes"])
    _need("<!DOCTYPE" not in text.upper() and "<!ENTITY" not in text.upper(), "XML_DTD_ENTITY")
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError, RecursionError) as exc:
        raise EvidenceError("XML_PARSE") from exc
    _need(root.tag == NS + "Event", "XML_NAMESPACE")
    nodes, stack = 0, [(root, 1)]
    while stack:
        node, depth = stack.pop(); nodes += 1
        _need(nodes <= 512 and depth <= 16 and len(node.attrib) <= 16, "XML_BOUND")
        _need(len(node.text or "") <= 8192 and len(node.tail or "") <= 8192, "XML_BOUND")
        stack.extend((child, depth + 1) for child in node)
    system = _one(root, "System")
    provider = _scalar(system, "Provider", attributes=True).get("Name")
    _need(type(provider) is str and 0 < len(provider) <= 128, "XML_SYSTEM")
    eid = _number(_scalar(system, "EventID").text, 32)
    channel = _scalar(system, "Channel").text
    computer = _scalar(system, "Computer").text
    _need(channel == "Application" and type(computer) is str and 0 < len(computer) <= 256, "XML_SYSTEM")
    record_id = _number(_scalar(system, "EventRecordID").text, 64, True)
    when = _scalar(system, "TimeCreated", attributes=True).get("SystemTime")
    ticks = utc_filetime(when)
    version = _scalar(system, "Version", False)
    version = None if version is None else version.text
    payload = _one(root, "EventData", False)
    data = {}
    if payload is not None:
        for child in payload:
            name = child.get("Name")
            _need(child.tag == NS + "Data" and type(name) is str and 0 < len(name) <= 128
                  and len(child) == 0, "XML_DATA")
            _need(name not in data, "DUPLICATE_EVENT_DATA")
            data[name] = child.text or ""
    return {"provider": provider, "event_id": eid, "record_id": record_id, "computer": computer,
            "time_created_utc": filetime_utc(ticks), "ticks": ticks, "version": version, "data": data}


def correlate(inputs, actors_raw, index_raw, xml_files, capture_raw, collector_stdout,
              collector_stderr, *, expected_source, expected_image, expected_run_id):
    """Correlate retained XML; no event-named files, process or network access."""
    report = _base("continuityos.h3.application-event-correlation/v1", expected_source, expected_image, expected_run_id)
    report.update(status="INVALID", observation="UNDETERMINED", actor_coverage="UNDETERMINED",
                  collection_status="UNDETERMINED", matched_actor_count=0, matched_record_count=0,
                  actors=[], cases=[], records=[], reasons=[], input_bindings=[])
    try:
        expected = prepare(inputs, expected_source=expected_source, expected_image=expected_image, expected_run_id=expected_run_id)
        actors = _json(actors_raw)
        _need(type(actors) is dict and _encode(actors) == _encode(expected), "ACTORS_REPLAY_BINDING")
        _need(expected["status"] in ("READY", "PARTIAL") and expected["may_collect"], "ACTORS_INELIGIBLE")
        report["actor_coverage"] = expected["status"]
        report["cases"] = expected["cases"]
        index = _json(index_raw)
        _need(type(index) is dict and set(index) == INDEX_KEYS
              and index.get("schema") == "continuityos.h3.application-event-collection/v1", "INDEX_SCHEMA")
        _need(index["actors_sha256"] == _sha(actors_raw) and index["source_sha"] == expected_source
              and index["image_sha256"] == expected_image and index["run_id"] == expected_run_id
              and _encode(index["query"]) == _encode(expected["query"])
              and _encode(index["limits"]) == _encode(LIMITS), "INDEX_BINDING")
        _need(type(index["status"]) is str and index["status"] in COLLECTION_STATUSES
              and type(index["query_complete"]) is bool
              and type(index["no_more_items"]) is bool, "INDEX_STATUS")
        _need(index["win32_error"] is None or _uint(index["win32_error"], (1 << 32) - 1), "INDEX_STATUS")
        _need(type(index["close_errors"]) is list and len(index["close_errors"]) <= 66
              and all(_uint(x, (1 << 32) - 1) for x in index["close_errors"]), "INDEX_STATUS")
        for key in ("error_stage", "reason"):
            _need(index[key] is None or type(index[key]) is str and len(index[key]) <= 256, "INDEX_STATUS")
        _need(_uint(index["elapsed_milliseconds"]) and _uint(index["total_xml_bytes"], LIMITS["max_total_xml_bytes"]), "INDEX_BOUND")
        complete = index["status"] == "COMPLETE"
        _need(index["query_complete"] == complete, "INDEX_STATUS")
        if complete:
            _need(index["no_more_items"] and index["win32_error"] is None and not index["close_errors"]
                  and index["error_stage"] is None and index["reason"] is None, "FALSE_QUERY_COMPLETE")
        report["collection_status"] = index["status"]
        capture = _json(capture_raw)
        captured = _capture(capture, collector_stdout, collector_stderr, LIMITS["max_capture_bytes"])
        _need(capture["timeout_seconds"] == LIMITS["collector_deadline_seconds"], "COLLECTOR_BOUND")
        working = capture.get("working_directory")
        executable = capture.get("executable")
        _windows_path(working)
        _need(_windows_path(executable).endswith("\\pwsh.exe"), "COLLECTOR_COMMAND")
        first_case = expected["actors"][0]["case"]
        native_command = _json(inputs[f"cases/{first_case}/native-command.json"])
        case_path = native_command["arguments"][2]
        windows_root = case_path[:-len("\\cases\\" + first_case)]
        expected_arguments = ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                              working + "\\scripts\\windows\\Collect-H3ApplicationEvents.ps1",
                              "-InputPath", windows_root + "\\actors.json",
                              "-OutputDirectory", windows_root + "\\application-events",
                              "-ExpectedSourceSha", expected_source, "-ExpectedImageSha256", expected_image,
                              "-ExpectedRunId", expected_run_id]
        _need(capture.get("arguments") == expected_arguments, "COLLECTOR_COMMAND")
        if complete:
            summary = _json(collector_stdout)
            expected_summary = {"status": index["status"], "query_complete": True,
                                "records": len(index["records"]) if type(index["records"]) is list else -1,
                                "total_xml_bytes": index["total_xml_bytes"]}
            _need(_encode(summary) == _encode(expected_summary) and collector_stderr == b"", "COLLECTOR_SUMMARY")
        outer_start = utc_filetime(capture["start_call_before_utc"]) if capture.get("start_call_before_utc") else None
        outer_end = utc_filetime(capture["termination_observed_at_utc"]) if capture.get("termination_observed_at_utc") else None
        started = utc_filetime(index["started_at_utc"]) if index["started_at_utc"] is not None else None
        finished = utc_filetime(index["finished_at_utc"]) if index["finished_at_utc"] is not None else None
        queried = utc_filetime(index["query_started_at_utc"]) if index["query_started_at_utc"] is not None else None
        lower, upper = (utc_filetime(expected["query"][k]) for k in ("window_start_utc", "window_end_utc"))
        if complete:
            _need(all(x is not None for x in (outer_start, outer_end, started, finished, queried)), "COLLECTION_TIME")
            _need(outer_start <= started <= queried <= finished <= outer_end and queried >= upper, "COLLECTION_TIME")
            # The preserved capture helper has a 30s process wait, then up to
            # 5s termination confirmation and 5s stream drain. Index finish is
            # not the C# query finish and cannot independently time its 10s loop.
            capture_total_seconds = LIMITS["collector_deadline_seconds"] + 5 + 5
            _need(index["elapsed_milliseconds"] <= LIMITS["collector_deadline_seconds"] * 1000
                  and capture["elapsed_milliseconds"] <= capture_total_seconds * 1000
                  and outer_end - outer_start <= capture_total_seconds * TICKS, "COLLECTOR_BOUND")
        healthy = complete and captured and capture["exit_code"] == 0 and expected["status"] == "READY"
        if not complete: report["reasons"].append("QUERY_INCOMPLETE")
        if not captured or capture["exit_code"] != 0: report["reasons"].append("COLLECTOR_CAPTURE_INCOMPLETE")
        if expected["status"] != "READY": report["reasons"].append("ACTOR_COVERAGE_PARTIAL")
        _need(type(index["records"]) is list and len(index["records"]) <= LIMITS["max_events"]
              and type(xml_files) is dict, "XML_INVENTORY")
        _need(set(xml_files) == {f"{n:03}.xml" for n in range(1, len(index["records"]) + 1)}, "XML_INVENTORY")
        total, seen, matched = 0, set(), set()
        for ordinal, item in enumerate(index["records"], 1):
            name = f"{ordinal:03}.xml"
            _need(type(item) is dict and set(item) == {"ordinal", "file", "bytes", "sha256"}
                  and type(item["ordinal"]) is int and item["ordinal"] == ordinal and item["file"] == name, "XML_INVENTORY")
            raw = xml_files[name]
            _need(type(raw) is bytes and _uint(item["bytes"], LIMITS["max_xml_bytes"], 1)
                  and len(raw) == item["bytes"] and _sha(raw) == item["sha256"], "XML_BINDING")
            total += len(raw); _need(total <= LIMITS["max_total_xml_bytes"] and len(raw.decode("utf-8", "strict").encode("utf-16-le")) + 2 <= LIMITS["max_render_bytes"], "XML_BOUND")
            event = _event(raw)
            _need(lower <= event["ticks"] <= upper, "EVENT_QUERY_WINDOW")
            identity = (event["computer"], event["record_id"])
            _need(identity not in seen, "DUPLICATE_EVENT_RECORD")
            seen.add(identity)
            result = {"ordinal": ordinal, "file": name, "xml_sha256": _sha(raw), "provider": event["provider"],
                      "event_id": event["event_id"], "record_id": event["record_id"],
                      "time_created_utc": event["time_created_utc"], "status": "UNBOUND", "actor_id": None, "reason": None}
            data = event["data"]
            if (event["provider"], event["event_id"]) == ("Windows Error Reporting", 1001):
                result.update(status="WER_CONTEXT_UNBOUND", reason="WER_IDENTITY_NOT_IMPLEMENTED")
            elif (event["provider"], event["event_id"]) != ("Application Error", 1000) or event["version"] != "0":
                result["reason"] = "UNSUPPORTED_SCHEMA"; healthy = False
            elif not all(k in data for k in ("ProcessId", "ProcessCreationTime", "AppPath")):
                result["reason"] = "IDENTITY_FIELDS_MISSING"; healthy = False
            else:
                pid = _number(data["ProcessId"], 32, True)
                creation = _number(data["ProcessCreationTime"], 64, True)
                try:
                    app_path = _windows_path(data["AppPath"])
                except EvidenceError:
                    app_path = None; healthy = False; result["reason"] = "UNSUPPORTED_PATH_FORM"
                candidates = [a for a in expected["actors"] if a["pid"] == pid
                              and int(a["creation_filetime"], 16) == creation
                              and app_path == _windows_path(a["expected_app_path"])
                              and max(creation, utc_filetime(a["native_start_utc"])) <= event["ticks"] <= utc_filetime(a["event_end_utc"])]
                _need(len(candidates) <= 1, "AMBIGUOUS_ACTOR")
                if candidates:
                    actor_id = candidates[0]["actor_id"]
                    matched.add(actor_id); report["matched_record_count"] += 1
                    result.update(status="SOURCE_BOUND_ACTOR_MATCH", actor_id=actor_id, reason=None,
                                  path_evidence="SOURCE_BOUND_DERIVED")
                    for key, cap in (("ModuleName", 256), ("ModulePath", 512), ("ExceptionCode", 32)):
                        if key in data:
                            result["reported_" + key] = data[key][:cap]
                            if len(data[key]) > cap: result["reported_fields_truncated"] = True
                elif result["reason"] is None:
                    result["reason"] = "NO_EXACT_ACTOR_BINDING"
            report["records"].append(result)
        _need(total == index["total_xml_bytes"], "XML_TOTAL_BINDING")
        report["matched_actor_count"] = len(matched)
        report["status"] = "COMPLETE" if healthy else "INCOMPLETE"
        report["observation"] = ("CORRELATED_RECORDS_OBSERVED" if matched else
                                 "NO_CORRELATED_RECORDS_OBSERVED" if healthy else "UNDETERMINED")
        for case in CASES:
            for task in ("A", "B"):
                actor_id = case + ":" + task
                state = "SOURCE_BOUND_ACTOR_MATCH" if actor_id in matched else ("NO_MATCH_OBSERVED" if healthy else "UNDETERMINED")
                report["actors"].append({"actor_id": actor_id, "status": state})
        report["input_bindings"] = expected["input_bindings"] + [
            {"path": "actors.json", "bytes": len(actors_raw), "sha256": _sha(actors_raw)},
            {"path": "application-events/index.json", "bytes": len(index_raw), "sha256": _sha(index_raw)},
            {"path": "event-collector-command.json", "bytes": len(capture_raw), "sha256": _sha(capture_raw)}]
        if len(_encode(report)) > LIMITS["max_capture_bytes"]:
            report.update(status="INCOMPLETE", observation="UNDETERMINED", records=[], reasons=["REPORT_BOUND"])
    except (EvidenceError, UnicodeError) as exc:
        code = str(exc) if isinstance(exc, EvidenceError) else "ENCODING"
        report.update(status="INVALID", observation="UNDETERMINED", reasons=[code], actors=[], records=[], matched_actor_count=0, matched_record_count=0)
    return report


def _encode(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _read(path, limit):
    _need(not path.is_symlink() and path.is_file(), "INPUT_FILE")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    _need(len(data) <= limit, "INPUT_BOUND")
    return data


def _inputs(root):
    names = ["event-run.json", "source-files.json"] + [f"cases/{case}/native{suffix}"
            for case in CASES for suffix in ("-command.json", ".stdout.log", ".stderr.log")]
    result = {}
    for name in names:
        path = root / name
        if path.exists():
            _need(path.resolve().is_relative_to(root), "INPUT_PATH")
            result[name] = _read(path, NATIVE_BUDGET if name.endswith(".log") else JSON_BUDGET)
    return result


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise EvidenceError("ARGUMENTS")


def main(argv=None):
    args = None
    try:
        parser = _Parser(add_help=False)
        parser.add_argument("command", choices=("prepare", "correlate"))
        for name in ("evidence-root", "source", "image", "run-id"):
            parser.add_argument("--" + name, required=True)
        for name in ("input", "events-directory", "collector-capture"):
            parser.add_argument("--" + name)
        args = parser.parse_args(argv)
        root = Path(args.evidence_root).resolve()
        _need(root.is_dir(), "INPUT_FILE")
        context = dict(expected_source=args.source, expected_image=args.image, expected_run_id=args.run_id)
        inputs = _inputs(root)
        if args.command == "prepare":
            _need(not any((args.input, args.events_directory, args.collector_capture)), "ARGUMENTS")
            report = prepare(inputs, **context)
        else:
            for value, relative in ((args.input, "actors.json"), (args.events_directory, "application-events"),
                                    (args.collector_capture, "event-collector-command.json")):
                _need(value is not None and Path(value).resolve() == root / relative, "INPUT_PATH")
            directory = root / "application-events"
            _need(directory.is_dir() and not directory.is_symlink(), "INPUT_PATH")
            children = []
            for child in directory.iterdir():
                children.append(child)
                _need(len(children) <= 65 and (child.name == "index.json" or re.fullmatch(r"(?:00[1-9]|0[1-5][0-9]|06[0-4])\.xml", child.name)), "XML_INVENTORY")
            xml_files = {child.name: _read(child, LIMITS["max_xml_bytes"]) for child in children if child.name != "index.json"}
            report = correlate(inputs, _read(root / "actors.json", JSON_BUDGET),
                               _read(directory / "index.json", JSON_BUDGET), xml_files,
                               _read(root / "event-collector-command.json", JSON_BUDGET),
                               _read(root / "event-collector.stdout.log", LIMITS["max_capture_bytes"]),
                               _read(root / "event-collector.stderr.log", LIMITS["max_capture_bytes"]), **context)
        sys.stdout.buffer.write(_encode(report))
        if report["status"] == "INVALID": return 2
        return 0 if report["status"] in ("READY", "PARTIAL", "COMPLETE") else 1
    except (EvidenceError, OSError) as exc:
        source, image, run_id = (args.source, args.image, args.run_id) if args else (None, None, None)
        schema = "continuityos.h3.application-event-" + ("actors/v1" if args and args.command == "prepare" else "correlation/v1")
        report = _base(schema, source, image, run_id)
        report.update(status="INVALID", may_collect=False, observation="UNDETERMINED",
                      collection_status="UNDETERMINED", matched_actor_count=0, matched_record_count=0,
                      actors=[], cases=[], records=[], input_bindings=[], actor_coverage="UNDETERMINED",
                      query=None, limits=dict(LIMITS),
                      reasons=[str(exc) if isinstance(exc, EvidenceError) else "INPUT_IO"])
        sys.stdout.buffer.write(_encode(report))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
