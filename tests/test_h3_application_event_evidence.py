"""Independent synthetic C13 observation fixtures, not Windows execution tests."""
import copy
import hashlib
from html import escape
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from continuityos.h3 import application_event_evidence as app

SOURCE = "1" * 40
IMAGE = "a" * 64
RUN = "123456789"
CONTEXT = dict(expected_source=SOURCE, expected_image=IMAGE, expected_run_id=RUN)
LIMITS = dict(max_events=64, max_render_bytes=65536, max_xml_bytes=65536,
              max_total_xml_bytes=262144, max_capture_bytes=65536, lag_seconds=10,
              query_deadline_seconds=10, collector_deadline_seconds=30,
              evt_next_timeout_ms=250, max_window_seconds=300)
CASES = ("normal", "cancelled", "killed")
CREATIONS = ("01dd7fd4e59cc6cb", "01dd7fd4e59d43ec", "01dd7fd4e5c86904",
             "01dd7fd4e5c8f315", "01dd7fd4e5e2519c", "01dd7fd4e5e2d6ac")
START = "2026-11-29T07:40:25.0000000Z"
END = "2026-11-29T07:40:26.0000000Z"
EVENT_TIME = "2026-11-29T07:40:25.9000000Z"


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def capture(stdout, stderr, *, pid=900, collector=False):
    return dict(executable="C:\\tools\\pwsh.exe" if collector else "D:\\build\\h3_task_lifecycle.exe",
                arguments=[] if collector else ["--lab", "D:\\fixture-normal", "D:\\evidence\\normal", "normal", SOURCE],
                working_directory="D:\\build", started=True, pid=pid,
                timeout_seconds=30 if collector else 60, timed_out=False,
                exit_code=0 if collector else 1, termination_verified=True,
                start_call_before_utc="2026-11-29T07:40:26.5000000Z" if collector else START,
                termination_observed_at_utc="2026-11-29T07:40:36.3000000Z" if collector else END,
                elapsed_milliseconds=9800 if collector else 1000,
                byte_budget=65536 if collector else 1048576,
                observed_bytes=len(stdout) + len(stderr), output_truncated=False,
                streams_complete=True, utf8_valid=True, error_type=None,
                stdout_bytes=len(stdout), stderr_bytes=len(stderr),
                stdout_sha256=sha(stdout), stderr_sha256=sha(stderr))


def build_fixture():
    """All six synthetic actors exist despite an incomplete C12 runtime result."""
    result = {}
    cases = []
    for index, case in enumerate(CASES):
        host = 900 + index
        records = [dict(event="start", seq=1, schema="continuityos.h3.task-lifecycle-native/v1",
                        case=case, nonce=str(index + 1) * 32, source_sha=SOURCE,
                        image_sha256=IMAGE, host_pid=host)]
        records += [dict(event=name, seq=i) for i, name in enumerate(("profile", "profile", "storage", "storage"), 2)]
        snapshots = []
        for j, task in enumerate(("A", "B")):
            pid = 101 + index * 10 + j
            creation = CREATIONS[index * 2 + j]
            records.append(dict(event="process", seq=6 + j, task=task, phase="initial",
                                pid=pid, creation_filetime=creation, image_sha256=IMAGE))
            snapshots.append(dict(schema="continuityos.h3.task-lifecycle-failure/v1",
                                  kind="owned_process_before_emergency", task=task, pid=pid,
                                  wait_result=0, wait_error_valid=False, wait_error=0,
                                  exit_query_ok=True, exit_code=3221225794, exit_code_hex="c0000142",
                                  exit_query_error=0, creation_bound=True,
                                  bound_creation_filetime=creation, times_query_ok=True,
                                  observed_creation_filetime=creation, creation_matches=True, times_query_error=0))
        records += [dict(event="error", seq=8, reason="WORKER_READY", win32_error=13),
                    dict(event="cleanup", seq=9), dict(event="cleanup", seq=10),
                    dict(event="finish", seq=11, status="C12_TASK_LIFECYCLE_FAIL")]
        stdout = b"".join(encode(x) for x in records)
        stderr = b"".join(encode(x) for x in snapshots)
        command = capture(stdout, stderr, pid=host)
        command["arguments"][1:4] = ["D:\\fixture-" + case, "D:\\evidence\\cases\\" + case, case]
        pre = f"cases/{case}/native"
        result[pre + ".stdout.log"] = stdout
        result[pre + ".stderr.log"] = stderr
        result[pre + "-command.json"] = encode(command)
        cases.append(dict(case=case, native_attempted=True, controller_termination_verified=True,
                          native_exit_code=1, trace_status="TRACE_INCOMPLETE", status="INVALID_OR_INCOMPLETE"))
    result["event-run.json"] = encode(dict(schema="continuityos.h3.task-lifecycle-run/v1",
        expected_source_sha=SOURCE, git_head=SOURCE, git_tree="2" * 40, git_clean_before=True,
        source_stable=False, image_sha256=IMAGE, run_id=RUN, run_attempt="1",
        status="INVALID_OR_INCOMPLETE", cases=cases))
    result["source-files.json"] = encode([dict(name="native/windows/h3_task_lifecycle.c", bytes=76021,
        sha256="daff6f7df4cb59fb3b289a7420c02a3aeec3419bf97e97776124d1cd664f1bd1")])
    return result


def mutate_native(inputs, *, case="normal", stdout=None, stderr=None, command=None):
    pre = f"cases/{case}/native"
    c = json.loads(inputs[pre + "-command.json"])
    if stdout is not None:
        rows = [json.loads(x) for x in inputs[pre + ".stdout.log"].splitlines()]
        stdout(rows)
        inputs[pre + ".stdout.log"] = b"".join(encode(x) for x in rows)
    if stderr is not None:
        rows = [json.loads(x) for x in inputs[pre + ".stderr.log"].splitlines()]
        stderr(rows)
        inputs[pre + ".stderr.log"] = b"".join(encode(x) for x in rows)
    for stream in ("stdout", "stderr"):
        raw = inputs[pre + "." + stream + ".log"]
        c[stream + "_bytes"], c[stream + "_sha256"] = len(raw), sha(raw)
    c["observed_bytes"] = c["stdout_bytes"] + c["stderr_bytes"]
    if command is not None:
        command(c)
    inputs[pre + "-command.json"] = encode(c)


def event_xml(*, pid="0x65", creation="0x" + CREATIONS[0],
              path="D:\\fixture-normal\\launch\\h3_task_lifecycle.exe",
              when=EVENT_TIME, logger_pid="99999", version="0", provider="Application Error",
              event_id="1000", record_id="501", extra="", data=None):
    if data is None:
        data = [("ProcessId", pid), ("ProcessCreationTime", creation), ("AppPath", path),
                ("ModuleName", "example.dll"), ("ModulePath", "C:\\Windows\\System32\\example.dll"),
                ("ExceptionCode", "c0000142")]
    fields = "".join('<Data Name="' + escape(k, quote=True) + '">' + escape(v) + '</Data>' for k, v in data)
    version_xml = "" if version is None else '<Version>' + escape(version) + '</Version>'
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            '<Provider Name="' + escape(provider, quote=True) + '"/><EventID>' + event_id + '</EventID>'
            + version_xml + '<TimeCreated SystemTime="' + when + '"/>'
            '<EventRecordID>' + record_id + '</EventRecordID><Execution ProcessID="' + logger_pid + '"/>'
            '<Channel>Application</Channel><Computer>synthetic-host</Computer></System>'
            '<EventData>' + fields + extra + '</EventData></Event>').encode()


def collection_fixture(inputs, events=None):
    actors = app.prepare(inputs, **CONTEXT)
    actors_raw = encode(actors)
    events = [event_xml()] if events is None else events
    xml = {f"{n:03}.xml": raw for n, raw in enumerate(events, 1)}
    index = dict(schema="continuityos.h3.application-event-collection/v1", actors_sha256=sha(actors_raw),
                 source_sha=SOURCE, image_sha256=IMAGE, run_id=RUN, query=copy.deepcopy(actors["query"]),
                 status="COMPLETE", query_complete=True, no_more_items=True,
                 started_at_utc="2026-11-29T07:40:27.0000000Z",
                 query_started_at_utc="2026-11-29T07:40:36.1000000Z",
                 finished_at_utc="2026-11-29T07:40:36.2000000Z", win32_error=None,
                 error_stage=None, reason=None, close_errors=[], elapsed_milliseconds=9200,
                 records=[dict(ordinal=n, file=name, bytes=len(raw), sha256=sha(raw)) for n, (name, raw) in enumerate(xml.items(), 1)],
                 total_xml_bytes=sum(map(len, xml.values())), limits=dict(LIMITS))
    out, err = encode(dict(status="COMPLETE", query_complete=True, records=len(events), total_xml_bytes=index["total_xml_bytes"])), b''
    cap = capture(out, err, collector=True)
    cap["working_directory"] = "D:\\repo"
    cap["arguments"] = ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                        "D:\\repo\\scripts\\windows\\Collect-H3ApplicationEvents.ps1",
                        "-InputPath", "D:\\evidence\\actors.json",
                        "-OutputDirectory", "D:\\evidence\\application-events",
                        "-ExpectedSourceSha", SOURCE, "-ExpectedImageSha256", IMAGE, "-ExpectedRunId", RUN]
    return dict(inputs=inputs, actors_raw=actors_raw, index_raw=encode(index), xml_files=xml,
                capture_raw=encode(cap), collector_stdout=out, collector_stderr=err)


def change_json(bundle, key, change):
    value = json.loads(bundle[key]); change(value); bundle[key] = encode(value)


def correlate(bundle):
    return app.correlate(**bundle, **CONTEXT)


class PrepareContractTests(unittest.TestCase):
    def test_realistic_failed_trace_and_prefinal_snapshot_are_eligible(self):
        result = app.prepare(build_fixture(), **CONTEXT)
        self.assertEqual(result["status"], "READY")
        self.assertTrue(result["may_collect"])
        self.assertEqual([a["pid"] for a in result["actors"]], [101, 102, 111, 112, 121, 122])
        self.assertEqual(result["actors"][0]["expected_app_path"], "D:\\fixture-normal\\launch\\h3_task_lifecycle.exe")
        self.assertEqual(result["actors"][0]["path_evidence"], "SOURCE_BOUND_DERIVED")
        self.assertEqual(result["query"]["window_end_utc"], "2026-11-29T07:40:36.0000000Z")
        self.assertIn("source-files.json", [b["path"] for b in result["input_bindings"]])
        self.assertFalse(result["source_bytes_independently_verified"])

    def test_success_case_does_not_require_failure_snapshot(self):
        data = build_fixture()
        for case in CASES: mutate_native(data, case=case, stderr=lambda rows: rows.clear())
        self.assertEqual(app.prepare(data, **CONTEXT)["status"], "READY")

    def test_sequential_wait_timeout_then_terminated_exit_is_not_atomicity_error(self):
        data = build_fixture()
        mutate_native(data, stderr=lambda rows: rows[0].update(wait_result=258))
        self.assertEqual(app.prepare(data, **CONTEXT)["status"], "READY")

    def test_missing_actor_is_partial_without_invention(self):
        data = build_fixture()
        mutate_native(data, stdout=lambda rows: rows.__setitem__(slice(6, None), []),
                      stderr=lambda rows: rows.__setitem__(slice(1, None), []))
        result = app.prepare(data, **CONTEXT)
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(len(result["actors"]), 5)
        self.assertNotIn("normal:B", [a["actor_id"] for a in result["actors"]])

    def test_unconfirmed_controller_blocks_all_collection(self):
        data = build_fixture()
        mutate_native(data, command=lambda c: c.update(termination_verified=False))
        result = app.prepare(data, **CONTEXT)
        self.assertEqual(result["status"], "INELIGIBLE")
        self.assertFalse(result["may_collect"])

    def test_snapshot_api_failure_excludes_actor(self):
        data = build_fixture()
        mutate_native(data, stderr=lambda rows: rows[0].update(times_query_ok=False, creation_matches=False, times_query_error=5))
        result = app.prepare(data, **CONTEXT)
        self.assertEqual(result["status"], "PARTIAL")
        self.assertNotIn("normal:A", [a["actor_id"] for a in result["actors"]])

    def test_wrong_context_source_and_native_profile_fail_closed(self):
        for name, change in [("event-run.json", lambda x: x.update(run_id="9")),
                             ("source-files.json", lambda x: x[0].update(sha256="b" * 64))]:
            with self.subTest(name=name):
                data = build_fixture(); value = json.loads(data[name]); change(value); data[name] = encode(value)
                self.assertEqual(app.prepare(data, **CONTEXT)["status"], "INVALID")

    def test_native_identity_mutations_are_rejected(self):
        mutations = [lambda rows: rows[5].update(pid=True),
                     lambda rows: rows[5].update(creation_filetime="0x" + CREATIONS[0]),
                     lambda rows: rows[5].update(image_sha256="b" * 64),
                     lambda rows: rows[6].update(task="A"),
                     lambda rows: rows[6].update(pid=101, creation_filetime=CREATIONS[0])]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                data = build_fixture(); mutate_native(data, stdout=mutate)
                self.assertEqual(app.prepare(data, **CONTEXT)["status"], "INVALID")

    def test_snapshot_substitution_is_rejected(self):
        for key, value in [("pid", 444), ("observed_creation_filetime", CREATIONS[1]),
                           ("exit_code_hex", "00000000"), ("exit_query_ok", 1)]:
            with self.subTest(key=key):
                data = build_fixture(); mutate_native(data, stderr=lambda rows: rows[0].update({key: value}))
                self.assertEqual(app.prepare(data, **CONTEXT)["status"], "INVALID")

    def test_digest_mismatch_and_duplicate_json_keys_rejected(self):
        data = build_fixture(); data["cases/normal/native.stdout.log"] += b"x"
        self.assertEqual(app.prepare(data, **CONTEXT)["reasons"], ["CAPTURE_BINDING"])
        data = build_fixture(); data["event-run.json"] = b'{"schema":1,"schema":2}'
        self.assertEqual(app.prepare(data, **CONTEXT)["reasons"], ["DUPLICATE_JSON_KEY"])

    def test_ambiguous_fixture_paths_rejected(self):
        for value in ("D:\\fixture\\..\\normal", "D:\\fixture.\\normal", "\\\\server\\share", "D:\\fixtur\u0130-normal", "D:\\fixture-normal:stream"):
            with self.subTest(path=value):
                data = build_fixture(); mutate_native(data, command=lambda c: c["arguments"].__setitem__(1, value))
                self.assertEqual(app.prepare(data, **CONTEXT)["status"], "INVALID")

    def test_time_parser_keeps_seventh_digit_and_rejects_rounding(self):
        self.assertEqual(app.utc_filetime("1601-01-01T00:00:00.0000001Z"), 1)
        self.assertEqual(app.filetime_utc(1), "1601-01-01T00:00:00.0000001Z")
        self.assertEqual(app.utc_filetime("1601-01-01T00:00:00.9999999+00:00"), 9999999)
        for text in ("1601-01-01T00:00:00.00000001Z", "2026-11-29T07:40:25+01:00", "2026-02-30T00:00:00Z"):
            with self.subTest(text=text), self.assertRaises(app.EvidenceError): app.utc_filetime(text)


class CorrelationContractTests(unittest.TestCase):
    def test_positive_match_is_source_bound_and_not_root_cause(self):
        report = correlate(collection_fixture(build_fixture()))
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["matched_actor_count"], 1)
        self.assertEqual(report["records"][0]["status"], "SOURCE_BOUND_ACTOR_MATCH")
        self.assertEqual(report["records"][0]["reported_ModuleName"], "example.dll")
        self.assertEqual(report["root_cause"], "UNKNOWN")
        self.assertEqual(report["runtime_admission"], "HOLD")
        self.assertFalse(report["production_can_execute"])
        self.assertEqual(report["artifact_authenticity"], "UNVERIFIED")

    def test_decimal_identity_forms_are_explicitly_supported(self):
        report = correlate(collection_fixture(build_fixture(), [event_xml(pid="101", creation=str(int(CREATIONS[0], 16)))]))
        self.assertEqual(report["matched_actor_count"], 1)

    def test_system_execution_pid_never_substitutes_fault_pid(self):
        report = correlate(collection_fixture(build_fixture(), [event_xml(pid="0x777", logger_pid="101")]))
        self.assertEqual(report["matched_actor_count"], 0)
        report = correlate(collection_fixture(build_fixture(), [event_xml(logger_pid="888888")]))
        self.assertEqual(report["matched_actor_count"], 1)

    def test_missing_eventdata_identity_does_not_use_logger_pid(self):
        report = correlate(collection_fixture(build_fixture(), [event_xml(logger_pid="101", data=[("AppPath", "D:\\fixture-normal\\launch\\h3_task_lifecycle.exe")])]))
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(report["observation"], "UNDETERMINED")

    def test_pid_reuse_wrong_creation_path_and_case_do_not_match(self):
        variants = [dict(creation="0x" + CREATIONS[1]), dict(pid="102"),
                    dict(path="D:\\build\\h3_task_lifecycle.exe"),
                    dict(path="D:\\fixture-killed\\launch\\h3_task_lifecycle.exe")]
        for kwargs in variants:
            with self.subTest(kwargs=kwargs):
                result = correlate(collection_fixture(build_fixture(), [event_xml(**kwargs)]))
                self.assertEqual(result["matched_actor_count"], 0)

    def test_ascii_case_only_path_equivalence(self):
        good = event_xml(path="d:\\FIXTURE-NORMAL\\LAUNCH\\H3_TASK_LIFECYCLE.EXE")
        self.assertEqual(correlate(collection_fixture(build_fixture(), [good]))["matched_actor_count"], 1)
        for path in ("D:\\fixture-normal\\launch\\.\\h3_task_lifecycle.exe", "\\\\?\\D:\\fixture-normal\\launch\\h3_task_lifecycle.exe", "D:\\f\u0131xture-normal\\launch\\h3_task_lifecycle.exe"):
            result = correlate(collection_fixture(build_fixture(), [event_xml(path=path)]))
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertEqual(result["matched_actor_count"], 0)

    def test_versions_are_closed_before_characterization(self):
        for version in (None, "1", "00", "0x0"):
            with self.subTest(version=version):
                report = correlate(collection_fixture(build_fixture(), [event_xml(version=version)]))
                self.assertEqual(report["status"], "INCOMPLETE")
                self.assertEqual(report["observation"], "UNDETERMINED")
                self.assertEqual(report["records"][0]["reason"], "UNSUPPORTED_SCHEMA")

    def test_consumed_system_scalars_reject_nested_elements(self):
        original = event_xml()
        substitutions = [(b"</" + name + b">", b"<Unknown>1</Unknown></" + name + b">")
                         for name in (b"Version", b"EventID", b"Channel", b"Computer", b"EventRecordID")]
        substitutions += [
            (b'<Provider Name="Application Error"/>',
             b'<Provider Name="Application Error"><Unknown>1</Unknown></Provider>'),
            (b'<TimeCreated SystemTime="' + EVENT_TIME.encode() + b'"/>',
             b'<TimeCreated SystemTime="' + EVENT_TIME.encode() + b'"><Unknown>1</Unknown></TimeCreated>')]
        for old, new in substitutions:
            with self.subTest(field=old):
                self.assertIn(old, original)
                result = correlate(collection_fixture(build_fixture(), [original.replace(old, new)]))
                self.assertEqual(result["status"], "INVALID")
                self.assertEqual(result["reasons"], ["XML_SCALAR"])
                self.assertEqual(result["matched_actor_count"], 0)
                self.assertEqual(result["observation"], "UNDETERMINED")

    def test_attribute_only_system_leaves_reject_text(self):
        original = event_xml()
        substitutions = [
            (b'<Provider Name="Application Error"/>', b'<Provider Name="Application Error">unexpected</Provider>'),
            (b'<TimeCreated SystemTime="' + EVENT_TIME.encode() + b'"/>',
             b'<TimeCreated SystemTime="' + EVENT_TIME.encode() + b'">unexpected</TimeCreated>')]
        for old, new in substitutions:
            with self.subTest(field=old):
                result = correlate(collection_fixture(build_fixture(), [original.replace(old, new)]))
                self.assertEqual(result["status"], "INVALID")
                self.assertEqual(result["reasons"], ["XML_SCALAR"])
                self.assertEqual(result["matched_actor_count"], 0)

    def test_attribute_only_system_leaves_allow_whitespace(self):
        raw = event_xml().replace(b'<Provider Name="Application Error"/>',
                                 b'<Provider Name="Application Error"> \n\t</Provider>')
        raw = raw.replace(b'<TimeCreated SystemTime="' + EVENT_TIME.encode() + b'"/>',
                          b'<TimeCreated SystemTime="' + EVENT_TIME.encode() + b'"> \n\t</TimeCreated>')
        result = correlate(collection_fixture(build_fixture(), [raw]))
        self.assertEqual(result["status"], "COMPLETE")
        self.assertEqual(result["matched_actor_count"], 1)
        self.assertEqual(result["root_cause"], "UNKNOWN")

    def test_wer_is_unbound_despite_identical_identity_or_report_id(self):
        wer = event_xml(provider="Windows Error Reporting", event_id="1001", record_id="502")
        report = correlate(collection_fixture(build_fixture(), [wer]))
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["matched_actor_count"], 0)
        self.assertEqual(report["records"][0]["status"], "WER_CONTEXT_UNBOUND")

    def test_partial_actor_coverage_keeps_positive_but_no_excluded_negative(self):
        inputs = build_fixture()
        mutate_native(inputs, stdout=lambda rows: rows.__setitem__(slice(6, None), []),
                      stderr=lambda rows: rows.__setitem__(slice(1, None), []))
        report = correlate(collection_fixture(inputs))
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(report["matched_actor_count"], 1)
        self.assertEqual(next(a for a in report["actors"] if a["actor_id"] == "normal:B")["status"], "UNDETERMINED")
        report = correlate(collection_fixture(inputs, []))
        self.assertEqual(report["observation"], "UNDETERMINED")

    def test_empty_complete_collection_is_scoped_negative_only(self):
        result = correlate(collection_fixture(build_fixture(), []))
        self.assertEqual(result["status"], "COMPLETE")
        self.assertEqual(result["observation"], "NO_CORRELATED_RECORDS_OBSERVED")
        self.assertEqual(result["root_cause"], "UNKNOWN")

    def test_incomplete_query_statuses_never_mean_absence(self):
        for status in ("ACCESS_DENIED", "CHANNEL_UNAVAILABLE", "QUERY_ERROR", "TIMEOUT", "LIMIT_REACHED", "RENDER_ERROR", "WRITE_ERROR", "CLOSE_ERROR"):
            with self.subTest(status=status):
                b = collection_fixture(build_fixture(), [])
                change_json(b, "index_raw", lambda x: x.update(status=status, query_complete=False, no_more_items=False, win32_error=5, error_stage="query", reason="FIXED_FAILURE", query_started_at_utc=None))
                change_json(b, "capture_raw", lambda x: x.update(exit_code=1))
                r = correlate(b)
                self.assertEqual(r["status"], "INCOMPLETE")
                self.assertEqual(r["observation"], "UNDETERMINED")

    def test_nonstring_status_is_invalid_without_unhandled_type_error(self):
        for value in ([], {}, None, True, 1, 1.5):
            with self.subTest(value=value):
                bundle = collection_fixture(build_fixture())
                change_json(bundle, "index_raw", lambda index: index.update(status=value))
                result = correlate(bundle)
                self.assertEqual(result["status"], "INVALID")
                self.assertEqual(result["reasons"], ["INDEX_STATUS"])
                self.assertEqual(result["matched_actor_count"], 0)
                self.assertEqual(result["observation"], "UNDETERMINED")

    def test_false_complete_and_wrong_bounds_rejected(self):
        mutations = [dict(no_more_items=False), dict(win32_error=5), dict(close_errors=[5]),
                     dict(error_stage="close"), dict(query_complete=False), dict(total_xml_bytes=True),
                     dict(elapsed_milliseconds=30001), dict(query_started_at_utc=None)]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                b = collection_fixture(build_fixture(), [])
                change_json(b, "index_raw", lambda x: x.update(mutation))
                self.assertEqual(correlate(b)["status"], "INVALID")

    def test_capture_failed_or_truncated_never_promotes_absence(self):
        for mutation in (dict(timed_out=True), dict(output_truncated=True), dict(termination_verified=False), dict(exit_code=1)):
            b = collection_fixture(build_fixture(), [])
            change_json(b, "capture_raw", lambda x: x.update(mutation))
            self.assertEqual(correlate(b)["status"], "INCOMPLETE")
            self.assertEqual(correlate(b)["observation"], "UNDETERMINED")

    def test_collection_identity_and_raw_hash_mutations_rejected(self):
        for mutation in (dict(run_id="999"), dict(actors_sha256="b" * 64), dict(source_sha="2" * 40), dict(image_sha256="b" * 64)):
            b = collection_fixture(build_fixture()); change_json(b, "index_raw", lambda x: x.update(mutation))
            self.assertEqual(correlate(b)["status"], "INVALID")
        b = collection_fixture(build_fixture()); b["xml_files"]["001.xml"] += b" "
        self.assertEqual(correlate(b)["reasons"], ["XML_BINDING"])
        b = collection_fixture(build_fixture()); b["collector_stdout"] += b" "
        self.assertEqual(correlate(b)["reasons"], ["CAPTURE_BINDING"])

    def test_duplicate_data_json_and_event_records_rejected(self):
        raw = event_xml(extra='<Data Name="ProcessId">101</Data>')
        self.assertEqual(correlate(collection_fixture(build_fixture(), [raw]))["reasons"], ["DUPLICATE_EVENT_DATA"])
        b = collection_fixture(build_fixture()); b["index_raw"] = b'{"schema":1,"schema":2}'
        self.assertEqual(correlate(b)["reasons"], ["DUPLICATE_JSON_KEY"])
        self.assertEqual(correlate(collection_fixture(build_fixture(), [event_xml(), event_xml()]))["reasons"], ["DUPLICATE_EVENT_RECORD"])

    def test_numeric_forms_are_not_guessed_or_rounded(self):
        for value in ("101.0", "1e2", "+101", " 101", "0101", "0X65", "65h", "0x100000000", "-1"):
            with self.subTest(value=value):
                self.assertEqual(correlate(collection_fixture(build_fixture(), [event_xml(pid=value)]))["status"], "INVALID")
        r = correlate(collection_fixture(build_fixture(), [event_xml(creation="0x" + f"{int(CREATIONS[0],16)+1:016x}")]))
        self.assertEqual(r["matched_actor_count"], 0)

    def test_dtd_entities_malformed_namespace_and_nested_data_rejected(self):
        xml = event_xml()
        values = [b'<!DOCTYPE Event [<!ENTITY e "x">]>' + xml, b'<!DOCTYPE Event SYSTEM "file:///etc/passwd">' + xml,
                  xml.replace(b'example.dll', b'&unknown;'), xml[:-3], xml.replace(b'http://schemas.microsoft.com/win/2004/08/events/event', b'urn:fake'),
                  xml.replace(b'>0x65</Data>', b'><X>0x65</X></Data>')]
        for raw in values:
            with self.subTest(raw=raw[:60]): self.assertEqual(correlate(collection_fixture(build_fixture(), [raw]))["status"], "INVALID")

    def test_time_window_end_is_exact_to_100ns(self):
        at_end = event_xml(when="2026-11-29T07:40:36.0000000Z")
        self.assertEqual(correlate(collection_fixture(build_fixture(), [at_end]))["matched_actor_count"], 1)
        after = event_xml(when="2026-11-29T07:40:36.0000001Z")
        self.assertEqual(correlate(collection_fixture(build_fixture(), [after]))["reasons"], ["EVENT_QUERY_WINDOW"])
        before_creation = event_xml(when="2026-11-29T07:40:25.0000001Z")
        self.assertEqual(correlate(collection_fixture(build_fixture(), [before_creation]))["matched_actor_count"], 0)

    def test_event_limit_and_unsafe_manifest_name_rejected(self):
        b = collection_fixture(build_fixture(), [event_xml(record_id=str(500+i)) for i in range(65)])
        self.assertEqual(correlate(b)["status"], "INVALID")
        b = collection_fixture(build_fixture()); change_json(b, "index_raw", lambda x: x["records"][0].update(file="../001.xml"))
        self.assertEqual(correlate(b)["status"], "INVALID")

    def test_collector_command_context_cannot_be_rebound_to_other_operation(self):
        for mutate in (lambda c: c.update(executable="C:\\tools\\other.exe"),
                       lambda c: c.update(working_directory="D:\\other-repo"),
                       lambda c: c["arguments"].__setitem__(6, "D:\\other-evidence\\actors.json"),
                       lambda c: c["arguments"].__setitem__(10, "2" * 40),
                       lambda c: c["arguments"].append("-Extra")):
            with self.subTest(mutate=mutate):
                b = collection_fixture(build_fixture()); change_json(b, "capture_raw", mutate)
                self.assertEqual(correlate(b)["reasons"], ["COLLECTOR_COMMAND"])

    def test_float_policy_aliases_and_false_summary_are_rejected(self):
        for mutate in (lambda x: x["limits"].update(max_events=64.0),
                       lambda x: x["query"]["providers"][0].update(event_id=1000.0)):
            b = collection_fixture(build_fixture()); change_json(b, "index_raw", mutate)
            self.assertEqual(correlate(b)["reasons"], ["INDEX_BINDING"])
        for stdout, stderr in ((encode(dict(status="COMPLETE", query_complete=True, records=0, total_xml_bytes=0)), b''),
                               (b'{"status":"COMPLETE","status":"COMPLETE"}', b''),
                               (None, b'unexpected stderr')):
            b = collection_fixture(build_fixture())
            if stdout is not None: b["collector_stdout"] = stdout
            b["collector_stderr"] = stderr
            def rebind(c):
                for name in ("stdout", "stderr"):
                    raw = b["collector_" + name]; c[name + "_bytes"] = len(raw); c[name + "_sha256"] = sha(raw)
                c["observed_bytes"] = c["stdout_bytes"] + c["stderr_bytes"]
            change_json(b, "capture_raw", rebind)
            self.assertEqual(correlate(b)["status"], "INVALID")

    def test_capture_drain_and_post_query_work_are_not_inner_query_duration(self):
        b = collection_fixture(build_fixture())
        change_json(b, "index_raw", lambda x: x.update(finished_at_utc="2026-11-29T07:40:47.0000000Z", elapsed_milliseconds=20000))
        change_json(b, "capture_raw", lambda x: x.update(termination_observed_at_utc="2026-11-29T07:40:58.0000000Z", elapsed_milliseconds=31500))
        self.assertEqual(correlate(b)["status"], "COMPLETE")
        # No separately captured query end exists, so this is no assertion
        # about actual C# query duration; its deadline remains source-enforced.

    def test_unicode_decimal_time_digits_are_not_utc_grammar(self):
        with self.assertRaises(app.EvidenceError):
            app.utc_filetime("٢٠٢٦-11-29T07:40:25.0000000Z")

    def test_consistent_replay_never_gains_runtime_authority(self):
        bundle = collection_fixture(build_fixture())
        self.assertEqual(correlate(bundle), correlate(bundle))
        self.assertEqual(correlate(bundle)["execution_provenance"], "UNVERIFIED")
        self.assertFalse(correlate(bundle)["native_execution_performed"])


class CommandLineTests(unittest.TestCase):
    def write_fixture(self, root, bundle):
        for name, raw in bundle["inputs"].items():
            f = root / name; f.parent.mkdir(parents=True, exist_ok=True); f.write_bytes(raw)
        (root / "actors.json").write_bytes(bundle["actors_raw"])
        directory = root / "application-events"; directory.mkdir()
        (directory / "index.json").write_bytes(bundle["index_raw"])
        for name, raw in bundle["xml_files"].items(): (directory / name).write_bytes(raw)
        (root / "event-collector-command.json").write_bytes(bundle["capture_raw"])
        (root / "event-collector.stdout.log").write_bytes(bundle["collector_stdout"])
        (root / "event-collector.stderr.log").write_bytes(bundle["collector_stderr"])

    def invoke(self, root, command):
        args = [sys.executable, "-B", "-m", "continuityos.h3.application_event_evidence", command,
                "--evidence-root", str(root), "--source", SOURCE, "--image", IMAGE, "--run-id", RUN]
        if command == "correlate": args += ["--input", str(root / "actors.json"), "--events-directory", str(root / "application-events"), "--collector-capture", str(root / "event-collector-command.json")]
        return subprocess.run(args, capture_output=True, check=False)

    def test_cli_exit0_exit1_exit2_json_and_no_input_writes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); bundle = collection_fixture(build_fixture())
            self.write_fixture(root, bundle)
            before = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}
            for command in ("prepare", "correlate"):
                result = self.invoke(root, command)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, b'')
                self.assertFalse(json.loads(result.stdout)["production_can_execute"])
            after = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}
            self.assertEqual(before, after)
            index = json.loads(bundle["index_raw"]); index.update(status="QUERY_ERROR", query_complete=False, no_more_items=False, win32_error=5, error_stage="query", reason="QUERY_FAILED")
            (root / "application-events/index.json").write_bytes(encode(index))
            result = self.invoke(root, "correlate"); self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["observation"], "CORRELATED_RECORDS_OBSERVED")
            (root / "application-events/index.json").write_bytes(b'{"x":1,"x":2}')
            result = self.invoke(root, "correlate"); self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["status"], "INVALID")

    def test_missing_files_error_still_has_runner_summary_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.invoke(Path(temp), "correlate")
            value = json.loads(result.stdout)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(value["matched_actor_count"], 0)
            self.assertIsInstance(value["collection_status"], str)
            self.assertEqual(value["root_cause"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
