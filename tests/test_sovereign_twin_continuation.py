"""Synthetic regression tests for continuation retrieval in the local Twin."""

from __future__ import annotations

from contextlib import contextmanager
import json
import time

import pytest

from continuityos.adapters import ImportRecord, import_records
from continuityos.memory import Memory
from continuityos.sovereign_twin_runtime import (
    PersonTwinEvidenceError,
    SovereignTwinRuntime,
    _is_continuation_cue,
)


CUES = (
    "Го", "ПРОДОЛЖАЙ!", "дальше", "продолжай с проверки",
    "го, проверим", "Дальше... результаты", "go on", "  Keep going!  ",
    "continue", "Continue current work", "ＣＯＮＴＩＮＵＥ",
    "go on with the audit", "keep going please", "continue—now",
)
ORDINARY = (
    "итого", "дорого", "план на завтра", "пойдём дальше",
    "Покажи последние результаты", "гоночный", "город", "продолжайте",
    "continued", "discontinue", "context", "keeping going", "go only",
    "go", "keep goingaway", "go online", "What is the capital of Peru?",
)
PREFERENCE = "preference:continuation_shorthand"
AUTHORITY = "system:authority-generic-go"


class LocalVectors:
    def __init__(self):
        self.calls = []

    def embed(self, text, *, model, task):
        self.calls.append(text)
        return [1.0, 0.0]


@contextmanager
def _fixture(path, populate, limit):
    """Give the vector distractor priority in ordinary recall."""
    writer = Memory(
        str(path),
        embedder=lambda text: [1.0, 0.0] if text == "Violet" else [0.0, 1.0],
    )
    try:
        expected = populate(writer)
    finally:
        writer.store.con.close()
    client = LocalVectors()
    runtime = SovereignTwinRuntime(str(path), client=client, recall_k=limit)
    try:
        assert runtime.memory.store.con.execute("PRAGMA query_only").fetchone()[0] == 1
        yield runtime, expected, client
    finally:
        runtime.close()


def _header(code, status="ACTIVE"):
    return f"Current queue [{code}] class=CURRENT_SESSION; status={status}"


def _session(mem, code, text=None, **overrides):
    fields = dict(key=f"queue:{code}", mtype="project_state", tags=["queue", "current-session"])
    return mem.remember(text or _header(code), **(fields | overrides))


def _seed(mem):
    earlier = _session(mem, "OLD")
    pref = mem.remember("Resume the example", "facts", key=PREFERENCE)
    auth = mem.remember("Example policy", "guides", key=AUTHORITY)
    session = _session(mem, "NEW")
    noise = mem.remember("Violet")
    assert earlier < session
    return [pref, auth, session, noise]


@pytest.mark.parametrize("limit", [1, 2, 3, 4, 8])
def test_pins_precede_ordinary_recall(tmp_path, limit):
    with _fixture(tmp_path / "example.db", _seed, limit) as (runtime, expected, client):
        for query in CUES:
            assert _is_continuation_cue(query)
            items = runtime.evidence(query)
            ids = [entry.id for entry in items]
            assert ids[:4] == expected[:limit]
            assert len(ids) == len(set(ids)) <= limit
            assert [entry.why for entry in items[:3]] == [
                "continuation-exact-key",
                "continuation-authority-exact-key",
                "continuation-current-session",
            ][:limit]
        assert client.calls == ([] if limit <= 3 else list(CUES))


def test_other_questions_keep_normal_recall(tmp_path):
    with _fixture(tmp_path / "ordinary.db", _seed, 8) as (runtime, _, _client):
        for query in ORDINARY:
            assert not _is_continuation_cue(query)
            baseline = super(SovereignTwinRuntime, runtime).evidence(query)
            assert runtime.evidence(query) == baseline


def test_only_latest_applicable_session_in_notes_can_be_pinned(tmp_path):
    def seed(mem):
        expected = _seed(mem)
        for n, meta in enumerate((
            {"valid_to": time.time() - 60}, {"valid_to": time.time() + 86400},
            {"valid_from": time.time() + 86400},
            {"status": "DELETED"}, {"status": "EXPIRED"}, {"status": "REVOKED"},
            {"status": "SUPERSEDED"}, {"status": "REJECTED"},
            {"active": False}, {"superseded_by": 123},
            {"import": True}, {"accepted": False}, {"review_status": "UNREVIEWED"},
            {"admission_status": "CANDIDATE"}, {"admission_status": "QUARANTINED"},
        )):
            _session(mem, f"BLOCKED_{n}", meta=meta)
        _session(mem, "OTHER", namespace="docs")
        for n, text in enumerate((
            "subclass=CURRENT_SESSION", "class=CURRENTXSESSION",
            "class=CURRENT_SESSION_OLD", "class=CURRENT-SESSIONS",
        )):
            _session(mem, f"INVALID_{n}", f"Current queue [INVALID_{n}] {text}; status=ACTIVE")
        return expected

    with _fixture(tmp_path / "markers.db", seed, 3) as (runtime, expected, _client):
        assert [entry.id for entry in runtime.evidence("го")] == expected[:3]


@pytest.mark.parametrize("offset", [-0.001, 0.0, 0.001])
def test_session_candidates_share_one_validity_time(tmp_path, monkeypatch, offset):
    start = time.time() + 60

    def seed(mem):
        previous = _session(mem, "OLD", valid_from=start - 10)
        _session(mem, "A", valid_from=start)
        latest = _session(mem, "B", valid_from=start)
        return previous if offset < 0 else latest

    with _fixture(tmp_path / "clock.db", seed, 1) as (runtime, expected, client):
        # A and B become valid together. A can never outrank B.
        first = iter([start + offset])
        with monkeypatch.context() as clock:
            clock.setattr(time, "time", lambda: next(first, start + 0.002))
            items = runtime.evidence("го")
        assert [(v.id, v.why) for v in items] == [(expected, "continuation-current-session")]
        assert not client.calls


@pytest.mark.parametrize("latest", ["queue_item", "project_state", "revoked_project"])
def test_queue_formats_compete_by_id_and_validity(tmp_path, latest):
    def seed(mem):
        def queue_item():
            return _session(mem, "A", mtype="queue_item", tags=["CURRENT_SESSION", "queue"])

        if latest == "queue_item":
            _session(mem, "B")
            return queue_item()
        first = queue_item()
        if latest == "revoked_project":
            _session(mem, "B", meta={"status": "REVOKED"})
            return first
        return _session(mem, "B")

    with _fixture(tmp_path / "formats.db", seed, 1) as (runtime, expected, client):
        assert [(v.id, v.why) for v in runtime.evidence("го")] == [
            (expected, "continuation-current-session"),
        ]
        assert not client.calls


@pytest.mark.parametrize("kind, tag", [
    ("project_state", "current-session"), ("queue_item", "CURRENT_SESSION"),
])
@pytest.mark.parametrize("value, eligible", [
    ("REVOKED", False), ("deleted; actionability=READ_ONLY", False),
    ("Expired  ; note=active", False), ("REJECTED\r\nstatus=ACTIVE", False),
    ("SUPERSEDED\nmore text", False), ("REVOKED_PENDING", True),
    ("NOT_REVOKED", True), ("ACTIVE__REVIEW; note=status=REVOKED", True),
    ("ACTIVE\nstatus=DELETED", True),
])
def test_header_status_affects_pinning_only(tmp_path, kind, tag, value, eligible):
    def seed(mem):
        earlier = _session(mem, "EARLIER")
        latest = _session(mem, "LATEST", _header("LATEST", value), mtype=kind, tags=["queue", tag])
        return earlier, latest

    with _fixture(tmp_path / "status.db", seed, 8) as (runtime, ids, _client):
        items = runtime.evidence("го")
        assert [e.id for e in items if e.why == "continuation-current-session"] == [
            ids[1] if eligible else ids[0]
        ]
        assert {e.id for e in items} == set(ids)  # Ordinary recall still includes both.


@pytest.mark.parametrize("text", [
    "Example only: class=CURRENT_SESSION is not a live marker",
    "Example class=CURRENT_SESSION new",
    "class=CURRENT_SESSION old",
    "class=CURRENT_SESSION is not a live marker",
    _header("NEW"),  # Exact textual copy, without the structured fields.
])
def test_newer_plain_note_cannot_displace_session(tmp_path, text):
    def seed(mem):
        expected = _seed(mem)
        assert mem.remember(text) > expected[2]
        return expected[:3]

    with _fixture(tmp_path / "mention.db", seed, 3) as (runtime, expected, client):
        items = runtime.evidence("го")
        assert [item.id for item in items] == expected
        assert items[-1].why == "continuation-current-session"
        assert not client.calls


@pytest.mark.parametrize("fields", [
    {"key": None}, {"key": "queue:OTHER"}, {"mtype": "fact"}, {"tags": ["queue"]},
    {"mtype": "queue_item"}, {"tags": ["queue", "CURRENT_SESSION"]},
    {"mtype": "queue_item", "tags": ["CURRENT_SESSION"]},
    {"tags": ["current-session"]}, {"text": "Current queue [COPY] class=CURRENT_SESSION;"},
    {"text": "Current queue [COPY] class=CURRENT_SESSION; status="},
    {"text": "See below\n" + _header("COPY")},
    {"text": "Current queue [COPY] class=OTHER; see class=CURRENT_SESSION"},
    {"text": _header("COPY").replace("SESSION;", "SESSION-OLD;")},
])
def test_inconsistent_session_fields_do_not_pin(tmp_path, fields):
    def seed(mem):
        return _session(mem, "COPY", **fields)

    with _fixture(tmp_path / "copy.db", seed, 8) as (runtime, copy, _client):
        items = runtime.evidence("дальше")
        assert items == super(SovereignTwinRuntime, runtime).evidence("дальше")
        assert [item.id for item in items] == [copy]


@pytest.mark.parametrize("column, raw", [
    ("tags", "{"), ("tags", '"queue,current-session"'), ("meta", "["), ("meta", "null"),
])
@pytest.mark.parametrize("limit", [1, 8])
@pytest.mark.parametrize("other_queue", [False, True])
def test_broken_queue_metadata_cannot_displace_valid_pin(tmp_path, column, raw, limit, other_queue):
    def seed(mem):
        live = _session(mem, "GOOD") if other_queue else None
        _session(mem, "BAD")  # The broken revision must still shadow this one for pinning.
        broken = _session(mem, "BAD")
        sql = {"tags": "UPDATE items SET tags=? WHERE id=?",
               "meta": "UPDATE items SET meta=? WHERE id=?"}
        with mem.store.transaction():
            mem.store.con.execute(sql[column], (raw, broken))
        return live, broken, mem.remember("Violet")

    with _fixture(tmp_path / "broken.db", seed, limit) as (runtime, ids, client):
        live, broken, ordinary = ids
        items = runtime.evidence("го")
        pins = [v.id for v in items if v.why == "continuation-current-session"]
        assert pins == ([live] if other_queue else [])
        returned = [v.id for v in items]
        assert broken not in returned
        assert len(set(returned)) == len(returned) <= limit
        if len(pins) < limit:
            assert ordinary in returned
        else:
            assert not client.calls


@pytest.mark.parametrize("kind, tag", [
    ("project_state", "current-session"), ("queue_item", "CURRENT_SESSION"),
])
@pytest.mark.parametrize("extra", [123, {}, None])
@pytest.mark.parametrize("limit", [1, 8])
@pytest.mark.parametrize("other_queue", [False, True])
def test_non_string_tag_invalidates_entire_revision(tmp_path, kind, tag, extra, limit, other_queue):
    def seed(mem):
        live = _session(mem, "GOOD") if other_queue else None
        previous = _session(mem, "BAD")
        broken = _session(mem, "BAD", mtype=kind, tags=["queue", tag])
        with mem.store.transaction():
            mem.store.con.execute("UPDATE items SET tags=? WHERE id=?",
                                  (json.dumps(["queue", tag, extra]), broken))
        return live, previous, broken, mem.remember("Violet")

    with _fixture(tmp_path / "mixed.db", seed, limit) as (runtime, ids, client):
        live, previous, broken, ordinary = ids
        hits = runtime.evidence("го")
        pins = [e.id for e in hits if e.why == "continuation-current-session"]
        assert pins == ([live] if other_queue else [])
        returned = [e.id for e in hits]
        assert broken not in returned
        assert len(set(returned)) == len(returned) <= limit
        if limit == 1 and other_queue:
            assert returned == [live]
            assert not client.calls
        else:
            assert ordinary in returned
        if limit == 8:
            assert previous in returned  # Ordinary history, never re-pinned.


def test_imported_header_remains_ordinary_recall(tmp_path):
    def seed(mem):
        _session(mem, "EARLIER")
        live = _session(mem, "LATEST_2", _header("LATEST_2").replace("CURRENT_SESSION", "current_session"),
                        valid_from=time.time() - 60)
        imported = import_records([ImportRecord(_header("HISTORY"))], mem, namespace="notes")
        return live, imported.ids[0]

    with _fixture(tmp_path / "history.db", seed, 8) as (runtime, ids, _client):
        items = runtime.evidence("continue")
        assert [v.id for v in items if v.why == "continuation-current-session"] == [ids[0]]
        assert ids[1] in [v.id for v in items[1:]]


@pytest.mark.parametrize("change", [
    {"meta": {"status": "REVOKED"}},
    {"text": _header("SAME", "REVOKED")},
    {"text": "Queue closed"},
    {"valid_to": 1},
])
@pytest.mark.parametrize("other_queue", [False, True])
def test_older_revision_of_same_key_is_never_pinned(tmp_path, change, other_queue):
    def seed(mem):
        other = _session(mem, "OTHER") if other_queue else None
        _session(mem, "SAME")
        # remember() allows repeat keys without attaching superseded_by.
        current = _session(mem, "SAME", **change)
        assert mem.find("notes", "queue:SAME").id == current
        return [other] if other_queue else []

    with _fixture(tmp_path / "revision.db", seed, 8) as (runtime, expected, _client):
        assert [e.id for e in runtime.evidence("го")
                if e.why == "continuation-current-session"] == expected


@pytest.mark.parametrize("fallback", [False, True])
def test_no_valid_pins_returns_only_normal_evidence(tmp_path, fallback):
    def seed(mem):
        mem.remember("Old", "facts", key=PREFERENCE, meta={"active": False})
        mem.remember("Ended", "guides", key=AUTHORITY, valid_to=time.time() - 60)
        _session(mem, "OLD", meta={"status": "REVOKED"})
        return [mem.remember("Violet", "docs")] if fallback else []

    with _fixture(tmp_path / "fallback.db", seed, 8) as (runtime, expected, _client):
        assert [entry.id for entry in runtime.evidence("дальше")] == expected


def test_pinned_and_normal_evidence_share_one_snapshot(tmp_path, monkeypatch):
    with _fixture(tmp_path / "snapshot.db", _seed, 8) as (runtime, expected, _client):
        mem = runtime.memory
        con = mem.store.con
        events = []

        def observe(name, original):
            def checked(*args, **kwargs):
                assert con.in_transaction
                events.append(name)
                return original(*args, **kwargs)
            return checked

        for name in ("find", "recall"):
            monkeypatch.setattr(mem, name, observe(name, getattr(mem, name)))
        assert [v.id for v in runtime.evidence("continue")][:4] == expected
        assert events == ["find", "find", "recall"]
        assert not con.in_transaction


def test_protected_adapter_still_requires_an_active_request(tmp_path):
    with _fixture(tmp_path / "protected.db", _seed, 3) as (runtime, _, client):
        # Exercise the existing request boundary without constructing a real adapter.
        runtime._person_evidence_adapter = object()
        for query in ("го", "go on", "ordinary"):
            with pytest.raises(PersonTwinEvidenceError, match="PERSON_ACTIVE_ASK_REQUIRED"):
                runtime.evidence(query)
        assert client.calls == []
