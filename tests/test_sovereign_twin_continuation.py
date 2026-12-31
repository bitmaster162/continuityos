"""Synthetic regression tests for continuation retrieval in the local Twin."""

from __future__ import annotations

from contextlib import contextmanager
import time

import pytest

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


def _seed(mem):
    earlier = mem.remember("class=CURRENT_SESSION old")
    pref = mem.remember("Resume the example", "facts", key=PREFERENCE)
    auth = mem.remember("Example policy", "guides", key=AUTHORITY)
    session = mem.remember("Example class=CURRENT_SESSION new")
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
        for meta in (
            {"valid_to": time.time() - 60}, {"valid_from": time.time() + 86400},
            {"status": "DELETED"}, {"status": "EXPIRED"}, {"status": "REVOKED"},
            {"status": "SUPERSEDED"}, {"status": "REJECTED"},
            {"active": False}, {"superseded_by": 123},
        ):
            mem.remember("class=CURRENT_SESSION blocked", meta=meta)
        mem.remember("class=CURRENT_SESSION another namespace", "docs")
        for text in (
            "subclass=CURRENT_SESSION", "class=CURRENTXSESSION",
            "class=CURRENT_SESSION_OLD", "class=CURRENT-SESSIONS",
        ):
            mem.remember(text)
        return expected

    with _fixture(tmp_path / "markers.db", seed, 3) as (runtime, expected, _client):
        assert [entry.id for entry in runtime.evidence("го")] == expected[:3]


@pytest.mark.parametrize("fallback", [False, True])
def test_no_valid_pins_returns_only_normal_evidence(tmp_path, fallback):
    def seed(mem):
        mem.remember("Old", "facts", key=PREFERENCE, meta={"active": False})
        mem.remember("Ended", "guides", key=AUTHORITY, valid_to=time.time() - 60)
        mem.remember("class=CURRENT_SESSION old", meta={"status": "REVOKED"})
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
