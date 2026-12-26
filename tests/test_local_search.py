"""No models or network access are needed for the local search contract."""
import hashlib
import io
import json
import sqlite3
import sys

import pytest

from continuityos import local_models, local_search
from continuityos.local_search import LocalSearch
from continuityos.memory import Memory


@pytest.fixture()
def db(tmp_path):
    return str(tmp_path / "qa.sqlite")


def seed(path, rows):
    m = Memory(path, embedder=lambda _: [1, 0, 0])
    try:
        return [m.remember(text, **kwargs) for text, kwargs in rows]
    finally:
        m.store.con.close()


def encoder(text, *, query):
    return [4, 0] if query or text == "target" else [0, 3]


def test_find_semantic_match_outside_keyword_results_without_mixing_stored_vectors(db):
    ids = seed(db, [(f"literal {i}", {}) for i in range(62)] + [("target", {})])
    with open(db, "rb") as f:
        before = hashlib.sha256(f.read()).digest()
    with LocalSearch(db, encoder) as search:
        hits = search.search("literal", namespace="notes")
        assert hits[0].id == ids[-1]
        assert hits[0].retrieval_score == pytest.approx(1)
        assert hits[0].pair_logit is None
        assert search._store.con.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            search._store.con.execute("UPDATE items SET text='no change'")
    with open(db, "rb") as f:
        assert hashlib.sha256(f.read()).digest() == before
    assert search._vectors == {}


def test_does_not_create_a_missing_store(tmp_path):
    path = tmp_path / "missing.db"
    with pytest.raises(sqlite3.OperationalError):
        LocalSearch(str(path), encoder)
    assert not path.exists()


def test_filter_before_both_models_and_do_not_include_global_by_default(db):
    common = {"project": "p", "subject": "a"}
    rows = [("target", {"meta": common, "mtype": "fact"}),
            ("global", {"mtype": "fact"}),
            ("type", {"meta": common, "mtype": "goal"}),
            ("namespace", {"meta": common, "mtype": "fact", "namespace": "projects"})]
    for diff in [{"project": "other"}, {"subject": "b"}, {"accepted": False},
                 {"admission_status": "CANDIDATE"}, {"admission_status": "QUARANTINED"},
                 {"review_status": "REJECTED"}, {"review_status": "UNREVIEWED"},
                 {"active": False}, {"status": "REVOKED"}]:
        rows.append(("private", {"meta": {**common, **diff}, "mtype": "fact"}))
    seed(db, rows)
    seen = []

    def spy(text, *, query):
        seen.append(text)
        return encoder(text, query=query)

    def cross(query, doc):
        seen.append(doc)
        return 0

    with LocalSearch(db, spy, pair_scorer=cross) as s:
        hits = s.search("private", namespace="notes", scope=common, mtype="fact")
        assert [x.text for x in hits] == ["target"]
        assert seen == ["private", "target", "target"]
        assert s.search("empty", namespace="other") == []
        assert seen == ["private", "target", "target"]


def test_time_travel_and_warm_cache_invalidation(db):
    m = Memory(db, embedder=lambda _: [1, 0, 0])
    old = m.remember("old", valid_from=10)
    calls = []

    def spy(text, *, query):
        if not query:
            calls.append(text)
        return encoder(text, query=query)

    try:
        with LocalSearch(db, spy) as s:
            assert s.search("q", namespace="notes")[0].id == old
            assert s.search("again", namespace="notes")[0].id == old
            assert calls == ["old"]
            new = m.supersede(old, "new", valid_from=20)
            assert [r.id for r in s.search("q", namespace="notes")] == [new]
            assert old not in s._vectors
            assert [r.id for r in s.search("q", namespace="notes", as_of=19)] == [old]
            assert [r.id for r in s.search("q", namespace="notes", as_of=20)] == [new]
            assert not s.search("q", namespace="notes", as_of=9)
            assert {r.id for r in s.search("q", namespace="notes", history=True)} == {old, new}
            m.store.con.execute("UPDATE items SET text=? WHERE id=?", ("replacement", new))
            m.store.con.commit()
            assert s.search("q", namespace="notes")[0].text == "replacement"
            assert calls[-1] == "replacement"
    finally:
        m.store.con.close()


@pytest.mark.parametrize("metadata", [
    {"project": "p", "accepted": False}, {"project": "q"},
    {"project": "p", "review_status": "UNREVIEWED"},
])
def test_hidden_or_unrelated_correction_does_not_suppress_a_visible_fact(db, metadata):
    m = Memory(db, embedder=lambda _: [1, 0, 0])
    try:
        old = m.remember("original", valid_from=1, meta={"project": "p"})
        m.supersede(old, "replacement", valid_from=5, meta=metadata)
    finally:
        m.store.con.close()
    with LocalSearch(db, encoder) as search:
        hits = search.search("x", namespace="notes", as_of=6, scope={"project": "p"})
        assert [r.id for r in hits] == [old]
        assert old in [r.id for r in search.search("x", namespace="notes", as_of=6)]


def test_multiple_backdated_versions_and_explicit_history(db):
    m = Memory(db, embedder=lambda _: [1, 0, 0])
    try:
        a = m.remember("first", valid_from=1)
        b = m.supersede(a, "second", valid_from=5)
        c = m.supersede(b, "third", valid_from=9)
    finally:
        m.store.con.close()
    with LocalSearch(db, encoder) as search:
        for at, expected in ((4, a), (5, b), (8, b), (9, c), (10, c)):
            assert [r.id for r in search.search("x", namespace="notes", as_of=at)] == [expected]
        assert {r.id for r in search.search("x", namespace="notes", history=True)} == {a, b, c}


def test_scope_refresh_does_not_reuse_hidden_hits(db):
    seed(db, [("first", {"meta": {"project": "one"}}),
              ("second", {"meta": {"project": "two"}})])
    with LocalSearch(db, encoder) as search:
        first = search.search("x", namespace="notes", scope={"project": "one"})
        second = search.search("x", namespace="notes", scope={"project": "two"})
        assert [x.text for x in first] == ["first"]
        assert [x.text for x in second] == ["second"]
        assert first[0].id not in search._vectors


@pytest.mark.parametrize("mode", [{}, {"as_of": 20}, {"history": True}])
def test_withdrawal_applies_even_to_cached_or_historical_documents(db, mode):
    rows = [("target", {"valid_from": 10})]
    rows.extend((s, {"valid_from": 10, "meta": {"status": s}})
                for s in ("REJECTED", "deleted", "Revoked"))
    seed(db, rows)
    with LocalSearch(db, encoder) as search:
        assert [r.text for r in search.search("x", namespace="notes", **mode)] == ["target"]
        with sqlite3.connect(db) as con:
            con.execute("UPDATE items SET meta=? WHERE text='target'",
                        (json.dumps({"status": "REVOKED", "valid_from": 10}),))
        con.close()
        assert not search.search("x", namespace="notes", **mode)
        assert not search._vectors


def test_cli_handles_missing_store_without_emitting_the_query(tmp_path, monkeypatch, capsys):
    db = tmp_path / "absent.db"
    monkeypatch.setattr(local_models, "LocalE5", lambda root: encoder)
    monkeypatch.setattr(sys, "stdin", io.StringIO("example query\n"))
    with pytest.raises(SystemExit) as exc:
        local_search.main(["--db", str(db), "--models", str(tmp_path), "--namespace", "notes"])
    log = capsys.readouterr()
    assert exc.value.code == 2 and not db.exists()
    assert not log.out and "example query" not in log.err
    assert "Cannot read" in log.err and "Traceback" not in log.err


def test_fixed_shortlist_and_stable_ties(db):
    ids = seed(db, [(str(i), {}) for i in range(8)])
    calls = []

    def pair(q, text):
        calls.append(text)
        return 3 if text == "4" else -1

    with LocalSearch(db, encoder, pair_scorer=pair) as search:
        single = search.search("absent", namespace="notes", k=1)
        assert calls == list("01234")
        five = search.search("absent", namespace="notes", k=5)
        assert single == five[:1]
        assert [hit.id for hit in five] == [ids[4], *ids[:4]]
        assert five[0].pair_logit == 3


@pytest.mark.parametrize("options", [
    {"namespace": ""}, {"scope": {}}, {"scope": {"project": ""}},
    {"scope": {"typo": "p"}}, {"mtype": " "}, {"k": 6}, {"k": 0}, {"k": True},
    {"as_of": True}, {"as_of": float("nan")}, {"as_of": 123, "history": True},
    {"history": "false"}, {"query": " "},
])
def test_no_implicit_widening(db, options):
    seed(db, [("target", {})])
    with LocalSearch(db, encoder) as search, pytest.raises(ValueError):
        search.search(**{"query": "x", "namespace": "notes", **options})


def test_refuse_to_report_a_partial_result(db):
    seed(db, [("first", {}), ("last", {})])
    with LocalSearch(db, encoder, max_rows=1) as search:
        with pytest.raises(ValueError, match="partial"):
            search.search("x", namespace="notes")
        assert not search._vectors


@pytest.mark.parametrize("bad", [[], [0, 0], [float("inf")], [float("nan")], [1, 0, 1]])
def test_no_silent_fallback_on_invalid_vectors(db, bad):
    seed(db, [("target", {})])
    with LocalSearch(db, lambda text, query: [1, 0] if query else bad) as search:
        with pytest.raises(ValueError):
            search.search("x", namespace="notes")


def test_no_silent_fallback_on_invalid_pair_scores(db):
    seed(db, [("target", {})])
    with LocalSearch(db, encoder, pair_scorer=lambda *_: float("nan")) as search:
        with pytest.raises(ValueError, match="logit"):
            search.search("x", namespace="notes")


def test_missing_or_changed_weights_fail_before_inference(tmp_path):
    with pytest.raises(FileNotFoundError):
        local_models.LocalE5(tmp_path)
    root = tmp_path / local_models.E5
    root.mkdir()
    (root / "tokenizer.json").write_bytes(b"wrong")
    with pytest.raises(ValueError, match="checksum"):
        local_models.LocalE5(tmp_path)


def test_cli_minimal_output_and_text_opt_in(db, monkeypatch, capsys, tmp_path):
    seed(db, [("target", {})])
    monkeypatch.setattr(local_models, "LocalE5", lambda root: encoder)
    args = ["--db", db, "--models", str(tmp_path), "--namespace", "notes"]
    monkeypatch.setattr(sys, "stdin", io.StringIO("sensitive query\nsecond\n"))
    local_search.main(args)
    captured = capsys.readouterr()
    assert "target" not in captured.out and "sensitive query" not in captured.out + captured.err
    assert len(captured.out.splitlines()) == 2
    monkeypatch.setattr(sys, "stdin", io.StringIO("q\n"))
    local_search.main(args + ["--show-text"])
    assert json.loads(capsys.readouterr().out)[0]["text"] == "target"
