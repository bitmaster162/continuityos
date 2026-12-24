"""One memory holds vectors of one size: cos refuses to mix them and can convert a copy."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys

import pytest

from continuityos import api, cli, embedders
from continuityos.continuity import Continuity
from continuityos.embed import HashingEmbedder
from continuityos.memory import Memory
from continuityos.reembed import reembed
from continuityos.store import VectorMismatch


def fast(text):
    """Same vector size as FastEmbed's default model."""
    return [1.0] + [0.0] * 383


@pytest.fixture(autouse=True)
def _environment(monkeypatch, tmp_path):
    monkeypatch.delenv("CONTINUITYOS_EMBEDDER", raising=False)
    monkeypatch.setenv("CONTINUITYOS_SILENCE_EMBED_WARN", "1")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))


def fill(path, embedder=fast):
    memory = Memory(str(path), embedder=embedder)
    continuity = Continuity(memory=memory)
    continuity.add_canon("Proof beats explanation")
    continuity.set_frontier("trunk", "release")
    continuity.close_loop(continuity.add_loop("ship it"), result="shipped", proof="tag")
    continuity.add_loop("write the notes")
    continuity.checkpoint(summary="done", next_action="rest", proof="p.json")
    memory.upsert("port is 80", namespace="facts", key="port")
    memory.upsert("port is 8080", namespace="facts", key="port", tags=["net"])
    memory.remember("русский текст 🙂", namespace="notes", valid_from=1.0)
    memory.store.con.close()


def rows(path, *, vectors=False):
    con = sqlite3.connect(str(path))
    try:
        names = [row[1] for row in con.execute("PRAGMA table_info(items)") if vectors or row[1] != "vec"]
        return con.execute(f"SELECT {','.join(names)} FROM items ORDER BY id").fetchall()
    finally:
        con.close()


def sizes(path):
    con = sqlite3.connect(str(path))
    try:
        return {row[0] // 4 for row in con.execute("SELECT DISTINCT length(vec) FROM items")}
    finally:
        con.close()


@pytest.mark.parametrize("command", [
    ["remember", "new fact"],
    ["remember", "new fact", "-n", "facts", "-K", "port"],
    ["recall", "port"],
    ["canon", "new rule"],
    ["loop", "new loop"],
    ["frontier", "cash", "consulting"],
    ["checkpoint", "--summary", "a", "--next", "b"],
    ["setup", "--quick"],
])
def test_cos_never_adds_vectors_of_another_size(tmp_path, capsys, command):
    db = tmp_path / "memory.db"
    fill(db)
    before = rows(db, vectors=True)

    assert cli.main(["--db", str(db), *command]) == 2

    assert "EMBEDDER_DIMENSION_MISMATCH store=384 selected=256" in capsys.readouterr().out
    assert rows(db, vectors=True) == before


@pytest.mark.parametrize("command", [
    ["handoff"], ["doctor"], ["canon"], ["loop"], ["namespaces"], ["find", "facts", "port"],
])
def test_commands_without_vectors_still_work(tmp_path, capsys, command):
    db = tmp_path / "memory.db"
    fill(db)
    assert cli.main(["--db", str(db), *command]) == 0
    assert "MISMATCH" not in capsys.readouterr().out


def test_the_selected_embedder_of_the_memory_is_accepted(tmp_path, monkeypatch, capsys):
    db = tmp_path / "memory.db"
    fill(db)
    monkeypatch.setenv("CONTINUITYOS_EMBEDDER", "fast")
    monkeypatch.setattr(embedders, "FastEmbedEmbedder", lambda: fast)
    assert cli.main(["--db", str(db), "remember", "new fact"]) == 0
    assert cli.main(["--db", str(db), "recall", "port"]) == 0
    assert "8080" in capsys.readouterr().out
    assert sizes(db) == {384}


def test_http_api_does_not_start_on_vectors_of_another_size(tmp_path, monkeypatch):
    def started(*_args):
        raise AssertionError("the server was started")

    db = tmp_path / "memory.db"
    fill(db)
    monkeypatch.setattr(api, "ThreadingHTTPServer", started)
    with pytest.raises(VectorMismatch, match="store=384 selected=256"):
        api.run(str(db), port=0)


def test_mcp_server_reports_the_refusal_outside_the_protocol(tmp_path, monkeypatch, capsys):
    db = tmp_path / "memory.db"
    fill(db)
    monkeypatch.setattr(sys, "argv", ["cos"])
    with pytest.raises(SystemExit) as stop:
        cli.main(["--db", str(db), "serve"])
    assert "cos reembed" in str(stop.value.code)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("mixed", [False, True])
def test_reembed_changes_only_the_vectors(tmp_path, capsys, mixed):
    db, copy = tmp_path / "memory.db", tmp_path / "new" / "memory.db"
    fill(db)
    if mixed:
        memory = Memory(str(db), embedder=HashingEmbedder())
        memory.remember("written with the built-in embedder")
        memory.store.con.close()
        assert cli.main(["--db", str(db), "recall", "port"]) == 2
        assert "store=256..384 (mixed)" in capsys.readouterr().out
    before = hashlib.sha256(db.read_bytes()).hexdigest()

    assert cli.main(["--db", str(db), "reembed", "--out", str(copy)]) == 0

    assert "The original is unchanged." in capsys.readouterr().out
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before
    assert rows(copy) == rows(db)
    assert sizes(copy) == {256}
    assert [path.name for path in copy.parent.iterdir()] == ["memory.db"]
    assert cli.main(["--db", str(copy), "recall", "8080", "-k", "1"]) == 0
    assert "port is 8080" in capsys.readouterr().out
    assert cli.main(["--db", str(copy), "handoff", "--json"]) == 0
    handoff = json.loads(capsys.readouterr().out)
    assert handoff["counts"] == {
        "canon": 1, "frontiers": 1, "open_loops": 1, "closed_loops": 1, "last_checkpoint": 1}


def test_reembed_never_overwrites_a_file(tmp_path, capsys):
    db, taken = tmp_path / "memory.db", tmp_path / "taken.db"
    fill(db)
    taken.write_text("mine")
    assert cli.main(["--db", str(db), "reembed", "--out", str(taken)]) == 2
    assert cli.main(["--db", str(db), "reembed", "--out", str(db)]) == 2
    assert taken.read_text() == "mine"
    assert capsys.readouterr().out.count("COS_REEMBED_HOLD: FileExistsError") == 2


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_reembed_refuses_the_log_of_an_earlier_file(tmp_path, capsys, suffix):
    db, copy = tmp_path / "memory.db", tmp_path / "copy.db"
    fill(db)
    (tmp_path / ("copy.db" + suffix)).write_bytes(b"left by a killed server")
    assert cli.main(["--db", str(db), "reembed", "--out", str(copy)]) == 2
    assert "copy.db" + suffix in capsys.readouterr().out
    assert not copy.exists()


def test_reembed_refuses_a_database_that_is_not_a_memory(tmp_path, capsys):
    db, copy = tmp_path / "ledger.db", tmp_path / "copy.db"
    sqlite3.connect(str(db)).execute("CREATE TABLE events(id)").connection.close()
    assert cli.main(["--db", str(db), "reembed", "--out", str(copy)]) == 2
    assert "is not a memory" in capsys.readouterr().out
    assert [path.name for path in tmp_path.iterdir()] == ["ledger.db"]


def test_reembed_does_not_replace_a_missing_embedder(tmp_path, monkeypatch, capsys):
    def unavailable():
        raise ImportError("no fastembed here")

    db = tmp_path / "memory.db"
    fill(db, HashingEmbedder())
    monkeypatch.setenv("CONTINUITYOS_EMBEDDER", "fast")
    monkeypatch.setattr(embedders, "FastEmbedEmbedder", unavailable)
    assert cli.main(["--db", str(db), "reembed", "--out", str(tmp_path / "copy.db")]) == 2
    assert "ImportError" in capsys.readouterr().out
    assert not (tmp_path / "copy.db").exists()


def test_interrupted_reembed_leaves_nothing(tmp_path):
    db, folder = tmp_path / "memory.db", tmp_path / "out"
    fill(db)

    def breaks(text):
        if text == "port is 8080":
            raise RuntimeError("model gone")
        return [1.0, 0.0]

    with pytest.raises(RuntimeError, match="model gone"):
        reembed(str(db), str(folder / "copy.db"), breaks)
    assert list(folder.iterdir()) == []


def test_reads_say_that_there_is_no_memory(tmp_path, capsys):
    db = tmp_path / "missing.db"
    assert cli.main(["--db", str(db), "handoff"]) == 2
    assert "MEMORY_DB_NOT_FOUND" in capsys.readouterr().out
    assert not db.exists()


def test_reads_open_a_memory_from_before_0_9(tmp_path, capsys):
    db = tmp_path / "old.db"
    fill(db, HashingEmbedder())
    con = sqlite3.connect(str(db))
    con.executescript("""
        DROP INDEX idx_items_key;
        ALTER TABLE items DROP COLUMN key;
        ALTER TABLE items DROP COLUMN version;
    """)
    con.close()
    assert cli.main(["--db", str(db), "handoff"]) == 0
    assert "Proof beats explanation" in capsys.readouterr().out
