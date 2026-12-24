"""Copy a memory and compute all its vectors again with one embedder."""
from __future__ import annotations

import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Callable, Dict, List

from .store import Store, pack_vec


def reembed(source: str, target: str, embed: Callable[[str], List[float]]) -> Dict[str, int]:
    """Write ``target`` as a copy of ``source`` that differs only in its vectors.

    The source is opened read-only. The copy gets its name when it is complete, so an
    interrupted run leaves no memory that looks finished. A log that an earlier file of
    that name left behind stops the run: SQLite would apply it to the copy.
    """
    source, target = (os.path.abspath(os.path.expanduser(path)) for path in (source, target))
    if not os.path.isfile(source):
        raise FileNotFoundError(f"no memory at {source}")
    for path in (target, target + "-wal", target + "-shm", target + "-journal"):
        if os.path.lexists(path):
            raise FileExistsError(f"{path} already exists")
    folder = os.path.dirname(target)
    os.makedirs(folder, exist_ok=True)
    handle, partial = tempfile.mkstemp(prefix=os.path.basename(target) + ".", suffix=".partial", dir=folder)
    os.close(handle)
    try:
        with closing(sqlite3.connect(Path(source).as_uri() + "?mode=ro", uri=True)) as original, \
                closing(sqlite3.connect(partial)) as copy:
            if not original.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='items'").fetchone():
                raise ValueError(f"{source} is not a memory")
            original.backup(copy)
        store = Store(partial)
        try:
            size = len(embed("continuityos: vector size"))
            with store.transaction():
                rows = store.con.execute("SELECT id, text FROM items ORDER BY id").fetchall()
                for row in rows:
                    store.con.execute("UPDATE items SET vec=? WHERE id=?", (pack_vec(embed(row["text"])), row["id"]))
            store.check_vector_size(size)
        finally:
            store.con.close()
        os.replace(partial, target)
    finally:
        for leftover in (partial, partial + "-wal", partial + "-shm"):
            if os.path.exists(leftover):
                os.unlink(leftover)
    return {"records": len(rows), "dimension": size}
