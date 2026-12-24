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
    interrupted run leaves no memory that looks finished.
    """
    source, target = (os.path.abspath(os.path.expanduser(path)) for path in (source, target))
    if not os.path.isfile(source):
        raise FileNotFoundError(f"no memory at {source}")
    if os.path.lexists(target):
        raise FileExistsError(f"{target} already exists")
    folder = os.path.dirname(target)
    os.makedirs(folder, exist_ok=True)
    handle, partial = tempfile.mkstemp(prefix=os.path.basename(target) + ".", suffix=".partial", dir=folder)
    os.close(handle)
    try:
        with closing(sqlite3.connect(Path(source).as_uri() + "?mode=ro", uri=True)) as original, \
                closing(sqlite3.connect(partial)) as copy:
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
