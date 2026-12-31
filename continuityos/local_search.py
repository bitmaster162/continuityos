"""Optional read-only search with a transient index. See docs/local-search.md."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sqlite3
import sys
import time
from array import array
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .memory import _review_excluded, _scope_matches, _valid
from .store import Store


_EXCLUDED = frozenset({"CANDIDATE", "QUARANTINED", "REJECTED", "UNREVIEWED", "PENDING"})


@dataclass(frozen=True)
class SearchHit:
    id: int
    text: str
    retrieval_score: float
    pair_logit: float | None


def _unit(values) -> array:
    data = array("f", values)
    norm = math.sqrt(sum(x * x for x in data))
    if not norm or not math.isfinite(norm):
        raise ValueError("Expected a nonzero finite vector")
    return array("f", (v / norm for v in data))


class LocalSearch:
    """Read a fresh snapshot for each search. Supply trusted, local callables only.

    A single instance belongs to one caller and model. Cached vectors never go
    into SQLite. Row eligibility is re-evaluated even on a warm cache.
    """

    def __init__(self, db: str, encoder: Callable, *, pair_scorer: Callable | None = None,
                 max_rows: int = 4096):
        if type(max_rows) is not int or max_rows < 1:
            raise ValueError("max_rows must be a positive integer")
        if not callable(encoder) or (pair_scorer is not None and not callable(pair_scorer)):
            raise TypeError("Expected local model callables")
        self._store = Store(db, read_only=True)
        self._encode = encoder
        self._pair = pair_scorer
        self._max_rows = max_rows
        self._vectors: dict[int, tuple[bytes, array]] = {}

    def __enter__(self):
        return self

    def close(self):
        self._vectors.clear()
        self._store.con.close()

    def __exit__(self, *exc):
        self.close()

    def _snapshot(self, query, namespace, as_of, history, scope, mtype):
        with self._store.read_snapshot() as store:
            now = time.time()
            rows = store.con.execute(
                "SELECT id, text, meta, created_at FROM items WHERE namespace=? "
                "ORDER BY id LIMIT ?", (namespace, self._max_rows + 1)
            )
            docs = {}
            versions = {}
            for position, row in enumerate(rows):
                if position >= self._max_rows:
                    raise ValueError("Namespace exceeds max_rows, refusing partial search")
                meta = json.loads(row["meta"])
                if not isinstance(meta, dict):
                    raise ValueError("Invalid memory metadata")
                # Normalize review flags on input, without modifying the store.
                flags = {key: str(meta.get(key, "")).strip().upper()
                         for key in ("status", "review_status", "admission_status")}
                meta.update(flags)
                if (_review_excluded(meta) or meta.get("accepted", True) is not True
                        or not _scope_matches(meta, scope)
                        or any(value in _EXCLUDED for value in flags.values())
                        or any(flags[k] in {"REVOKED", "DELETED"}
                               for k in ("review_status", "admission_status"))):
                    continue
                # A backdated replacement closes its predecessor at valid_from.
                # Remember that boundary even when the correction has since
                # expired or was withdrawn. Never send such text to a model.
                if as_of is not None and _valid(
                    {**meta, "valid_to": None}, row["created_at"], as_of, False, mtype, now
                ):
                    versions[row["id"]] = meta
                if (flags["status"] in {"DELETED", "REVOKED"}
                        or not _valid(meta, row["created_at"], as_of, not history, mtype, now)):
                    continue
                docs[row["id"]] = row["text"]
            # Only resolve reciprocal links in the same visible scope.
            for rid, meta in versions.items():
                successor = meta.get("superseded_by")
                if type(successor) is not int or successor <= rid or successor not in versions:
                    continue
                other = versions[successor]
                if (type(other.get("supersedes")) is int and other["supersedes"] == rid
                        and all(meta.get(k) == other.get(k) for k in ("project", "subject"))):
                    docs.pop(rid, None)
            keywords = {}
            if docs:
                for row in store.keyword_search(query, namespace=namespace, limit=None):
                    if row["id"] in docs:
                        keywords[row["id"]] = 1 / (len(keywords) + 1)
                        if len(keywords) == 50:
                            break
        return docs, keywords

    def _eligible(self, query, namespace, k, scope, mtype, as_of, history):
        if type(k) is not int or not 1 <= k <= 5:
            raise ValueError("k must be between 1 and 5")
        if not isinstance(namespace, str) or not namespace.strip():
            raise ValueError("Specify one nonempty namespace")
        if not isinstance(query, str) or not query.strip():
            raise ValueError("Specify a nonempty query")
        if scope is not None and (
            not isinstance(scope, dict) or not scope or not set(scope) <= {"project", "subject"}
            or any(not isinstance(s, str) or not s.strip() for s in scope.values())
        ):
            raise ValueError("Scope accepts nonempty project and subject values only")
        if mtype is not None and (not isinstance(mtype, str) or not mtype.strip()):
            raise ValueError("Invalid memory type")
        if type(history) is not bool or (history and as_of is not None):
            raise ValueError("Use at most one temporal mode")
        if as_of is not None and (type(as_of) not in (int, float) or not math.isfinite(as_of)):
            raise ValueError("Invalid timestamp")

        return self._snapshot(query, namespace, as_of, history, scope, mtype)

    @staticmethod
    def _cosines(query, docs, encode, cache):
        if not docs:
            return {}
        q = _unit(encode(query, query=True))
        scores = {}
        for rid, text in docs.items():
            digest = hashlib.sha256(text.encode("utf-8")).digest()
            cached = cache.get(rid)
            if cached is not None and cached[0] == digest:
                v = cached[1]
            else:
                v = _unit(encode(text, query=False))
            if len(q) != len(v):
                raise ValueError("Local encoder dimension mismatch")
            cache[rid] = (digest, v)
            scores[rid] = sum(x * y for x, y in zip(q, v))
        return scores

    def search(self, query: str, *, namespace: str, k: int = 5,
               scope: dict[str, str] | None = None, mtype: str | None = None,
               as_of: float | None = None, history: bool = False) -> list[SearchHit]:
        """Rank at most five matches. Only an explicit history request includes old versions."""
        docs, keywords = self._eligible(query, namespace, k, scope, mtype, as_of, history)
        for rid in self._vectors.keys() - docs.keys():
            del self._vectors[rid]
        scores = self._cosines(query, docs, self._encode, self._vectors)
        for rid in scores:
            # A literal match can break a near tie without dominating cosine.
            scores[rid] += 0.02 * keywords.get(rid, 0.0)
        ids = sorted(docs, key=lambda rid: (-scores[rid], rid))[:5]
        logits = {}
        if self._pair is not None:
            for rid in ids:
                value = float(self._pair(query, docs[rid]))
                if not math.isfinite(value):
                    raise ValueError("Invalid pair logit")
                logits[rid] = value
            ids.sort(key=lambda rid: (-logits[rid], rid))
        return [SearchHit(rid, docs[rid], scores[rid], logits.get(rid)) for rid in ids[:k]]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read one query per line from standard input")
    parser.add_argument("--db", required=True, help="Existing SQLite memory file")
    parser.add_argument("--models", type=Path, required=True, help="Local model directory")
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--project")
    parser.add_argument("--subject")
    parser.add_argument("--mtype")
    parser.add_argument("--as-of", type=float, help="Unix timestamp")
    parser.add_argument("--max-rows", type=int, default=4096)
    parser.add_argument("--limit", type=int, choices=range(1, 6), default=5)
    parser.add_argument("--rerank", action="store_true", help="Use the local pair model")
    parser.add_argument("--show-text", action="store_true", help="Include matched memory text")
    args = parser.parse_args(argv)
    from .local_models import LocalE5, LocalPairScorer

    scope = {key: value for key, value in (("project", args.project), ("subject", args.subject))
             if value is not None}
    try:
        encoder = LocalE5(args.models)
        pair = LocalPairScorer(args.models) if args.rerank else None
        with LocalSearch(args.db, encoder, pair_scorer=pair, max_rows=args.max_rows) as search:
            for line in sys.stdin:
                hits = search.search(line.rstrip("\r\n"), namespace=args.namespace, k=args.limit,
                                     scope=scope or None, as_of=args.as_of, mtype=args.mtype)
                result = []
                for hit in hits:
                    row = {"id": hit.id, "retrieval_score": hit.retrieval_score,
                           "pair_logit": hit.pair_logit}
                    if args.show_text:
                        row["text"] = hit.text
                    result.append(row)
                print(json.dumps(result, allow_nan=False), flush=True)
    except sqlite3.Error:
        parser.error("Cannot read the requested SQLite memory store")
    except (ImportError, OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
