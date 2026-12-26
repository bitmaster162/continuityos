"""Measure stock and the two opt-in modes against one unchanged synthetic store.

Run with python -m bench.local_search_eval --models PATH. JSON on stdout.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
import tempfile
import time

from bench.recall_bench import DISTRACTORS, GOLD, NS, UPDATES, build
from continuityos.local_models import LocalE5, LocalPairScorer, _PINS
from continuityos.local_search import LocalSearch
from continuityos.memory import Memory


def _cases(targets, chains):
    for i, (_, literal, paraphrase) in enumerate(GOLD):
        for kind, query in (("keyword", literal), ("paraphrase", paraphrase)):
            yield kind, i, query, targets[i], None, {}
    for i, (old, new, start, _) in enumerate(chains):
        query = UPDATES[i][2]
        yield "current", i, query, new, old, {"current_only": True}
        yield "as_of", i, query, old, new, {"as_of": start + 1}


def measure(db, cases, encoder, pair):
    """Measure top five for every mode, including current and historical filters."""
    stock = Memory(str(db), read_only=True)
    records = []
    try:
        with (LocalSearch(str(db), encoder) as dense,
              LocalSearch(str(db), encoder, pair_scorer=pair) as reranked):
            for kind, index, query, target, excluded, flags in cases:
                searches = {"stock": stock.recall, "e5": dense.search, "e5_pair": reranked.search}
                ranks = {}
                for name, search in searches.items():
                    opts = flags if name == "stock" else {
                        "history": not flags, "as_of": flags.get("as_of")
                    }
                    start = time.perf_counter()
                    ids = [x.id for x in search(query, k=5, namespace=NS, **opts)]
                    ms = (time.perf_counter() - start) * 1000
                    if excluded in ids:
                        raise AssertionError("A temporally excluded fact was returned")
                    ranks[name] = {"ids": ids, "ms": round(ms, 3),
                                   "rank": ids.index(target) + 1 if target in ids else None}
                records.append({"kind": kind, "case": index + 1, "target": target, "results": ranks})
    finally:
        stock.store.con.close()
    scores = {}
    for kind in sorted({r["kind"] for r in records}):
        subset = [r for r in records if r["kind"] == kind]
        scores[kind] = {"n": len(subset)}
        for name in ("stock", "e5", "e5_pair"):
            scores[kind][name] = [
                sum((r["results"][name]["rank"] or 6) <= k for r in subset)
                for k in (1, 3, 5)
            ]
    return {"hits_at_1_3_5": scores, "cases": records}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", type=Path, required=True)
    args = parser.parse_args(argv)
    encoder, pair = LocalE5(args.models), LocalPairScorer(args.models)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synth.db"
        m = Memory(str(path))
        try:
            targets, chains = build(m)
        finally:
            m.store.con.close()
        before = path.read_bytes()
        results = measure(path, _cases(targets, chains), encoder, pair)
        if path.read_bytes() != before:
            raise AssertionError("Search changed the main database file")
    corpus = json.dumps([GOLD, DISTRACTORS, UPDATES], separators=(",", ":")).encode()
    results.update(corpus_sha256=hashlib.sha256(corpus).hexdigest(),
                   model_sha256={k: v[1] for k, v in _PINS.items()},
                   runtime={k: importlib.metadata.version(k)
                            for k in ["tokenizers", "numpy", "onnxruntime"]})
    print(json.dumps(results, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
