"""Measure ranking, quotes, abstentions and errors separately on synthetic data."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import importlib.metadata
import json
from pathlib import Path
import tempfile
import time

from bench.local_search_eval import _cases
from bench.recall_bench import DISTRACTORS, GOLD, NS, UPDATES, build
from continuityos.grounded import GroundedSearch
from continuityos.grounded_models import Models, _PINS
from continuityos.memory import Memory


@dataclass(frozen=True)
class Case:
    group: str
    index: int
    query: str
    target: int | None
    excluded: int | None = None
    as_of: float | None = None
    namespace: str = NS


def digest(data):
    return hashlib.sha256(data).hexdigest()


def _lines(root, name):
    return (root / name).read_text(encoding="utf-8-sig").splitlines()


def _omitted(writer):
    # One namespace per held-out subject. Use only the other records in
    # that family to avoid equivalent answers elsewhere in the corpus.
    for i, (_, keyword, paraphrase) in enumerate(GOLD, start=1):
        ns = f"facts-{i}"
        for j, (text, _, _) in enumerate(GOLD, start=1):
            if i != j:
                writer.remember(text, namespace=ns, valid_from=1)
        yield Case("without_keyword", i, keyword, None, namespace=ns)
        yield Case("without_paraphrase", i, paraphrase, None, namespace=ns)
    for i, (_, _, query) in enumerate(UPDATES, start=1):
        ns = f"versions-{i}"
        for j, (old, new, _) in enumerate(UPDATES, start=1):
            if i != j:
                rid = writer.remember(old, namespace=ns, valid_from=1)
                writer.supersede(rid, new, valid_from=3)
        yield Case("without_current", i, query, None, namespace=ns)
        yield Case("without_as_of", i, query, None, as_of=2, namespace=ns)


def _seed(writer, suite, root):
    suite, _, suffix = suite.partition("-")
    if suffix == "without" and suite == "EN":
        yield from _omitted(writer)
        return
    if suite == "EN":
        for group, index, query, target, excluded, flags in _cases(*build(writer)):
            yield Case(group, index + 1, query, target, excluded, flags.get("as_of"))
    else:
        filename = "ru-holdout.txt" if suite == "RU" else suite + ".txt"
        for i, line in enumerate(_lines(root, filename)):
            if suite == "RU":
                fact, literal, paraphrase, cross, foil = line.split("|")
                questions = [("ru_kw", literal), ("ru_para", paraphrase), ("en_to_ru", cross)]
            else:
                fact, foil, direct, cross, near, xnear = line.split("|")
                questions = [(suite + "_" + kind, q) for kind, q in zip(
                    ("pos", "xpos", "near", "xnear"), (direct, cross, near, xnear)
                )]
            if suffix == "without":
                writer.remember(foil, namespace=NS)
                if suite == "RU":
                    for name, query in questions:
                        yield Case("without_" + name, i + 1, query, None)
                else:
                    yield Case(suite + "_minus", i + 1, direct, None)
                    yield Case(suite + "_xminus", i + 1, cross, None)
                continue
            if i % 2:
                writer.remember(foil, namespace=NS)
            target = writer.remember(fact, namespace=NS)
            if not i % 2:
                writer.remember(foil, namespace=NS)
            for group, query in questions:
                yield Case(group, i + 1, query, None if group.endswith("near") else target)
    if root and not suffix and suite in {"EN", "RU"}:
        queries = [line.split("|", 1)[1] for line in _lines(root, "no-target.txt")
                   if line.startswith(suite + "|")]
        for i, q in enumerate(queries):
            yield Case(suite + "neg", i + 1, q, None)


class _Observed(GroundedSearch):
    """Capture the ranking used by the public ask method without a second search."""

    def search(self, *args, **kwargs):
        self.hits = super().search(*args, **kwargs)
        return self.hits


def _emit(row):
    print(json.dumps(row, allow_nan=False, separators=(",", ":")), flush=True)


def _readme_cases(writer, root, path):
    # Only the explicitly supplied 0.10.4 README. Each selected line
    # becomes its own record. The negative prompts ask for missing details.
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if digest(raw) != "f2fc3a35191403389394237ced23112fa941d6867d7c8d067892b71ead6343f3":
        raise ValueError("Expected the tagged v0.10.4 README.md")
    lines = raw.decode("utf-8").splitlines()
    groups = ("manual", "manual_ru", "manual_near", "manual_ru_near")
    for i, row in enumerate(_lines(root, "probe104.txt"), 1):
        number, direct, cross, near, xnear = row.split("|")
        rid = writer.remember(lines[int(number) - 1], namespace="manual", valid_from=1)
        for label, query in zip(groups, (direct, cross, near, xnear)):
            yield Case(label, i, query, None if label.endswith("near") else rid,
                       namespace="manual")


def prepare(directory, suites, root, readme=None):
    inputs = []
    for suite in suites:
        db = directory / (suite + ".sqlite")
        if db.exists():
            raise ValueError("An empty benchmark directory is required")
        writer = Memory(str(db), embedder=lambda _: [1.0, 0.0])
        try:
            cases = (list(_readme_cases(writer, root, readme)) if suite == "README"
                     else list(_seed(writer, suite, root)))
            # Seal each synthetic database into one file before measuring.
            # No user database is passed into this benchmark.
            con = writer.store.con
            if con.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
                raise RuntimeError("Could not finalize synthetic store")
        finally:
            writer.store.con.close()
        inputs.append((db, cases, digest(db.read_bytes())))
    return inputs


class _RepeatedSyntheticInputs:
    """Reuse identical model inputs across the 50 omission namespaces only."""

    def __init__(self, models):
        self.encode = lru_cache(maxsize=512)(models.encode)
        self.secondary = lru_cache(maxsize=512)(models.secondary)
        self.pair = models.pair
        self.entailment = models.entailment
        self.evidence = models.evidence


def measure(db, cases, before, models, report=_emit):
    if db.stem == "EN-without":
        models = _RepeatedSyntheticInputs(models)
    with _Observed(str(db), models) as search:
        historical = {}
        # The legacy comparison included superseded versions on these two
        # groups. Reproduce that candidate pool, but never quote from it.
        for case in cases:
            if case.group in {"keyword", "paraphrase"}:
                hits = search.search(case.query, namespace=NS, history=True)
                historical[case] = [hit.id for hit in hits]
        for case in sorted(cases, key=lambda item: item.as_of or 0):
            started = time.perf_counter()
            answer = search.ask(case.query, namespace=case.namespace, as_of=case.as_of)
            ms = round((time.perf_counter() - started) * 1000, 2)
            active = [hit.id for hit in search.hits]
            matched = historical.get(case, active)
            if case.excluded is not None and case.excluded in active:
                raise AssertionError("Returned a temporally excluded fact")
            source = answer.get("source_id")
            if answer["status"] == "found":
                if (not active or source != active[0] or answer["answer"] != search.hits[0].text):
                    raise AssertionError("Quote is not the exact selected record")
            elif (answer["status"] != "no_answer" or answer["answer"] is not None
                  or set(answer) != {"status", "answer", "message", "reason"}):
                raise AssertionError("Abstention emitted source data")
            report({"group": case.group, "case": case.index, "target": case.target,
                    "ids": matched, "active": active, "source": source,
                    "reason": answer.get("reason"), "ms": ms})
    if digest(db.read_bytes()) != before:
        raise AssertionError("Memory database changed")
    report({"database": db.stem, "unchanged": True, "cases": len(cases)})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--readme", type=Path, help="Also test the exact v0.10.4 README.md")
    args = parser.parse_args(argv)
    if args.readme and not args.fixtures:
        parser.error("--readme requires --fixtures")
    suites = ["EN"]
    if args.fixtures:
        suites += ["RU", "dev2", "blind", "challenge", "reserve", "ice", "states"]
        _emit({"fixtures": {
            name: digest(("\n".join(_lines(args.fixtures, name)) + "\n").encode())
            for name in ("ru-holdout.txt", "no-target.txt", "dev2.txt", "blind.txt",
                         "challenge.txt", "reserve.txt", "ice.txt", "states.txt")
        }})
    suites += [s + "-without" for s in suites]
    if args.readme:
        suites.append("README")
        _emit({"docs": digest(("\n".join(_lines(args.fixtures, "probe104.txt")) + "\n").encode())})
    with tempfile.TemporaryDirectory() as tmp:
        inputs = prepare(Path(tmp), suites, args.fixtures, args.readme)
        started = time.perf_counter()
        models = Models(args.models)
        _emit({"preflight_s": round(time.perf_counter() - started, 2),
               "weights": {name: pin[1] for name, pin in _PINS.items()},
               "runtime": {k: importlib.metadata.version(k) for k in
                           ["numpy", "tokenizers", "onnxruntime"]},
               "corpus": digest(json.dumps([GOLD, DISTRACTORS, UPDATES],
                                           separators=(",", ":")).encode())})
        for db, cases, before in inputs:
            measure(db, cases, before, models)


if __name__ == "__main__":
    main()
