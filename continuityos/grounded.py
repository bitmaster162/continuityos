"""Local candidate ranking and conservative evidence selection for short memories."""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, replace

from .local_search import LocalSearch
from .support import _field_match, _opposed, _qualifier_match, competing_value, is_paragraph, reject_reason


def _latin(text):
    return all(ch.isascii() or not ch.isalpha() for ch in text)


def _terms(text):
    return set(re.findall(r"[^\W_]+", text.casefold()))


def _phrases(text):
    words = [w[:-1] if len(w) > 4 and w.endswith("s") and not w.endswith("ss") else w
             for w in re.findall(r"[^\W_]+", text.casefold())]
    return {(a, b) for a, b in zip(words, words[1:])
            if len(a) >= 4 and len(b) >= 4 and a not in {"what", "which", "does", "when"}}


def _english_score(query, text, primary, secondary):
    """Break ties using literal detail and a bounded penalty for terse fragments."""
    q, d = _terms(query), _terms(text)
    coverage = len(q & d) / max(1, len(q))
    detail = min(1.0, max(0.0, (len(d) - 4) / 5))
    field = _field_match(query.casefold(), text.casefold())
    phrase = bool(_phrases(query) & _phrases(text))
    return (primary + secondary + 0.16 * detail + 0.30 * max(0.0, 2 * coverage - 1)
            + (0.12 if field else 0.0) + (0.14 if phrase else 0.0))


def _finite(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite local model score")
    return result


@dataclass(frozen=True)
class Candidate:
    id: int
    text: str
    score: float
    cosine: float
    pair: float | None = None
    span: float | None = None


def _missing(query, reason):
    return {
        "status": "no_answer", "answer": None, "reason": reason,
        "message": ("В доступной памяти не нашёл подтверждённого ответа."
                    if re.search("[а-яё]", query.casefold())
                    else "I couldn't find a supported answer in the available memory."),
    }


def _answer_sentence(text, start, end):
    """Limit checks on intended and completed events to the supporting sentence."""
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(text):
        return None
    left, right = 0, len(text)
    for boundary in re.finditer(r"(?<=[.!?…])\s+|[\r\n]+", text):
        if boundary.end() <= start:
            left = boundary.end()
        elif boundary.start() >= end:
            right = boundary.start()
            break
    return " ".join(text[left:right].casefold().split()) or None


class GroundedSearch(LocalSearch):
    """One instance per caller. Pass only trusted offline model implementations."""

    def __init__(self, db, models, *, max_rows=4096):
        super().__init__(db, models.encode, max_rows=max_rows)
        self._models = models
        self._secondary = {}

    def close(self):
        self._secondary.clear()
        super().close()

    def search(self, query: str, *, namespace: str, k: int = 5, scope=None, mtype=None,
               as_of=None, history=False, expand=True) -> list[Candidate]:
        """Candidates for inspection or measurement. A match alone is not evidence."""
        if isinstance(query, str) and len(query) > 1024:
            raise ValueError("Query exceeds 1024 characters")
        docs, keywords = self._eligible(query, namespace, k, scope, mtype, as_of, history)
        if type(expand) is not bool:
            raise ValueError("expand must be boolean")
        for cache in (self._vectors, self._secondary):
            for rid in cache.keys() - docs.keys():
                del cache[rid]
        if not docs:
            return []
        primary = self._cosines(query, docs, self._encode, self._vectors)
        order = sorted(docs, key=lambda i: (-primary[i] - 0.02 * keywords.get(i, 0), i))
        candidates = []
        # A single Latin-script distractor must not decide how to score
        # a mixed shortlist. Check all five primary matches.
        use_secondary = _latin(query) and all(_latin(docs[i]) for i in order[:5])
        if use_secondary and len(order) == 1 and not expand:
            # A second embedding can only change relative order. With a
            # single eligible row ask still runs all evidence checks.
            rid = order[0]
            candidates.append(Candidate(rid, docs[rid], primary[rid], primary[rid]))
        elif use_secondary:
            shortlist = {i: docs[i] for i in order[:10]}
            second = self._cosines(query, shortlist, self._models.secondary, self._secondary)
            for rid, text in shortlist.items():
                score = _english_score(query, text, primary[rid], second[rid])
                candidates.append(Candidate(rid, text, score, primary[rid]))
        else:
            # Keep multilingual similarity in the final score. A pair model
            # alone can demote strong translations for lack of literal overlap.
            folded = query.casefold()
            specific = any(
                _qualifier_match(folded, docs[i].casefold())
                and not _opposed(folded, docs[i].casefold())
                for i in order[:5]
            )
            for rid in order[:5]:
                logit = _finite(self._models.pair(query, docs[rid]))
                score = primary[rid] + 0.03 * logit
                if specific and _opposed(folded, docs[rid].casefold()):
                    score -= 0.18
                candidates.append(Candidate(rid, docs[rid], score, primary[rid], logit))
        candidates.sort(key=lambda hit: (-hit.score, hit.id))
        if use_secondary:
            candidates = self._check_leader(query, candidates)
        else:
            candidates = self._break_ties(query, candidates)
        hits = candidates[:k]
        if expand and use_secondary and hits[0].cosine < 0.50:
            hits = self._inspect_more(query, hits, order, docs, primary)
        if self._recheck(query, namespace, as_of, history, scope, mtype) is None:
            return []
        return hits[:k]

    def _check_leader(self, query, candidates):
        """Break a near-tie only when the alternatives are weak pairs."""
        first = candidates[0]
        if len(candidates) < 2 or first.score - candidates[1].score >= 0.02:
            return candidates
        pair = _finite(self._models.pair(query, first.text))
        candidates[0] = replace(first, pair=pair)
        if pair < -2 or first.cosine < 0.55:
            return candidates
        for other in candidates[1:]:
            if first.score - other.score >= 0.02:
                break
            challenger = _finite(self._models.pair(query, other.text))
            if challenger >= -4 or challenger > pair - 4:
                return candidates
        candidates[0] = replace(candidates[0], score=first.score + 0.025)
        return candidates

    def _break_ties(self, query, candidates):
        """Use the passage reader as a bounded tiebreaker on weak multilingual pairs."""
        first = candidates[0]
        if (len(candidates) < 2 or not -8 <= first.pair < -3
                or first.score - candidates[1].score > 0.12):
            return candidates
        result = []
        for item in candidates:
            if first.score - item.score <= 0.12 and len(item.text) <= 1600:
                value = self._models.evidence(query, item.text)
                if value is not None:
                    span = _finite(value)
                    # Give positive passage evidence more weight than a
                    # difference between two no-answer votes.
                    bonus = 0.03 * max(0, min(span + 3, 3)) + 0.09 * max(0, min(span, 4))
                    item = replace(item, span=span, score=item.score + bonus)
            result.append(item)
        return sorted(result, key=lambda hit: (-hit.score, hit.id))

    def _inspect_more(self, query, hits, order, docs, primary):
        """Add one independent lead for manual inspection, never for ask.

        Only expand an already weak match. Vary the document templates
        so numbered copies cannot consume the entire second pass. Keep
        the original retrieval score separate from this inspection order.
        """
        winner = hits[0]
        threshold = _finite(self._models.pair(query, winner.text))
        if threshold >= -7:
            return hits
        templates = set()
        lead = None
        for rid in order:
            text = docs[rid]
            template = re.sub(r"\d+", "#", text.casefold())
            if template in templates:
                continue
            templates.add(template)
            if rid != winner.id:
                pair = _finite(self._models.pair(query, text))
                if pair > threshold:
                    threshold, lead = pair, rid
            if len(templates) == 24:
                break
        if lead is None:
            return hits
        text = docs[lead]
        second = self._cosines(query, {lead: text}, self._models.secondary, self._secondary)
        score = _english_score(query, text, primary[lead], second[lead])
        extra = Candidate(lead, text, score, primary[lead], threshold)
        # Only a new candidate outside the original shortlist with an
        # independent relevance check can take the first inspection slot.
        # The old first result remains visible. Neither earns a quote here.
        if lead not in order[:10] and _latin(text):
            relation = self._models.entailment(query, text)
            if relation is not None and _finite(relation) >= -2:
                return [extra, *hits]
        return [winner, extra] + [hit for hit in hits[1:] if hit.id != lead]

    def ask(self, query: str, *, namespace: str, scope=None, mtype=None, as_of=None):
        """Quote at most one current (or explicitly dated) source. Never mix versions."""
        hits = self.search(query, namespace=namespace, scope=scope, mtype=mtype,
                           as_of=as_of, expand=False)
        result = self._decide(query, hits)
        if result["status"] == "found":
            current = self._recheck(query, namespace, as_of, False, scope, mtype)
            if current is None:
                return _missing(query, "changed")
            if competing_value(query, result["answer"], current.values()):
                return _missing(query, "ambiguous")
        return result

    def _recheck(self, query, namespace, as_of, history, scope, mtype):
        # A withdrawal or new competing record during inference
        # invalidates the decision. Re-read the same eligible scope.
        current, _ = self._snapshot(query, namespace, as_of, history, scope, mtype)
        if self._vectors.keys() == current.keys() and all(
            self._vectors[rid][0] == hashlib.sha256(text.encode("utf-8")).digest()
            for rid, text in current.items()
        ):
            return current
        self._vectors.clear()
        self._secondary.clear()
        return None

    def _decide(self, query, hits):
        if not hits:
            return _missing(query, "empty")
        best = hits[0]
        if not best.text.strip() or len(best.text) > 1600:
            return _missing(query, "incomplete")
        pair = best.pair
        if pair is None:
            pair = _finite(self._models.pair(query, best.text))
        span = best.span
        sentence = None
        locate = getattr(self._models, "locate", None)
        if span is None and is_paragraph(best.text) and locate is not None:
            detail = locate(query, best.text)
            if detail is None:
                return _missing(query, "incomplete")
            span, start, end = detail
            sentence = _answer_sentence(best.text, start, end)
            if not sentence:
                return _missing(query, "incomplete")
        elif span is None:
            span = self._models.evidence(query, best.text)
        if span is None:
            return _missing(query, "incomplete")
        relation = None
        if _latin(query) and _latin(best.text):
            relation = self._models.entailment(query, best.text)
            if relation is None:
                return _missing(query, "incomplete")
            relation = _finite(relation)
        reason = reject_reason(query, hits, pair, _finite(span), relation, sentence=sentence)
        if reason:
            return _missing(query, reason)
        return {"status": "found", "answer": best.text, "source_id": best.id}
