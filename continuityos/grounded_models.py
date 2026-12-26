"""Pinned, offline CPU models for the optional answer reader."""
from __future__ import annotations

from functools import cached_property
from pathlib import Path

from .local_models import _Session

# Xenova/bge-m3 @ 4de13258303883538bd53b696b452bf8099f0858
BGE = "bge-m3"
# onnx-community/Qwen3-Embedding-0.6B-ONNX @ c25a394dd583836952667c12f008335071b3f43d
QWEN = "Qwen3-Embedding-0.6B-ONNX"
# onnx-community/bge-reranker-v2-m3-ONNX @ 6f5ff65298512715a1e669753bc754d2bc8f367b
RERANKER = "bge-reranker-v2-m3-ONNX"
# onnx-community/xlm-roberta-base-squad2-distilled-ONNX @ 484112fae76dde6ad01b640192d559cbc2d488e1
READER = "xlm-roberta-base-squad2-distilled-ONNX"
# cross-encoder/qnli-electra-base @ c7dea87c98b2269a935686c31336e97e837cbbeb
QNLI = "qnli-electra-base"
_PINS = {
    f"{QNLI}/tokenizer.json": (
        711396, "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66"),
    f"{QNLI}/onnx/model_quint8_avx2.onnx": (
        110780501, "06b08fd2c1eaca66567ce68a9086f40e8784f5bc77de113ac90aa89e24f0ea16"),
    f"{BGE}/tokenizer.json": (
        17082821, "6710678b12670bc442b99edc952c4d996ae309a7020c1fa0096dd245c2faf790"),
    f"{BGE}/onnx/model_quantized.onnx": (
        569694530, "0826f8c1ab9edf1801db86c61919d4d108e8bfc0b809ec823ad366882ff0b77d"),
    f"{QWEN}/tokenizer.json": (
        11423705, "def76fb086971c7867b829c23a26261e38d9d74e02139253b38aeb9df8b4b50a"),
    f"{QWEN}/onnx/model_quantized.onnx": (
        613527631, "87cd124e0ef1fd1f223ebc283efccbaeac386d0b08344701c46975d0657b591f"),
    f"{RERANKER}/tokenizer.json": (
        17082900, "8bf8afbfd11306bd872018c53bfdf2e160a56f8edbcf49933324404791c148d3"),
    f"{RERANKER}/onnx/model_quantized.onnx": (
        570727094, "912fc1215c2dbff6499700534bd8d31253af01573861abbfc43afd1fab6cce5d"),
    f"{READER}/tokenizer.json": (
        17082734, "3a56def25aa40facc030ea8b0b87f3688e4b3c39eb8b45d5702b3a1300fe2a20"),
    f"{READER}/onnx/model_quantized.onnx": (
        278655643, "7e9eb6a4b524a076b137eb976d0457378216e195b218a4d63fd6f4f694bc26cc"),
}

_INSTRUCTION = ("Instruct: Given a user question, retrieve memory passages "
                "that answer the question\nQuery:")


def _question(query):
    q = query.strip()
    return q[:1].upper() + q[1:] + ("" if q.endswith("?") else "?")


def _load(root, name):
    return _Session(root, name, "model_quantized.onnx", pins=_PINS)


class Models:
    """One local session per graph. Only BGE scans the entire namespace."""

    def __init__(self, root: Path):
        # Keep MCP initialization fast. Check presence/size here. Hash the
        # exact bytes passed to each tokenizer/graph on its first use.
        self.root = Path(root).resolve()
        for name, (size, _) in _PINS.items():
            path = self.root / name
            if not path.is_file() or path.stat().st_size != size:
                raise ValueError(f"Missing model or unexpected size for {name}")

    @cached_property
    def bge(self):
        return _load(self.root, BGE)

    @cached_property
    def qwen(self):
        return _load(self.root, QWEN)

    @cached_property
    def reranker(self):
        return _load(self.root, RERANKER)

    @cached_property
    def reader(self):
        return _load(self.root, READER)

    @cached_property
    def qnli(self):
        return _Session(self.root, QNLI, "model_quint8_avx2.onnx", pins=_PINS)

    def encode(self, text, *, query):
        hidden = self.bge.run(text)
        if hidden.ndim != 3 or hidden.shape[0] != 1 or hidden.shape[2] != 1024:
            raise ValueError("Unexpected BGE output")
        return hidden[0, 0].tolist()

    def secondary(self, text, *, query):
        # Single sequence, no padding. Include EOS in last-token pooling.
        s = self.qwen
        np = s.np
        ids = s.tokenizer.encode((_INSTRUCTION if query else "") + text).ids
        if not ids or ids[-1] != 151643:
            ids.append(151643)
        inputs = {
            "input_ids": np.asarray([ids], dtype=np.int64),
            "attention_mask": np.ones((1, len(ids)), dtype=np.int64),
            "position_ids": np.arange(len(ids), dtype=np.int64)[None, :],
        }
        for name in s.inputs:
            if name.startswith("past_key_values."):
                inputs[name] = np.zeros((1, 8, 0, 128), dtype=np.float32)
        hidden = s.session.run(["last_hidden_state"], inputs)[0]
        if hidden.shape != (1, len(ids), 1024):
            raise ValueError("Unexpected Qwen output")
        return hidden[0, -1].tolist()

    def pair(self, query, passage):
        result = self.reranker.run(query, passage)
        if result.size != 1:
            raise ValueError("Unexpected pair output")
        return float(result.reshape(-1)[0])

    def entailment(self, query, passage):
        question = _question(query)
        if self.qnli.tokenizer.encode(question, passage).overflowing:
            return None
        result = self.qnli.run(question, passage)
        if result.size != 1:
            raise ValueError("Unexpected QNLI output")
        return float(result.reshape(-1)[0])

    def evidence(self, query, passage):
        """Score the best passage span against the no-answer token."""
        detail = self.locate(query, passage)
        return detail[0] if detail is not None else None

    def locate(self, query, passage):
        """Return the score and source character offsets, never generated text.

        An incomplete passage or question cannot be used as evidence.
        The optional offsets allow checking modal verbs in the sentence
        supporting an answer instead of unrelated plans in a paragraph.
        """
        s = self.reader
        np = s.np
        question = _question(query)
        tokens = s.tokenizer.encode(question, passage)
        if tokens.overflowing or self.reranker.tokenizer.encode(query, passage).overflowing:
            return None
        values = {"input_ids": tokens.ids, "attention_mask": tokens.attention_mask,
                  "token_type_ids": tokens.type_ids}
        start, end = s.session.run(None, {
            name: np.asarray([values[name]], dtype=np.int64) for name in s.inputs
        })
        if (start.shape != (1, len(tokens.ids)) or end.shape != start.shape
                or not np.isfinite(start).all() or not np.isfinite(end).all()):
            raise ValueError("Invalid reader output")
        start, end = start[0].astype(float), end[0].astype(float)
        ctx = [i for i, side in enumerate(tokens.sequence_ids) if side == 1]
        if not ctx:
            return None
        scores = (start[i] + max(end[i:min(i + 40, ctx[-1] + 1)]) for i in ctx)
        begin = max(zip(scores, ctx), key=lambda item: item[0])[1]
        finish = max(range(begin, min(begin + 40, ctx[-1] + 1)), key=end.__getitem__)
        left, right = tokens.offsets[begin][0], tokens.offsets[finish][1]
        score = float(start[begin] + end[finish] - start[0] - end[0])
        return score, left, right
