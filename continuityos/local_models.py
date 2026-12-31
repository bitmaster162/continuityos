"""Opt-in CPU inference from pinned local data files. No model hub client."""
from __future__ import annotations

import hashlib
from pathlib import Path

# Xenova/multilingual-e5-small @ 761b726dd34fb83930e26aab4e9ac3899aa1fa78
E5 = "multilingual-e5-small"
# cross-encoder/mmarco-mMiniLMv2-L12-H384-v1 @ 1427fd652930e4ba29e8149678df786c240d8825
PAIR = "mmarco-mMiniLMv2-L12-H384-v1"
_PINS = {
    f"{E5}/tokenizer.json": (
        17082730, "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39"),
    f"{E5}/onnx/model_quantized.onnx": (
        118308185, "f80102d3f2a1229f387d3c81909990d8945513e347b0eab049f7de3c6f98c193"),
    f"{PAIR}/tokenizer.json": (
        17082660, "62c24cdc13d4c9952d63718d6c9fa4c287974249e16b7ade6d5a85e7bbb75626"),
    f"{PAIR}/onnx/model_quint8_avx2.onnx": (
        118620016, "6c2513767fb63d008a4377bef7a7a3555433d9436342bb53e35a3a72ffc52d4b"),
}


def _verified(root: Path, name: str, pins=_PINS) -> bytes:
    size, expected = pins[name]
    with (root / name).open("rb") as source:
        data = source.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Model size or checksum mismatch for {name}")
    return data


class _Session:
    def __init__(self, root: Path, name: str, weights: str, *, pins=_PINS):
        tokenizer = _verified(root, f"{name}/tokenizer.json", pins)
        graph = _verified(root, f"{name}/onnx/{weights}", pins)
        try:
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise ImportError("Install the local-search extra for CPU inference") from exc
        self.np = np
        self.tokenizer = Tokenizer.from_str(tokenizer.decode("utf-8"))
        self.tokenizer.no_padding()
        self.tokenizer.enable_truncation(max_length=512)
        options = ort.SessionOptions()
        options.intra_op_num_threads = options.inter_op_num_threads = 1
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        self.session = ort.InferenceSession(
            graph, sess_options=options, providers=["CPUExecutionProvider"]
        )
        self.inputs = [item.name for item in self.session.get_inputs()]

    def run(self, text: str, pair: str | None = None):
        tokens = self.tokenizer.encode(text, pair)
        values = {
            "input_ids": tokens.ids,
            "attention_mask": tokens.attention_mask,
            "token_type_ids": tokens.type_ids,
        }
        arrays = {key: self.np.asarray([values[key]], dtype=self.np.int64)
                  for key in self.inputs}
        result = self.session.run(None, arrays)[0]
        if not self.np.isfinite(result).all():
            raise ValueError("Non-finite model output")
        return result


class LocalE5:
    """Encode a single unpadded text with the retrieval prefix and mean pooling."""

    def __init__(self, root: Path):
        self.model = _Session(root, E5, "model_quantized.onnx")

    def __call__(self, text: str, *, query: bool):
        hidden = self.model.run(("query: " if query else "passage: ") + text)
        if hidden.ndim != 3 or hidden.shape[0] != 1 or hidden.shape[2] != 384:
            raise ValueError("Unexpected embedding output")
        return hidden[0].mean(axis=0).tolist()


class LocalPairScorer:
    """Score a single query and passage together. Higher logits rank first."""

    def __init__(self, root: Path):
        self.model = _Session(root, PAIR, "model_quint8_avx2.onnx")

    def __call__(self, query: str, passage: str) -> float:
        result = self.model.run(query, passage)
        if result.size != 1:
            raise ValueError("Unexpected pair output")
        return float(result.reshape(-1)[0])
