# Local multilingual search

Use this optional reader to find candidate passages when a question uses different
words or a different language. It works on an existing ContinuityOS SQLite file.
`Memory.recall`, stored vectors, the default CLI, MCP, and governance keep their
existing ranking. Search results carry no authorization or acceptance.

Use [cos ask](ask.md) if you need a single checked quote or an explicit
no-answer result. It has its own pinned models and an optional fixed-scope
MCP reader. A list of nearest neighbors alone cannot establish an answer.

## Filtering the existing MCP recall tool

Use the following arguments to restrict standard MCP recall to current records
that pass the built-in review filter. Both flags are optional JSON booleans and
default to false. Missing review metadata does not count as explicit rejection.

```json
{"query":"train schedule","namespace":"notes","current_only":true,"exclude_unreviewed":true}
```

These options affect eligibility only. MCP keeps its configured embedding model.
For the regular CLI, `cos recall --current-only` selects current versions.
The optional local reader below uses a separate index and does not configure MCP.

## Setup

Use a dedicated Python environment. Install `python -m pip install ".[local-search]"`
from this checkout. Acquire only the four model data files below in a trusted
environment. Preserve the paths relative to your model directory. Keep both the
database and the model directory on local storage. The two E5 files use about 135 MB, plus about 136 MB for reranking.
No model files ship in the Python package. The reader verifies each file's pinned size and SHA-256 before
constructing a CPU inference session. Missing files and mismatches stop the run.

| File relative to the model directory | SHA-256 |
| --- | --- |
| [multilingual-e5-small/tokenizer.json](https://huggingface.co/Xenova/multilingual-e5-small/resolve/761b726dd34fb83930e26aab4e9ac3899aa1fa78/tokenizer.json) | `0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39` |
| [multilingual-e5-small/onnx/model_quantized.onnx](https://huggingface.co/Xenova/multilingual-e5-small/resolve/761b726dd34fb83930e26aab4e9ac3899aa1fa78/onnx/model_quantized.onnx) | `f80102d3f2a1229f387d3c81909990d8945513e347b0eab049f7de3c6f98c193` |
| [mmarco-mMiniLMv2-L12-H384-v1/tokenizer.json](https://huggingface.co/cross-encoder/mmarco-mMiniLMv2-L12-H384-v1/resolve/1427fd652930e4ba29e8149678df786c240d8825/tokenizer.json) | `62c24cdc13d4c9952d63718d6c9fa4c287974249e16b7ade6d5a85e7bbb75626` |
| [mmarco-mMiniLMv2-L12-H384-v1/onnx/model_quint8_avx2.onnx](https://huggingface.co/cross-encoder/mmarco-mMiniLMv2-L12-H384-v1/resolve/1427fd652930e4ba29e8149678df786c240d8825/onnx/model_quint8_avx2.onnx) | `6c2513767fb63d008a4377bef7a7a3555433d9436342bb53e35a3a72ffc52d4b` |

The last two files are necessary only for `--rerank` and the comparison benchmark.
See the [E5 model card](https://huggingface.co/intfloat/multilingual-e5-small)
and the [mMARCO cross-encoder card](https://huggingface.co/cross-encoder/mmarco-mMiniLMv2-L12-H384-v1).

## Ask a question

Use an authorized copy for evaluation. The following example expects a database
containing a `notes` namespace.

```sh
python -X utf8 -m continuityos.local_search --db copy.db --namespace notes --models ./models --rerank
```

Enter one question per line on standard input. The command returns one JSON array
per question. It prints memory IDs and scores by default. Use `--show-text` only
when the terminal and any log capture are suitable for the matched contents.
The command does not echo the question. A local terminal may still display typed input.

- Use `--project`, `--subject`, or `--mtype` to narrow the search. No global records
  are added to a scoped request. Always select one namespace. These filters
  do not replace filesystem access controls.
- Current facts are the default. Use `--as-of` with an epoch timestamp to read
  historical facts. If a backdated correction overlaps its predecessor,
  the reader prefers the eligible successor only when the links are reciprocal
  and both belong to the same project and subject. The Python API also supports
  `history=True` for explicit comparisons across versions.
- The reader excludes the same unreviewed, rejected and quarantined states as
  `Memory.recall(exclude_unreviewed=True)`. It also omits records explicitly
  marked `DELETED`, `REVOKED` or `REJECTED` in the status field, even in history.
  Eligibility is rechecked on every
  snapshot, before passing any passage to a model. Only supply trusted local
  model callables when using the Python API.
- SQLite uses `mode=ro` and `query_only`. SQLite may need its normal shared-memory
  and WAL sidecars. The reader never changes a stored vector or schema. It
  computes a new in-memory index on first use and evicts out-of-scope entries
  on the next search. Closing the reader discards the cache. Long inputs are
  truncated to the model limit of 512 tokens.
- The default bound is 4,096 rows per namespace before filtering. Larger namespaces
  stop with an error. Increase `--max-rows` consciously. Warm search still scans the
  selected namespace. Use one reader per caller and keep the process open for a
  stream of related questions.

## Interpret the ranking

The first stage uses the [E5 retrieval prefixes](https://huggingface.co/intfloat/multilingual-e5-small),
mean pooling over one unpadded text at a time and cosine similarity. It adds at most 0.02 for
a lexical match, divided by the one-based keyword rank. With `--rerank`, the
cross-encoder reads each shortlisted pair and sorts the best five by the raw
pair logit. Changing `--limit` from five to one leaves the shortlist fixed.

Scores are ranking signals. An unrelated question can still have a nearest
neighbor in a nonempty database. Inspect the source passage, date and provenance
before relying on it. The model may miss material beyond the truncation window.

## Reproduce the comparison

```sh
python -m bench.local_search_eval --models ./models
```

This creates one temporary synthetic store and emits JSON with case IDs, top
five results, ranks, timings, dependency versions, and hashes. The original
English fixture has 30 facts, 100 repetitive distractors and 20 update pairs.
Keyword and paraphrase queries use all versions for compatibility with the
original benchmark. Current and as-of tests exclude the opposite version.
All rows in this table use the same cutoff of five, including the as-of test.

| Task | Stock hits at 1 / 3 / 5 | E5 hits at 1 / 3 / 5 | E5 with reranking |
| --- | --- | --- | --- |
| Keywords, 30 | 29 / 30 / 30 | 29 / 30 / 30 | 30 / 30 / 30 |
| Paraphrases, 30 | 9 / 16 / 18 | 16 / 24 / 25 | 16 / 24 / 25 |
| Current facts, 20 | 17 / 20 / 20 | 15 / 20 / 20 | 20 / 20 / 20 |
| Historical facts, 20 | 18 / 19 / 20 | 18 / 19 / 20 | 19 / 20 / 20 |

Measured on Windows with Python 3.11, NumPy 2.4.6, ONNX Runtime 1.27.0 and
tokenizers 0.23.1. The benchmark corpus digest was
`3c2b9d576fdbe01817157705c9f4abdf57df0a83b008bcab24c22e907beac255`.
The additional pair stage costs up to five inferences per query. It can reorder
a good match below another candidate. Three previously correct first-place
paraphrase results moved down and ten moved up to first. The sample is small
and synthetic. Results on other corpora, CPUs and runtime versions may vary.
