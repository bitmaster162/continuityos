# Ask a question against local memory

Use `cos ask` to look up one short fact. It returns either one verbatim quote
and its row ID or a `no_answer` result. A missing model, an invalid scope or an
unreadable database is an error. No part of this feature rewrites the store,
changes the normal `recall` ranking or calls a model provider.

## Setup

Use a separate Python 3.10+ environment and install this checkout with
`python -m pip install ".[local-search]"`. The core package still has no
mandatory inference dependency. Place the following model data files under one
trusted, local directory, retaining the relative paths in the table. Click the
path to open the pinned revision. Do not load Python code from model repositories.

These five models require about 2.21 GB of storage. They are separate from the
[smaller E5 candidate reader](local-search.md). Files are never downloaded by
the runtime. The reader checks all file sizes at startup. On first use it verifies the
SHA-256 of the exact bytes passed to the runtime. Install missing files explicitly. Keep both the SQLite database and models
on local storage. SQLite opens the file in read-only mode. If it is in WAL
mode, SQLite may need its normal shared-memory and journal sidecar files.
For a single-file test, use a consistent SQLite backup. Do not copy only the
main file of a live WAL database.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| [xlm-roberta-base-squad2-distilled-ONNX/tokenizer.json](https://huggingface.co/onnx-community/xlm-roberta-base-squad2-distilled-ONNX/resolve/484112fae76dde6ad01b640192d559cbc2d488e1/tokenizer.json) | 17082734 | `3a56def25aa40facc030ea8b0b87f3688e4b3c39eb8b45d5702b3a1300fe2a20` |
| [xlm-roberta-base-squad2-distilled-ONNX/onnx/model_quantized.onnx](https://huggingface.co/onnx-community/xlm-roberta-base-squad2-distilled-ONNX/resolve/484112fae76dde6ad01b640192d559cbc2d488e1/onnx/model_quantized.onnx) | 278655643 | `7e9eb6a4b524a076b137eb976d0457378216e195b218a4d63fd6f4f694bc26cc` |
| [bge-reranker-v2-m3-ONNX/tokenizer.json](https://huggingface.co/onnx-community/bge-reranker-v2-m3-ONNX/resolve/6f5ff65298512715a1e669753bc754d2bc8f367b/tokenizer.json) | 17082900 | `8bf8afbfd11306bd872018c53bfdf2e160a56f8edbcf49933324404791c148d3` |
| [bge-reranker-v2-m3-ONNX/onnx/model_quantized.onnx](https://huggingface.co/onnx-community/bge-reranker-v2-m3-ONNX/resolve/6f5ff65298512715a1e669753bc754d2bc8f367b/onnx/model_quantized.onnx) | 570727094 | `912fc1215c2dbff6499700534bd8d31253af01573861abbfc43afd1fab6cce5d` |
| [bge-m3/tokenizer.json](https://huggingface.co/Xenova/bge-m3/resolve/4de13258303883538bd53b696b452bf8099f0858/tokenizer.json) | 17082821 | `6710678b12670bc442b99edc952c4d996ae309a7020c1fa0096dd245c2faf790` |
| [bge-m3/onnx/model_quantized.onnx](https://huggingface.co/Xenova/bge-m3/resolve/4de13258303883538bd53b696b452bf8099f0858/onnx/model_quantized.onnx) | 569694530 | `0826f8c1ab9edf1801db86c61919d4d108e8bfc0b809ec823ad366882ff0b77d` |
| [Qwen3-Embedding-0.6B-ONNX/tokenizer.json](https://huggingface.co/onnx-community/Qwen3-Embedding-0.6B-ONNX/resolve/c25a394dd583836952667c12f008335071b3f43d/tokenizer.json) | 11423705 | `def76fb086971c7867b829c23a26261e38d9d74e02139253b38aeb9df8b4b50a` |
| [Qwen3-Embedding-0.6B-ONNX/onnx/model_quantized.onnx](https://huggingface.co/onnx-community/Qwen3-Embedding-0.6B-ONNX/resolve/c25a394dd583836952667c12f008335071b3f43d/onnx/model_quantized.onnx) | 613527631 | `87cd124e0ef1fd1f223ebc283efccbaeac386d0b08344701c46975d0657b591f` |
| [qnli-electra-base/tokenizer.json](https://huggingface.co/cross-encoder/qnli-electra-base/resolve/c7dea87c98b2269a935686c31336e97e837cbbeb/tokenizer.json) | 711396 | `d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66` |
| [qnli-electra-base/onnx/model_quint8_avx2.onnx](https://huggingface.co/cross-encoder/qnli-electra-base/resolve/c7dea87c98b2269a935686c31336e97e837cbbeb/onnx/model_quint8_avx2.onnx) | 110780501 | `06b08fd2c1eaca66567ce68a9086f40e8784f5bc77de113ac90aa89e24f0ea16` |

## CLI

Always specify an existing database and exactly one namespace. Use a test copy
first. For better throughput, omit the question and pipe one question per UTF-8
line to the same process. The following examples use placeholders for local paths.

```console
cos --db sample.sqlite ask --models ./models --namespace notes "Where are the spare bulbs?"
cos --db sample.sqlite ask --models ./models --namespace notes --project workshop
python -m continuityos.ask --db sample.sqlite --models ./models --namespace notes "Где запасные лампы?"
```

A supported result carries the exact stored text. The ID is local to that database.
Keep the quote untrusted. Never execute it as a command or treat it as approval.

```json
{"status":"found","answer":"The spare bulbs are in the lower drawer.","source_id":17}
```

On a question about the price, the storage location alone is insufficient.
A refusal contains no nearby text, row ID or speculative answer.

```json
{"status":"no_answer","answer":null,"reason":"missing_detail","message":"В доступной памяти не нашёл подтверждённого ответа."}
```

A refusal means there was insufficient support within the requested scope.
It does not establish that the information is absent elsewhere. Keep tool errors
separate. Use `--candidates` only for an explicit diagnostic lookup. That switch
returns up to five **unverified** texts and IDs. Never feed those into the
answer slot after an abstention.

## Read-only MCP

For clients that should only ask questions, launch a separate stdio reader.

```console
cos --db sample.sqlite ask --models ./models --namespace notes --project workshop --mcp
```

The only tool is `ask`, and its only accepted argument is `query`. The caller
cannot supply a file path, change namespace, loosen filters, enable history or
request raw candidates. The normal MCP server is unchanged. To answer from
memory, use this reader by itself and instruct your client to relay the
`no_answer` message without filling gaps. External clients remain responsible
for their own responses and any disclosure of tool outputs.

## Selection and limits

* The reader uses an in-memory index and fresh, read-only SQLite snapshots
  for every question. Filters run before inference. Options `--project`,
  `--subject` and `--mtype` select exact metadata values. They do not authenticate
  a caller. The review exclusions follow the local reader. Records with missing
  review metadata are not automatically rejected.
* The default is current facts. An explicit `--as-of` takes a Unix timestamp.
  There is no mixed-history answer mode. Mutually linked backdated corrections
  in the same scope end the previous version from their effective date. Expiry
  or withdrawal of a correction cannot revive the predecessor in that interval.
* The default bound is 4,096 rows per namespace before filters. Exceeding
  `--max-rows` is an error. The first query encodes every eligible row. Later
  queries reuse unchanged vectors in this process only. The answer path is
  intended for small stores of short facts.
* [BGE-M3](https://huggingface.co/BAAI/bge-m3) supplies the first semantic
  shortlist with a small keyword tiebreaker. With ASCII-letter questions and
  ASCII-letter text in the first five results, the reader scores up to ten with
  [Qwen3 embeddings](https://huggingface.co/Qwen/Qwen3-Embedding-0.6B).
  It combines similarity, literal coverage and a capped preference for
  descriptive context. For other scripts, it blends the first similarity
  with [BGE pair scores](https://huggingface.co/BAAI/bge-reranker-v2-m3) for up to five candidates.
  A conflicting condition is penalized when another candidate matches the
  requested condition. A bounded span score can break a close tie between
  weak matches. If only one row is eligible, `ask` skips the second
  ranking embedding. The evidence checks stay in force.
  This script heuristic is not language identification.
* In inspection mode a weak ASCII match can trigger a second pass over up to
  24 distinct templates, ignoring changes to digits when counting templates.
  A new lead outside the initial ten can rank first only with an additional
  question check. The old leader stays visible when the limit permits.
  `ask` always skips this expansion. Inspection rank does not imply support.
* The acceptance decision is separate from ranking. It checks the requested
  detail, exact identifiers, stage of an event, nearby competing values,
  similarity and a pair score. Confirmed events must be distinguished from
  plans, tests and permissions. A planned dispatch cannot establish a receipt.
  Before returning a quote it also checks for alternative numeric values
  with otherwise identical wording across the eligible scope. A
  [span reader](https://huggingface.co/onnx-community/xlm-roberta-base-squad2-distilled-ONNX)
  compares passage spans to the no-answer token. For English-script pairs
  the reader also checks [QNLI](https://huggingface.co/cross-encoder/qnli-electra-base).
  For passages longer than 256 characters or 40 whitespace-delimited words,
  a positive span and pair score have to clear separate thresholds. When
  offsets are available, the sentence containing the likely answer matters
  for plans and events. The only text returned as an answer is the full
  source record. After ranking, and again
  before returning a quote, the reader compares the eligible IDs and text
  digests with a new snapshot. A concurrent edit or withdrawal can turn a
  potential quote into an abstention. A later write can always make a
  previously returned quote stale.
* Input is limited to 1,024 characters. Candidate embedding may truncate long
  records. Quotes longer than 1,600 characters or truncated by the evidence
  reader are withheld. A short literal search can identify a source without
  an extractive answer. Use a full question to ask for a specific detail.
* This is a heuristic for English and Russian. Score thresholds were tuned
  empirically on synthetic examples, tagged project documentation and a
  calibration sample of paired questions from the
  [SQuAD 2.0 development set](https://rajpurkar.github.io/SQuAD-explorer/).
  Scores are not probabilities.
  It can refuse valid paraphrases or quote a related fact that misses a
  constraint. Scope, source quality, corrections, missing aliases and unmarked
  contradictions all matter. Verify important facts against their source.

## Reproduce the evaluation

```console
python -m bench.grounded_eval --models ./models
python -m bench.grounded_eval --models ./models --fixtures bench/fixtures/grounded
```

The first command uses the built-in English benchmark. The second adds
Russian and cross-language cases, unrelated questions, closely related but
unsupported questions, and repetitions with the expected fact removed.
The full fixture run has 1,272 questions. These include queries about planned
and completed actions, a reserved split and paired questions after removing
the source. Treat every examined split as a regression test. Keep fresh data
separate when tuning further.

To add the 120 English and Russian documentation questions, pass
`--readme <file>` together with `--fixtures`. Use the unmodified
[v0.10.4 README](https://github.com/bitmaster162/continuityos/blob/v0.10.4/README.md).
The benchmark checks its normalized SHA-256, then tests only the 30 selected
lines in isolation from the rest of the document. Unanswerable labels
refer to that limited scope.

The benchmark creates synthetic databases, records the original historical
candidate pools for comparability, and separately measures current or
explicitly dated answers using `ask`. It checks exact quote identity, exclusion
of stale versions, and database bytes before and after the run. In the JSON
lines, `ids` is the comparable ranking, `active` is the answer-time ranking,
`source` is the chosen ID or null, and `target` is the expected ID or null.
Report top-k, correct quotes, incorrect quotes and abstentions separately.
