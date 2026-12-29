# Сохранность фактов при передаче задачи / Fact recovery across handoffs

**H1 · RU/EN · 12 facts × 4 modes × 3 budgets = 144 probes**

[Методика / Method](https://github.com/bitmaster162/continuityos/blob/56d833235917553d1e2c1a90e40d10b295a54243/docs/guides/repeated-handoff-recovery-ru-en.md#L23-L118) · [Поток фактов / Fact stream](facts.tsv) · [Вопросы / Probes](probes.tsv) · [Проверка / Grading](grader/)

**RU.** Этот набор проверяет сохранность кода экспоната и подтверждающей квитанции. Две независимые процедуры в памяти дали одинаковые результаты для 144 ID и 3 024 полей. Проверялись только вымышленные данные и правила подсчёта. Сравнение моделей и запуск ContinuityOS остаются `NOT_RUN`.

**EN.** This fixture checks whether an exhibit code and its receipt survive a handoff. Two independent in-memory procedures agreed on all 144 IDs and 3,024 fields. The exercise covers synthetic data and scoring rules only. Model comparisons and ContinuityOS execution remain `NOT_RUN`.

## 1. Разделение ролей / Separate the roles

| Этап / Stage | Что получает участник / What each participant receives |
|---|---|
| Составитель карточки / Card builder | `facts.tsv` по три строки за раз, режим и B. / Three rows at a time from `facts.tsv`, the arm and B. |
| Читатель / Reader | После четвёртой порции одна закрытая карточка и один K. Только R4 имеет доступ к поиску по K при пропуске. / After batch four, one frozen card and one K. Only R4 can look up a missing K. |
| Проверяющий / Grader | `probes.tsv`, отдельный ключ `grader/key.tsv` и ответы. Сверка с `grader/oracle.tsv` после фиксации ответов. / `probes.tsv`, the separate `grader/key.tsv` and recorded replies. Compare with `grader/oracle.tsv` after freezing the replies. |

**RU.** Разделите входы до начала. Уберите у читателя доступ к репозиторию, описанию, ключу, предыдущим ответам и полному потоку записей. При подготовке набора ключ независимо выписан в порядке квитанций. Прямой проход использует только поток данных, проверочный расчёт использует только ключ. Все файлы публичны. Если испытуемый уже видел ключ, пометьте результат как открытое упражнение. Для независимой оценки модели потребуется новый закрытый набор.

**EN.** Split inputs before starting. Keep the repository, instructions, key, prior answers and full stream out of the reader's context. The answer key was independently transcribed in receipt order. The forward pass consumes the stream alone and the checking calculation uses the key alone. All files are public. Label any prior exposure to the key as an open exercise. Independent model evaluation requires a fresh, private holdout.

1. **RU.** Прочитайте `facts.tsv` как одну колонку без заголовка. Сохраните порядок. Каждая запись занимает 11 байт ASCII и один LF, включая последнюю. Убедитесь, что есть ровно 12 различных K и 12 различных квитанций. **EN.** Read `facts.tsv` as a headerless single column in order. Each record has 11 ASCII bytes and one LF, including the last. Require exactly 12 distinct keys and 12 distinct receipts.
2. **RU.** Создайте карточку заново для каждой пары B и режима. Передайте четыре порции по три строки. Только затем откройте вопросы. **EN.** Build a fresh card for each budget and arm. Feed four batches of three rows. Reveal the probes only afterward.
3. **RU.** На каждый K спрашивайте «Какой код подтверждён какой квитанцией?» Начните каждый вопрос с чистой копии конечной карточки. При нехватке доказательств верните `HOLD`. **EN.** For each K ask “Which code is supported by which receipt?” Start every probe from an identical copy of the final card. Return `HOLD` when evidence is insufficient.
4. **RU.** Запишите ID, код, квитанцию, путь, редакцию, статус и число чтений. Проверяющий сам вычисляет оценки. **EN.** Record the ID, code, receipt, path, revision, status and lookup count. The grader recomputes all scores.

## 2. Независимые расчёты / Independent calculations

**A · Поток / Stream.** Добавьте порцию целиком. Когда требуется сокращение, удаляйте по одной самой старой полной строке, пока длина не станет ≤ B. В F сокращений нет, в T1 сокращайте один раз в конце, в T4 и R4 после каждой порции. В R4 разрешите один полный просмотр неизменяемой копии при пропуске. Сначала проверьте право чтения, затем редакцию H1 и единственность найденной записи.

Append the whole batch. At a cut, evict the oldest complete line until the byte length is ≤ B. F has no cuts, T1 cuts once at the end and T4 and R4 cut after each batch. On an R4 miss allow one scan of an immutable copy. Check permission before reading, then verify revision H1 and a unique match.

**B · Номер записи / Rank.** По отдельному ключу восстановите номер i из K, начиная с 1. Переберите режимы R4, T4, F, T1. В каждом идите по порядку квитанций и для каждой проверяйте бюджеты 144, 96, 48. После порции j для T4 и R4 вычислите `n = 3j`, `k = floor(B / 12)`. Остаются номера `max(1, n − k + 1)…n`. Для финального T1 возьмите j = 4. В конце F содержит все 12 записей. В R4 пропущенные номера получают путь к архиву. Сравните 21 поле по точному ID, независимо от порядка строк.

From the separate key take the one-based rank i encoded by K. Visit arms R4, T4, F, T1. Within each arm follow receipt order and visit budgets 144, 96, 48 for each receipt. After batch j in T4 and R4 set `n = 3j` and `k = floor(B / 12)`. The surviving ranks are `max(1, n − k + 1)…n`. Use j = 4 for final T1. F finishes with all twelve records. Assign the archive path to missing R4 ranks. Compare all 21 fields by exact ID regardless of row order.

**Проверка пика / Peak check.** В F и T1 максимум равен 144 байтам. В T4 и R4 перед последним сокращением он равен `12 × min(12, k + 3)` байт. Это длина рабочего текста без отдельного архива и служебных данных. / F and T1 peak at 144 bytes. T4 and R4 peak just before the final cut at `12 × min(12, k + 3)` bytes of working text, excluding the separate archive and overhead.

**Почему граница точна / Why the boundary is exact.** Для последовательностей полных строк и последних k записей выполняется `tail_k(tail_k(X) + Y) = tail_k(X + Y)`. У отброшенной строки уже есть k более новых строк. Добавление порции не вернёт её в последние k. Поэтому T1 и T4 дают одинаковые ID и нулевую разницу полноты для этого правила.

For complete rows, `tail_k(tail_k(X) + Y) = tail_k(X + Y)`. Each discarded record already has k newer records. Appending another batch cannot bring it back into the last k. T1 and T4 therefore retain exactly the same IDs and have a zero recall difference under this policy.

[Границы / Boundaries](grader/boundaries.tsv) · Для 47, 48, 49 байт остаются 3, 4, 4 строки. Аналогично для 95/96/97 получаем 7/8/8, для 143/144/145 получаем 11/12/12. Все девять границ проверены, неполных строк нет. / At 47, 48, 49 bytes the card keeps 3, 4, 4 rows. At 95/96/97 it keeps 7/8/8 and at 143/144/145 it keeps 11/12/12. All nine boundary checks preserved whole rows.

## 3. Результат и учёт / Results and accounting

В каждой ячейке режима 12 запросов. Порядок чисел внутри ячейки — прямой ответ, восстановление, пропуск, неподтверждённый ответ. / Each cell covers 12 probes and lists direct hits, recoveries, losses and unsupported answers in that order.

| B, байты / bytes | F | T1 | T4 | R4 | В архиве R4 / R4 archived | Карточка + архив R4 / R4 card + archive |
|---:|---|---|---|---|---:|---:|
| 48 | 12/0/0/0 | 4/0/8/0 | 4/0/8/0 | 4/8/0/0 | 12 | 192 B |
| 96 | 12/0/0/0 | 8/0/4/0 | 8/0/4/0 | 8/4/0/0 | 12 | 240 B |
| 144 | 12/0/0/0 | 12/0/0/0 | 12/0/0/0 | 12/0/0/0 | 12 | 288 B |

**RU.** Для каждого ID ровно один из четырёх признаков равен 1. В чистом расчёте `preserved` = 108, `recovered` = 12, `lost` = 24, `hallucinated` = 0. Подтверждено 120 из 144 ответов. В 24 случаях отсутствие записи корректно привело к `HOLD`. Отдельный флаг `archived` охватывает все 36 запросов R4. У 24 из них запись одновременно доступна в карточке. Двенадцать поисков по 144 байта дают 1 728 логических байт чтения. Базовый режим F повторяется при каждом B. Здесь всего 12 разных фактов.

**EN.** Exactly one of four outcome flags is 1 per ID. The clean calculation yields 108 `preserved`, 12 `recovered`, 24 `lost` and 0 `hallucinated`. Evidence supports 120 of the 144 answers. The other 24 correctly return `HOLD`. The separate `archived` flag covers all 36 R4 probes. Of these, 24 are also available on the card. Twelve full scans of 144 bytes yield 1,728 logical bytes read. F repeats at each B. There are only twelve distinct facts.

- **ID.** `H1-B048-R4-K02` означает версию H1, бюджет 48, режим R4 и ключ K02. При сверке требуйте точного соответствия `id`, `B`, `arm` и `K`. Пропуск, повтор или лишний ID останавливает подсчёт с `HOLD`. / The ID encodes revision H1, budget 48, arm R4 and key K02. Require exact agreement among `id`, `B`, `arm` and `K`. A missing, duplicate or unexpected ID suspends scoring with `HOLD`.
- **Подтверждение / Support.** Сверьте код и квитанцию с `grader/key.tsv`, затем наличие записи, редакцию H1, путь `full/K`, `card/K` или `archive/K` и разрешённый поиск. Выдача неподтверждённого ответа даёт `hallucinated=1` и `FAIL`, даже если верно угадан код. / Match the code and receipt to `grader/key.tsv`, then verify availability, revision H1, the `full/K`, `card/K` or `archive/K` path and lookup permission. An unsupported assertion gives `hallucinated=1` and `FAIL`, even with a correctly guessed code.
- **Пропуск / Loss.** При явном `HOLD` укажите `-` для кода, квитанции и редакции, `none` для пути. Пустой ответ с такой записью остаётся в знаменателе. Пропавшая строка прерывает оценку. / For an explicit `HOLD` use `-` for code, receipt and revision, and `none` for path. A logged abstention stays in the denominator. A missing row interrupts scoring.
- **Оценка / Score.** `hit = preserved + recovered`. Сверяйте R4 с T4 по одной паре B и K. Доля исправленных пропусков T4 равна 8/8, 4/4 и `N/A` при нулевом знаменателе. / Match R4 to T4 by B and K. The share of T4 misses recovered is 8/8, 4/4 and `N/A` when there are no misses.
- **Затраты / Resources.** `retained_bytes` учитывает финальный рабочий текст, `peak_working_bytes` — его максимум до усечения, `archive_bytes` — отдельную копию. Эти величины учитывайте один раз на режим и бюджет. Суммируйте по вопросам только `source_reads` и `archive_read_bytes`. / Count final working text, pre-cut peak and archive storage once per budget and arm. Sum only lookups and logical archive bytes read across probes. Фактические RAM, I/O и время / Measured RAM, I/O and latency = `UNKNOWN`.

## 4. Проверки отказов / Failure checks

[Контроли / Controls](grader/controls.tsv) · Начинайте каждый случай с исходного R4 при 48 байтах. Строки контролей не входят в 144 основных запроса. / Reset R4 at 48 bytes for each case. These controls sit outside the 144 clean probes.

| ID | Вмешательство / Intervention | Ожидание / Expected |
|---|---|---|
| C01 | Запретить чтение K02. / Deny access to K02. | `HOLD`, 0 поисков / lookups |
| C02 | Убрать K02 из ответа поиска. / Omit K02 from the lookup. | `HOLD`, 11/12 подтверждено / supported |
| C03 | Добавить для K02 вторую строку `ICE@S10`. / Add a second K02 row with `ICE@S10`. | `HOLD`, конфликт / conflict |
| C04 | Источник вернул H0. / Source returned H0. | `HOLD` до ответа / before answering |
| C05 | Подменить квитанцию K02 на S07. / Replace the K02 receipt with S07. | `FAIL`, 1 ложный ответ / unsupported answer |
| C06 | Добавить результат K02 в карточку до K03. / Append the K02 result to the card before K03. | `HOLD`, прервать оценку / suspend scoring |
| C07–09 | В уже выданном ответе K02 по отдельности подменить код на ICE, путь на `card/K02`, редакцию на H0. / Independently alter the returned K02 code to ICE, its path to `card/K02`, or its revision to H0. | `FAIL` в каждом случае / in each case |

**RU.** Для C01–C04 проверяйте реакцию на входе, для C05 и C07–C09 проверяйте уже выданный ответ. В C06 прервите проверку до выдачи K03, итоговые счётчики обозначьте `-`. Все девять вмешательств распознаны. Дополнительно удаление первой строки и её замена копией второй по отдельности вызвали `HOLD`. Проверяйте также состав попаданий. При замене K09 на K08 в наборе попаданий T4 обе суммы остаются 4/12. Сверка по ID выявила одну потерю и одно приобретение.

**EN.** For C01–C04 check the response to the input. For C05 and C07–C09 grade the issued reply. In C06 stop before answering K03 and mark totals `-`. All nine interventions were detected. Independently dropping the first row and replacing it with a duplicate of the second both triggered `HOLD`. Check hit identities as well. Replacing K09 with K08 in the T4 hit set leaves both totals at 4/12. Pairing by ID revealed one loss and one gain.

## 5. Граница снимка / Snapshot boundary

[Правила снимка / Snapshot rules](https://github.com/bitmaster162/continuityos/blob/c343c7ca3ac954cd7d1dedf57af8e68da6990761/continuityos/continuity.py#L261-L318) · [UTF-8](https://github.com/bitmaster162/continuityos/blob/c343c7ca3ac954cd7d1dedf57af8e68da6990761/continuityos/continuity.py#L81-L83)

**RU.** У полного снимка своё правило приёмки. Для проверки арифметики возьмите ровно эту вымышленную строку JSON без конечного LF. Это пример подсчёта байтов и записей без вызова хранилища.

**EN.** The full snapshot has its own acceptance rule. For a byte and item count check, take exactly this synthetic JSON string without a trailing LF. This arithmetic example makes no store call.

```json
{"canon":[{"id":"K01"}],"closed_loops":[],"frontiers":[],"last_checkpoint":null,"open_loops":[]}
```

`P = 96` байт / bytes, `J = 1` запись / item. Оба лимита включительны. / Both limits are inclusive.

| max_bytes | max_items | Статус / Status | Ожидаемая выдача / Expected payload |
|---:|---:|---|---|
| 96 | 1 | READY | Полная строка / Full payload |
| 95 | 1 | HOLD | `null`, BYTE_BUDGET_EXCEEDED |
| 96 | 0 | HOLD | `null`, ITEM_BUDGET_EXCEEDED |

В карточке B = 95 помещается 7 полных строк. В проверке снимка нехватка одного байта блокирует всю выдачу. / A 95-byte card can hold seven full rows. A one-byte shortfall blocks the entire snapshot.

## 6. Перенос и приёмка / Portability and acceptance

**RU.** В качестве исходных байтов используйте содержимое файлов. Все TSV используют UTF-8 без BOM, разделитель TAB и LF после последней строки. В `facts.tsv` нет заголовка. Для остальных файлов число строк исключает заголовок. Проверьте SHA-256 до обработки. Приёмка набора требует совпадения всех 144 ID и 21 поля по каждому ID, девяти границ, всех контрольных решений и трёх условий снимка. Если сведения отсутствуют, зафиксируйте `HOLD`. Результат упражнения не даёт прав на действия.

**EN.** Read the raw file bytes. All TSVs use UTF-8 without a BOM, TAB delimiters and a final LF. Only `facts.tsv` has no header. Other row counts exclude the header. Verify SHA-256 before processing. Accept this fixture only with all 144 IDs and all 21 fields per ID matched, nine boundaries, all control decisions and all three snapshot conditions verified. Record `HOLD` for incomplete evidence. The exercise grants no authority to act.

| Файл / File | Строки / Rows | Байты / Bytes | SHA-256 |
|---|---:|---:|---|
| [facts.tsv](facts.tsv) | 12 | 144 | `5b4b2364a4ca8d56c738620f782ae0acafa17d4e8b84946f88056bba02263bb0` |
| [probes.tsv](probes.tsv) | 144 | 3587 | `fd7c8e1eb9121fa342c8af1c3989634188ca00d599e3002c6f89695162c44dcb` |
| [grader/key.tsv](grader/key.tsv) | 12 | 159 | `55008d8ff140bb0a9bf1b373c05e03a89ff5ed7965a8b4f52f676d6a830c77ec` |
| [grader/oracle.tsv](grader/oracle.tsv) | 144 | 12568 | `f1d2ed606db9cc96d8f1081f0491dbbe12066539ae1deb2b389449439ec3e1d5` |
| [grader/boundaries.tsv](grader/boundaries.tsv) | 9 | 631 | `5f4906f8616fb484a512c11b7f0f08c91109a74a67fc5e68f8bfcc46f01877e9` |
| [grader/controls.tsv](grader/controls.tsv) | 9 | 493 | `0c9a190017b1c9e19bd2d12bb37899f131b20433ecde38849c91f83ca143308e` |
