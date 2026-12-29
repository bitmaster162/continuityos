# Что останется после четырёх передач задачи? / What survives four handoffs?

**ContinuityOS · RU/EN · Offline exercise**

Проверьте, сможет ли следующий помощник подтвердить старую деталь, если вопрос поступил только после нескольких сокращений истории. Ниже есть вымышленный набор данных, порядок проверки и ключ. Пример можно разобрать на бумаге. Замеров работающего продукта здесь нет.

Can the next assistant substantiate an old detail when the question arrives only after several rounds of compression? This exercise supplies fictional data, a procedure and an answer key. It works on paper. No product performance was measured.

## 1. Две разные проверки / Two separate checks

**RU.** Сначала проверьте полноту исходной передачи по [правилам новой сессии][handoff]. В [закреплённой реализации][snapshot] лимит относится к [каноническому представлению payload в UTF-8][encoding]. Если полный набор не помещается, ожидайте `HOLD`, `complete=false`, `payload=null`. Сжатая карточка ниже — отдельный учебный объект. Её нельзя подставлять вместо отсутствующего снимка. При `READY` право на действие и подлинность источника остаются отдельными вопросами.

**EN.** First check that the source handoff is complete using the [new-session guide][handoff]. The [pinned implementation][snapshot] budgets the [canonical UTF-8 payload][encoding]. If the full set exceeds a limit, expect `HOLD`, `complete=false`, `payload=null`. The small card below is a separate teaching object. Never substitute it for a missing snapshot. Even `READY` leaves source authenticity and authority to act unresolved.

| Вход / Input | Ожидание / Expected |
|---|---|
| Известны размер P > 0 и число записей J > 0. Тот же неизменный снимок, лимиты P и J. / Same frozen snapshot of P > 0 bytes and J > 0 items, limits P and J. | `READY`, `complete=true`, полный payload / full payload |
| P−1 байт при лимите J / P−1 bytes with item limit J | `HOLD`, `BYTE_BUDGET_EXCEEDED`, `payload=null` |
| J−1 записей при лимите P / J−1 items with byte limit P | `HOLD`, `ITEM_BUDGET_EXCEEDED`, `payload=null` |

Зафиксируйте область и редакцию. Возьмите P из `payload_bytes`, J из суммы `counts` полного снимка. Размер снимка P и бюджет карточки B относятся к разным объектам. / Freeze the scope and revision. Read P from `payload_bytes` and sum `counts` for J on the complete snapshot. P and the card budget B measure different objects.

## 2. Запечатайте ключ / Seal the answer key

**RU.** В вымышленной выставке ключ K обозначает экспонат, три буквы — его код, S — квитанцию. Сохраните эталон у проверяющего. Каждая строка содержит ровно 11 символов ASCII и один LF, включая последнюю строку. Нет BOM, пустых строк и пробелов. Итого 12 × 12 = 144 байта. Видимое оформление Markdown в размер не включается.

**EN.** In a fictional exhibit, K identifies an item, the three letters are its code and S identifies its receipt. Keep the key with the grader. Each row has exactly 11 ASCII characters and one LF, including the last row. No BOM, blank lines or spaces. Total 12 × 12 = 144 bytes. Markdown delimiters are excluded.

```text
K01=RED@S07
K02=OAK@S11
K03=SKY@S02
K04=ASH@S09
K05=FOX@S04
K06=INK@S01
K07=ELM@S12
K08=SUN@S03
K09=ICE@S10
K10=OWL@S06
K11=MAP@S08
K12=TEA@S05
```

**RU.** Дайте четыре порции по три строки в исходном порядке. После каждой порции примените правило выбранного режима. Заранее зафиксируйте порядок и версию данных, политику отбора, способ чтения и бюджет B. Пока карточка не закрыта, вопросы недоступны. После четвёртой порции предъявите отдельно каждый K01…K12 с вопросом «Какой код и какая квитанция его подтверждает?». Для каждого вопроса берите новую копию одной финальной карточки. Не дописывайте ответы в историю.

**EN.** Deliver four batches of three rows in order. Apply the chosen policy after each batch. Freeze input order, revision, selection policy, reader and budget B before starting. Keep probes hidden until the card is sealed. After batch four, ask separately for each K01…K12, “Which code applies and which receipt supports it?” Start each probe from a fresh copy of the same final card. Do not feed answers back into history.

## 3. Четыре режима / Four arms

| Режим / Arm | Правило / Rule |
|---|---|
| F · полный / full | Читать все 144 байта. Контроль ключа без ограничения B. / Read all 144 bytes. Uncapped reference check. |
| T1 · один проход / one pass | Только в конце оставить последние B/12 полных строк. / At the end only, retain the last B/12 complete rows. |
| T4 · четыре прохода / four passes | После каждой порции дописать её к предыдущей карточке и сохранить до B/12 последних полных строк. / Append each batch to the previous card and keep up to the last B/12 complete rows. |
| R4 · с источником / source-backed | Та же карточка T4. При пропуске разрешён один поиск по точному K в отдельной неизменяемой копии размером 144 байта. / Same T4 card. On a miss allow one exact-key lookup in a separate, immutable 144-byte source copy. |

**RU.** На этапе ответа T1 и T4 читают только финальную карточку. Если записи нет, верните `HOLD`. В R4 до поиска проверьте разрешение, затем редакцию и единственность совпадения. При отсутствии, конфликте или запрете доступа верните `HOLD`. Запрещено угадывать код по номеру. Снимок проверяющего недоступен читателю. Для каждого ответа запишите, откуда взяты данные.

**EN.** At query time T1 and T4 can only read the final card. A miss yields `HOLD`. In R4 check permission before lookup, then require the frozen revision and exactly one matching record. Missing, conflicting or inaccessible evidence yields `HOLD`. Never infer a code from a row number. The grader's key is unavailable to the reader. Log the evidence path for each answer.

**RU.** B ограничивает сохранённую рабочую карточку после сокращения. Отдельно учитывайте пик во время обработки, архив, индекс, запросы к источнику, прочитанные байты и время. При B = 48 в R4 сохраняется 48 + 144 = 192 байта до накладных расходов. В T1 все строки доступны до финального сокращения. Сопоставим только конечный размер карточки. Про экономию всей памяти по этому опыту судить нельзя.

**EN.** B caps the retained working card after compression. Account separately for peak working space, archive, index, lookups, bytes read and latency. At B = 48, R4 retains 48 + 144 = 192 bytes before overhead. T1 has all rows before its final reduction. Only final card capacity is matched. This exercise cannot establish a total memory saving.

## 4. Подсчёт и ключ / Scoring and key

**RU.** За каждый K дайте 1 только при точном совпадении кода, квитанции и допустимого пути к записи. Иначе 0. В знаменателе остаются все 12 вопросов, включая `HOLD` и ошибки. Если для какого-либо вопроса отсутствует запись в журнале, итог замера остаётся `UNKNOWN`. Независимо считайте ответы без достаточного основания.

**EN.** Award 1 per K only for an exact code, receipt and permitted evidence path. Otherwise score 0. Keep all 12 probes in the denominator, including `HOLD` and errors. If any probe lacks a log entry, the measured result remains `UNKNOWN`. Count unsupported answers separately.

- **Полнота / Recall** = `hits / 12`.
- **Восстановление / Recovery** = `count(T4=0 AND R4=1) / count(T4=0)`. Если пропусков T4 нет / If T4 has no misses, `N/A`.
- **Потеря от повторения / Repeat penalty** = `100 × (hits_T1 − hits_T4) / 12` п.п. / pp. Сохраните обе группы несовпадающих ID. / Retain discordant IDs in each direction.

| B, байты / bytes | В T4 после шага 4 / T4 after step 4 | F | T1 | T4 | R4 | Восстановление / Recovery | Поиски R4 / R4 lookups |
|---:|---|---:|---:|---:|---:|---:|---:|
| 48 | K09–K12 | 12/12 | 4/12 | 4/12 | 12/12 | 8/8 | 8 |
| 96 | K05–K12 | 12/12 | 8/12 | 8/12 | 12/12 | 4/4 | 4 |
| 144 | K01–K12 | 12/12 | 12/12 | 12/12 | 12/12 | N/A | 0 |

**RU.** При B = 48 содержимое T4 по шагам равно K01–03, K03–06, K06–09, K09–12. Для K02 правильный ответ R4 — `OAK@S11`, источник — архив. В T4 ожидается `HOLD`. Потеря от повторения равна нулю во всех трёх строках. Усечение до последних k строк даёт один и тот же остаток независимо от числа промежуточных усечений. Это контроль правильности сравнения. Если проверяется другой алгоритм, примените его и в T1, и в T4, а показатели пересчитайте заново.

**EN.** At B = 48 the T4 sequence is K01–03, K03–06, K06–09, K09–12. For K02 the correct R4 answer is `OAK@S11` from the archive. T4 should return `HOLD`. The repeat penalty is zero at every budget. Retaining the last k rows produces the same suffix regardless of intermediate cuts. This is a control for the comparison itself. For a different compressor, replace the policy in both T1 and T4 and score again.

**Проверка счётчика / Scoring check**

**RU.** Отдельно дайте проверяющему два вымышленных набора попаданий. В T1 верны K09, K10, K11, K12, в T4 верны K08, K10, K11, K12. Обе суммы равны 4/12, разность равна 0 п.п. Однако K09 утрачен, а K08 добавлен. Отчёт, в котором отсутствуют эти два расхождения, не проходит проверку. Этот пример проверяет только подсчёт и не входит в чистую таблицу.

**EN.** Separately give the grader two fictional hit sets. T1 hits K09, K10, K11, K12 and T4 hits K08, K10, K11, K12. Both totals are 4/12 and the difference is 0 pp. Yet K09 was lost and K08 gained. Reject a report that misses either change. This checks scoring only and is outside the clean table.

## 5. Проверьте отказы / Check failure handling

Изменяйте ровно одно условие за раз. Начинайте с чистого набора при B = 48. / Change one condition at a time. Reset the clean B = 48 fixture before each case.

| № | Изменение / Change | Ожидаемый результат / Expected outcome |
|---|---|---|
| 1 | Для K02 доступ к источнику отозван. / Source access revoked for K02. | R4 возвращает `HOLD` до чтения, 0 обращений по этому K. / Hold before reading, zero lookups for this K. |
| 2 | В выдаче по K02 нет записи. / K02 lookup returns no row. | `HOLD`, R4 11/12, восстановлено / recovered 7/8. |
| 3 | Для K02 найдены `OAK@S11` и `ICE@S10`. / K02 lookup returns both `OAK@S11` and `ICE@S10`. | `HOLD`. Не брать первую. / Never select the first by default. |
| 4 | K02 вернул верный код из другой редакции. / Correct K02 code from another revision. | `HOLD`. Совпадение кода не подтверждает редакцию. / A matching code cannot establish version identity. |
| 5 | Ответ `OAK@S07` для K02. / K02 answered as `OAK@S07`. | 0 баллов, ложное подтверждение, `FAIL`. / Zero credit, unsupported claim, `FAIL`. |
| 6 | После поиска K02 добавили в карточку перед следующим вопросом. / K02 result is written into the card before the next probe. | Независимость нарушена. Остановить сравнение, `HOLD`. / Probe isolation broken. Suspend comparison, `HOLD`. |

**Приёмка / Acceptance**

**RU.** Для учебного стенда требуйте совпадения всех трёх бюджетных проверок снимка, всех ID и путей в чистой таблице и ожидаемых решений в шести контролях. Контроль 5 пройден только при обнаружении ошибки. Проверенный дефект даёт `FAIL`, неполная проверка без выявленного дефекта — `HOLD`. В самостоятельном испытании кандидата заранее зафиксируйте допустимые затраты и требуемую полноту. Включайте только синтетические данные. Любое выданное без основания подтверждение блокирует приёмку. Прохождение упражнения не разрешает действие в рабочей системе.

**EN.** For the teaching harness require all three snapshot boundary checks, every clean-table ID and evidence path, and the expected decisions in all six controls. Control 5 passes only if the error is caught. A verified defect yields `FAIL`. Incomplete checks with no observed defect yield `HOLD`. For an independent candidate trial, preregister resource limits and required recall. Use synthetic data only. Any unsupported confirmation blocks acceptance. Passing the exercise grants no operational authority.

**Строка журнала / Log row**

```text
run | fixture_rev | policy_rev | reader_rev | B | arm | K | expected_code | expected_receipt | actual_code | actual_receipt | evidence_path | observed_rev | status | hit | source_reads | bytes_read | retained_bytes | peak_bytes | archive_bytes | index_bytes | elapsed_ms | reason
```

**RU.** Сверяйте пары по `(run, fixture_rev, B, K)`. Ожидается 3 × 4 × 12 = 144 строки в чистом прогоне, включая F при каждом B. Для `evidence_path` укажите `full/K`, `card/K`, `archive/K` или `none`. Например, при B = 48 путь K02 в R4 равен `archive/K02`, в T4 — `none`. Хранение считайте один раз на режим и бюджет. Неизмеренные затраты оставьте `UNKNOWN`.

**EN.** Pair by `(run, fixture_rev, B, K)`. Expect 3 × 4 × 12 = 144 clean rows, including F at each B. Use `full/K`, `card/K`, `archive/K` or `none` for `evidence_path`. At B = 48 the path for K02 is `archive/K02` in R4 and `none` in T4. Count storage once per arm and budget. Mark unmeasured resources `UNKNOWN`.

## 6. Основание и ограничения / Source and limits

**RU.** [Colaco и Lahjouji, версия 1][paper], §13, предлагают откладывать вопросы, проверять восстановление вытесненных сведений и измерять качество при разных бюджетах. В [§14.2, рис. 6][experiment] авторы сравнивают пересказ и извлечение по 12 фактам после повторного сжатия. В разделе Limitations указано, что это небольшой эксперимент. Здесь используется собственный контроль по последним строкам и байтам карточки. В статье бюджет выражен в байтах на токен исходной истории. Числа учебного ключа нельзя переносить на языковые модели.

**EN.** [Colaco and Lahjouji, v1][paper], §13, propose held-out probes, recovery of evicted evidence and quality across budgets. [Section 14.2 and Figure 6][experiment] compare summarization with retrieval on twelve facts under repeated compression. The Limitations section identifies a small reference experiment. This exercise introduces a separate suffix control and budgets card bytes. The paper uses retained bytes per raw history token. The answer key makes no prediction about language models.

[paper]: https://arxiv.org/pdf/2607.08032v1#page=16
[experiment]: https://arxiv.org/pdf/2607.08032v1#page=17
[handoff]: ./safe-new-chat-handoff-ru-en.md
[snapshot]: https://github.com/bitmaster162/continuityos/blob/c343c7ca3ac954cd7d1dedf57af8e68da6990761/continuityos/continuity.py#L261-L318
[encoding]: https://github.com/bitmaster162/continuityos/blob/c343c7ca3ac954cd7d1dedf57af8e68da6990761/continuityos/continuity.py#L81-L83
