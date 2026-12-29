# Когда истекает промежуточная запись / When the middle record expires

**RU.** Какой цвет указать для плаката, если временная правка истекла, а следующая ещё действует? Разберите один вымышленный пример по журналу ContinuityOS. Цель — сохранить обе версии при разногласии и объяснить, почему выбрана конкретная запись или почему выбор отложен.

**EN.** Which poster colour should you report when a temporary revision expires while its successor still applies? Use this fictional ContinuityOS example to identify the surviving records and explain when to defer a choice.

## 1. Задание / Exercise

Один ключ `(subject_id, predicate, scope) = (poster, colour, east)`. Все часы относятся к одним суткам UTC. В журнале только три события. Курсор k включает первые k событий. Момент t задаёт, на какое время проверяют сведения. Конец интервала исключён.

One key `(poster, colour, east)` has three events, all on the same UTC day. Cursor k includes the first k events. Time t specifies when the information should apply. End times are exclusive.

| Номер события / Event sequence | ID | Цвет / Colour | Срок / Validity | Заменяет / supersedes_id |
|---:|---|---|---|---|
| 1 | A | Синий / Blue | [09:00, ∞) | — |
| 2 | B | Янтарный / Amber | [10:00, 12:00) | A |
| 3 | C | Зелёный / Green | [11:00, 13:00) | B |

**RU.** Найдите все ID при k = 3 в 11:59, 12:00 и 13:00. Повторите полдень с k = 2. Для каждого ответа укажите, какие записи исключены и почему.

**EN.** Find every surviving ID at k = 3 for 11:59, 12:00 and 13:00. Repeat noon at k = 2. Explain which records you excluded in each case.

## 2. Проверка по исходному коду / Source check

1. Запишите версию источника, ключ, k и явное t. Отберите события до курсора включительно. Оставьте утверждения, для которых `valid_from ≤ t` и либо конец не задан, либо `t < valid_to`.

   Record the source revision, key, k and explicit t. Keep events through the cursor, then claims with `valid_from ≤ t` and either no end or `t < valid_to`.

2. Из оставшихся записей соберите все прямые ссылки `supersedes_id`. Исключите из выборки только ID, на которые они указывают. Сохраните исходную историю. Связь через уже истёкшую запись не переносится автоматически.

   Collect direct `supersedes_id` references from the remaining rows. Remove only the IDs they name from the selection. Preserve the original history. A link through an expired record does not carry forward automatically.

| k | t | Действуют до проверки ссылок / In scope before links | После проверки / Survive | Объяснение / Reason |
|---:|---|---|---|---|
| 3 | 11:59 | A, B, C | C | B скрывает A, C скрывает B / B hides A and C hides B |
| 3 | 12:00 | A, C | A, C | B истекла, C ссылается только на B / B expired and C names only B |
| 3 | 13:00 | A | A | Обе временные записи истекли / Both temporary rows expired |
| 2 | 12:00 | A | A | C за курсором, B истекла / C is beyond the cursor and B expired |

## 3. Решение проверяющего / Reviewer decision

**RU.** Если нужен один ответ, сохраните вместе ключ, k, t, все оставшиеся ID, значения и ссылки на доказательства. Пустая выборка означает нехватку сведений. Одна запись даёт кандидата для проверки. Если значения различаются, приостановите выбор и уточните, должна ли C заменять также A после истечения B. Если значения совпали, сохраните оба ID для проверки происхождения.

**EN.** When a single answer is required, keep the key, k, t, all surviving IDs, values and evidence references together. An empty set means insufficient evidence. One record gives a candidate for review. If values differ, defer the choice and ask whether C should also replace A after B expires. If values agree, preserve both IDs for a provenance check.

> **Пример / Example** · `poster · colour · east | k=3 | t=12:00 UTC | A=blue, C=green | HOLD`
>
> **RU.** В полдень одновременно видны синий и зелёный. Нужна проверенная инструкция о том, какой цвет действует начиная с полудня.
>
> **EN.** Both blue and green are visible at noon. Obtain a verified instruction specifying which colour applies from noon onward.

`HOLD` здесь обозначает решение читателя. Проекция работает в режиме `SHADOW_ONLY` и не разрешает изменение состояния.

`HOLD` is the reader’s decision. The projection runs in `SHADOW_ONLY` mode and grants no authority to change state.

## 4. Воспроизводимая проверка / Reproducible check

**RU.** Независимый расчёт в памяти на вымышленных строках. Для A, B и C сохраните начала и ссылки из таблицы. Для каждой записи переберите время окончания с шагом в час, начиная со следующего часа после её начала и до 13:00 включительно. Добавьте вариант без окончания. Возьмите k от 0 до 3. Для каждого часа с 09:00 по 14:00 проверьте сам час и минуту перед ним.

**EN.** Independent in-memory calculation on fictional rows. Fix the starts and links above. For each row, try every whole-hour end after its start through 13:00 inclusive, plus an open end. Use k from 0 through 3. For every hour from 09:00 through 14:00, check that hour and the preceding minute.

**Контроль по активным ID / Answer key by active IDs** · ∅ → ∅ · A → A · B → B · C → C · AB → B · AC → AC · BC → C · ABC → C

Расхождение засчитывается, если набор оставшихся ID отличается от ключа. В 12:00 при k = 3 выбор последней записи теряет A. В 13:00 при k = 3 преждевременное исключение предшественников оставляет пустой ответ вместо A.

Count a mismatch when the surviving ID set differs from the key. At noon with k = 3, picking the latest record loses A. At 13:00 with k = 3, removing predecessors too early returns an empty result instead of A.

| Правило / Rule | Расхождений из 2 880 / Mismatches out of 2,880 |
|---|---:|
| Прямые ссылки после отбора / Direct links after filtering | 0 |
| Оставить последнюю действующую запись / Keep only the latest active record | 43 |
| Скрыть предшественников до отбора по времени / Hide predecessors before filtering by validity | 548 |

**RU.** Из 5 × 4 × 3 × 4 × 12 сочетаний в 1 428 не осталось записей, в 1 409 осталась одна, в 43 — две. Для последней группы k = 3, A и C действуют, B уже истекла. Независимый подсчёт таких случаев даёт 2 × 9 + 2 × 8 + 3 × 3 = 43. Во всех шести перестановках входных строк с неизменными номерами событий прямой расчёт совпал с ключом, 17 280 из 17 280. Перестановки проверяют устойчивость к порядку строк.

**EN.** Of 5 × 4 × 3 × 4 × 12 combinations, 1,428 left no records, 1,409 left one and 43 left two. The last group requires k = 3, active A and C and an expired B. Counting those cases independently gives 2 × 9 + 2 × 8 + 3 × 3 = 43. Across six row permutations with event sequence numbers held fixed, the direct calculation matched the key in 17,280 of 17,280 checks. The permutations test row-order invariance.

| Срезы UTC / UTC checks | Вариантов конца A, B, C для конфликта / End choices for A, B, C yielding conflict | Случаев / Cases |
|---|---|---:|
| 11:00, 11:59 | 3 × 1 × 3 | 18 |
| 12:00, 12:59 | 2 × 2 × 2 | 16 |
| 13:00, 13:59, 14:00 | 1 × 3 × 1 | 9 |

**Границы / Scope.** Проверена учебная модель правил. Опыт проведён без запуска Python-кода продукта и SQLite, без рабочих данных. Частота конфликтов в реальных данных неизвестна.

The check exercised a teaching model of the rules. It did not run the product’s Python or SQLite or use live data. The real conflict rate is unknown.

## Исходники ContinuityOS / ContinuityOS sources

- [Ключ и прямая ссылка / Key and direct predecessor](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/operational_memory.py#L636-L646)
- [Курсор, срок и порядок отбора / Cursor, validity and selection order](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/operational_memory.py#L969-L1025)
- [Границы проекции / Projection limits](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/operational_memory.py#L1079-L1098)
- [Существующие примеры с двумя записями / Existing two-record examples](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/tests/test_operational_memory_v1.py#L326-L358)
