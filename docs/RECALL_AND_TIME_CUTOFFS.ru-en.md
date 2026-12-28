# Как читать Recall@1 и учитывать время / Reading Recall@1 and respecting time cutoffs

**RU** Сначала определите, какую запись должен найти поиск и могла ли система знать о ней на выбранную дату. Только потом считайте попадания.

**EN** First decide which record the search should find and whether the system could have known it at the cutoff. Then count hits.

## Что измеряли / What was measured

**RU** В синтетической проверке 12 июля 2026 года с HashingEmbedder нужная запись была первой в **29/30** запросов по ключевым словам (96,7 %) и **9/30** перефразированных запросов (30,0 %). В корпусе 170 записей, но для каждой из 30 целей заданы два варианта запроса. Числа попаданий восстановлены из округлённых процентов. Дата указана в описании запуска.

**EN** In the 12 July 2026 synthetic HashingEmbedder run, the target ranked first for **29/30** keyword queries (96.7%) and **9/30** paraphrases (30.0%). The corpus held 170 records. Each of 30 targets had two query variants. Hit counts follow from the rounded percentages. The run notes supply the date.

**RU** 26 декабря 2026 года шаг проверки HashingEmbedder успешно завершился в CI на Ubuntu и Windows. Шаг вывел хеши результата и манифеста. В его сводке нет чисел Recall@1. Июльские значения нельзя переносить на декабрь. Для вывода о преимуществе FastEmbed нужны парные результаты на тех же запросах с одинаковой оценкой и проверенной версией модели.

**EN** On 26 December 2026 the sealed HashingEmbedder step succeeded on Ubuntu and Windows. The summaries report result and manifest digests and omit Recall@1 scores. Do not carry the July scores forward. A FastEmbed improvement claim needs paired results on the same queries with identical scoring and verified model identity.

- [Июль / July](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/BENCHMARKS.md#L11-L31) · [JSON](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/bench/bench_results.json#L1-L23) · [Подсчёт / Scoring](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/bench/recall_bench.py#L159-L194)
- [Декабрь / December](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/.github/workflows/ci.yml#L78-L88) · [Ubuntu](https://github.com/bitmaster162/continuityos/actions/runs/51893330521/job/160439625318#step:10:1) · [Windows](https://github.com/bitmaster162/continuityos/actions/runs/51893330521/job/160439625004#step:10:1) · [Вывод / Summary](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/bench/recall_sealed.py#L217-L227) · [Модель / Model](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/bench/README.md#L48-L66)

## Когда это было известно? / When was it known?

**RU** Вымышленное правило «Вход через ворота B» действует с 1 мая (`valid_from`). Его импортировали 4 мая (`created_at`). При запросе за 2 мая запись может пройти фильтр `as_of`, хотя тогда в базе её ещё не было. При явном `valid_from` фильтр проверяет интервал действия без отдельной проверки `created_at <= T`. Если начало не задано, берётся `created_at`.

**EN** A fictional rule, “Use gate B”, took effect on 1 May (`valid_from`) and was imported on 4 May (`created_at`). It can pass the `as_of` filter for 2 May even though the database lacked it then. With an explicit `valid_from`, the filter checks validity without a separate `created_at <= T` condition. A missing start defaults to `created_at`.

**RU** Для проверки знаний на момент T восстановите доступные тогда версии до ранжирования. Используйте снимок на T или журнал изменений с временем записи. Поздние исправления тоже исключите. Если историю восстановить нельзя, укажите `UNKNOWN`.

**EN** To evaluate knowledge at T, reconstruct the versions available then before ranking. Use a snapshot at T or a change log with recording times. Exclude later corrections too. If that history cannot be reconstructed, report `UNKNOWN`.

[Импорт / Import](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/adapters.py#L607-L615) · [Запись / Insertion](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/store.py#L234-L252) · [Интервал / Validity](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/memory.py#L74-L94) · [Исправления / Revisions](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/memory.py#L149-L156)

## Шесть учебных проверок / Six practice checks · NOT_RUN

Выходы ниже ожидаемые. Во временных примерах все даты относятся к одному году и часовому поясу. / These are expected outcomes. All example dates use one year and time zone.

| # | Условие / Input | Ожидание / Expected |
|---|---|---|
| 1 | Цель на втором месте / Target ranks second | Промах @1, попадание @3 / Miss @1, hit @3 |
| 2 | Цель доступна, ответ `[]` / Eligible target, result `[]` | Промах, запрос остаётся в знаменателе / Miss, keep the query in the denominator |
| 3 | Два успешных шага только с HashingEmbedder / Two successful hashing-only steps | Выигрыш FastEmbed неизвестен / FastEmbed gain unknown |
| 4 | Ворота B, срез 2 мая / Gate B, cutoff 2 May | Правило действует, запись ещё недоступна / Rule valid, record unavailable |
| 5 | Единственная запись действует с 1 мая, запрос за 30 апреля / Only record valid from 1 May, query for 30 April | Ожидается `[]`. Отрицательный контроль оценивайте отдельно от Recall@1 / Expect `[]`. Score this negative control separately from Recall@1 |
| 6 | Единственная запись, T = `valid_to` / Only record, T = `valid_to` | Ожидается `[]`. Верхняя граница исключена / Expect `[]`. The end is exclusive |
