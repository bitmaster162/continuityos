# Что осталось после объединения памяти? / What survived a memory merge?

ContinuityOS [0.10.4](../../continuityos/_version.py#L3) · [`ba124a40`](https://github.com/bitmaster162/continuityos/tree/ba124a40b206bce25f2d15ee6275911b3414b059) · Учебный пример / Worked example

**RU.** В одной ветке отметили готовность обложки каталога, в другой — указателя. В обоих случаях записали `ready`. Как проверить, что после их объединения можно отдельно прочитать решение по каждой части? Запишите ожидаемые значения до проверки. Для каждого ключа сверяйте и текст, и ссылку на исходную запись.

**EN.** Two branches marked the cover and the index of a catalog `ready`. Can you still look up each decision separately after combining the branches? Record what you expect first. For each key, check both the text and its reference to the source record.

## Пример / Fixture

| Ветка / Branch | namespace | key | text | meta.ref |
|---|---|---|---|---|
| A | catalog | cover | ready | A |
| B | catalog | index | ready | B |

**RU.** У родителя нет записей с этими ключами. Последний общий ID равен 7. В каждой ветке новая строка имеет локальный ID 8. Метки `meta.ref` вымышлены и обозначают по одной записи в каждой ветке. Других новых строк и отметок о замене нет. Каждый вариант начинается заново. A → B означает, что сначала рассматриваем A, затем B. В столбце «Добавлено» указана сумма по двум веткам.

**EN.** The parent starts with neither key. The last shared ID is 7. Each branch adds its own local row 8. The fictional `meta.ref` labels identify one record per branch. There are no other new rows or supersession markers. Start each variant from scratch. A → B means reviewing A first and B second. The Added column sums both branches.

## Проверка / Review

**RU.** В [функции `merge_back`](../../continuityos/fork.py#L49-L68) при `since_id=7` обе строки проходят отбор. Функция ищет дубликаты по `(namespace, text)`. Счётчик растёт после вызова `remember`. В выборке и вызове нет `key`. Функция `remember` использует [значение по умолчанию](../../continuityos/memory.py#L124-L149) `None`. [Хранилище](../../continuityos/store.py#L243-L252) записывает этот ключ отдельно от метаданных.

**EN.** In the [`merge_back` body](../../continuityos/fork.py#L49-L68), both rows qualify at `since_id=7`. The duplicate check uses `(namespace, text)`. The counter increments after `remember` returns. The selection and call omit `key`, which [defaults](../../continuityos/memory.py#L124-L149) to `None`. The [store](../../continuityos/store.py#L243-L252) persists the key separately from metadata.

**RU.** Проверьте два точных запроса — `find("catalog", "cover")` и `find("catalog", "index")`. Сначала посчитайте ответы с верным текстом, затем ответы с верным текстом и `meta.ref`. Если ветки предлагают разные значения для одного ключа, ставьте `CONFLICT` без подсчёта совпадений. В остальных случаях ставьте `MATCH` только при двух полных совпадениях. Иначе ставьте `HOLD`. Для таблицы взята [логика поиска](../../continuityos/memory.py#L171-L181) по [пространству имён и ключу](../../continuityos/store.py#L264-L271).

**EN.** Check `find("catalog", "cover")` and `find("catalog", "index")`. Count correct text first, then correct text with the expected `meta.ref`. If a key has conflicting values, record `CONFLICT` before scoring. Otherwise require two full matches for `MATCH`. Any mismatch yields `HOLD`. The table follows the [lookup](../../continuityos/memory.py#L171-L181) by [namespace and key](../../continuityos/store.py#L264-L271).

| Вариант / Variant | Добавлено / Added | Новые ref / New refs | Верный текст / Correct text | Текст и ref / Both | Итог / Review |
|---|---:|---|---:|---:|---|
| A → B | 1 | A | 0/2 | 0/2 | HOLD |
| B → A | 1 | B | 0/2 | 0/2 | HOLD |
| A → B, B.text = `revise` | 2 | A, B | 0/2 | 0/2 | HOLD |
| То же, у родителя / Same, parent has `cover=draft` | 2 | A, B | 0/2 | 0/2 | HOLD |
| A → B, B.key = `cover`, B.text = `revise` | 2 | A, B | — | — | CONFLICT |

**RU.** В четвёртой строке запрос по `cover` возвращает старое `draft`. Ответ есть, но он устарел. В пятой строке оставьте обе версии для разбора. Порядок обхода не определяет победителя.

**EN.** In row four, the cover lookup still returns the old `draft`. A nonempty answer can be stale. In row five, retain both versions for review. Processing order cannot resolve the conflict.

## Контроль приёмки / Acceptance controls

**RU.** Возьмите два готовых родительских состояния с ключами из исходной таблицы. Если обе записи содержат `ready`, но их [ссылки переставлены](pair-binding-multiplicity.ru-en.md), результат — 2/2 по тексту и 0/2 по тексту со ссылкой (`HOLD`). Правильные ссылки дают 2/2 и 2/2 (`MATCH`). Это подтверждает совпадение с образцом. Подлинность источников проверяется отдельно.

**EN.** Use two prepared parent states with the original keys. Both values are `ready`. [Swapping the references](pair-binding-multiplicity.ru-en.md) scores 2/2 for text and 0/2 for text with the right reference (`HOLD`). Correct references score 2/2 and 2/2 (`MATCH`). This confirms agreement with the fixture. Source authenticity requires a separate check.

**Границы / Limits.** Пять вариантов и два контроля проверены на отдельной модели данных в памяти. Оценки предложены для ручной проверки. Приложение и тесты не запускались. В режиме `CURRENT` [защита](../../continuityos/current_direct_surface_guard.py#L320-L325) должна остановить вызов до записи, как указано в [тесте](../../tests/test_current_library_effect_closure_v1.py#L169-L181).

The five variants and two controls were checked in a separate in-memory data model. The labels are proposed review decisions. No product or test suite was run. In `CURRENT` mode the [guard](../../continuityos/current_effect_boundary.py#L167-L172) is expected to stop the call before any write. See also the [exact lookup](../../tests/test_upsert.py#L19-L29) and [keyless record](../../tests/test_upsert.py#L47-L49) tests.
