# Verifying source bindings and multiplicity / Проверка привязок и кратности

Educational method for reviewing a structured handoff or selected-memory manifest. This is a generic synthetic exercise, not a report of ContinuityOS runtime behavior or an implementation change. Context: [ContinuityOS public README](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/README.md).

## RU

Сохраняйте ожидаемый манифест как набор **точных пар с кратностью**: `(member_key, source_occurrence_id)`. Сверка двух независимых множеств ключей и числа записей не проверяет саму связь между ними.

| Ожидалось | Получено | Результат сверки |
|---|---|---|
| A1, B2 | A1, B2 | PASS при прочих выполненных условиях |
| A1, B2 | A2, B1 | FAIL: перепутано происхождение |
| A1, A1, B2 | A1, B2 | FAIL: потеряна кратность |
| A1, A1, B2 | A1, A1, B2 | MATCH по кратности; отдельно проверить допустимость дублей |

Алгоритм проверки: сначала установите версию исходного манифеста и точную единицу сравнения. Постройте счётчик для каждой пары; сравните ключи и кратность, выпишите лишние и недостающие пары. Если контракт требует уникальности, отдельно отклоните любое повторение пары, даже если повтор одинаков в обоих входах. Не изменяйте исходный манифест ради прохождения проверки.

Если источник или привязка неизвестны, используйте HOLD вместо догадки. Совпадение манифеста не доказывает правильность содержания, актуальность прав доступа, возможность восстановления или разрешение на действие.

## EN

Preserve the expected manifest as a **multiset of exact pairs**: `(member_key, source_occurrence_id)`. Separate sets of member and source IDs, even combined with row counts, do not verify their associations.

| Expected | Observed | Comparison |
|---|---|---|
| A1, B2 | A1, B2 | PASS if remaining conditions are satisfied |
| A1, B2 | A2, B1 | FAIL: provenance is swapped |
| A1, A1, B2 | A1, B2 | FAIL: multiplicity lost |
| A1, A1, B2 | A1, A1, B2 | Multiplicity MATCH; check duplicate policy separately |

Bind the expected manifest to its source revision and comparison unit first. Count each exact pair and report missing or unexpected pairs with multiplicities. If the contract requires uniqueness, reject repeated pairs even when the two multisets match. Do not edit the expected evidence to obtain a pass.

If source identity or binding is unknown, use HOLD rather than guessing. A matching manifest does not establish content correctness, live access permissions, recoverability, or action authority.

## Exercise / Практикум

Given expected `[(A,1),(B,2)]`, enumerate the four arrangements that contain both members and both source IDs exactly once (including input order). Only the two order variants preserving A→1 and B→2 pass the pair test. Separately vary multiplicity and require a stated duplicate policy.

These are illustrative, manually reasoned examples. No production database, importer, model, or runtime test was executed. Implementation and rollout are outside this guide.
