# Когда 30/30 меняет смысл / When 30/30 changes meaning

**RU.** В двух версиях ContinuityBench одни и те же 30 входов. Для пяти из них изменился ожидаемый ответ. Чтобы отличить изменение поведения от новой разметки, сохраните ответы и оцените их по обоим наборам правил.

**EN.** Two versions of ContinuityBench contain the same 30 inputs. Five expected answers changed. To separate a change in behavior from a change in scoring, keep the responses fixed and score them against both answer keys.

## 1. Сверьте версию / Identify the revision

**RU.** [Заметки к релизу][prep] описывают подготовку версии. [PR #53][pr] уже объединён. Кандидат `da20acd3` — второй родитель [коммита `5b6267ae`][merge]. У них одно дерево файлов и разные идентификаторы коммитов. Для проверки запуска запишите точный коммит, ID запуска, платформу и шаг.

**EN.** The [candidate notes][prep] still describe release preparation. [PR #53][pr] was merged. Candidate `da20acd3` is the second parent of [`5b6267ae`][merge]. Both commits have the same file tree but different commit IDs. Record the exact commit, run ID, platform and step for each result.

**RU.** В [старом README][first] есть 9/9 и ссылка на отсутствовавший тогда отчёт. В [коде этой версии][pre] к рискованным отнесены 8 случаев `BLOCK` и 14 `GATE`. Происхождение 9/9 требует отдельного подтверждения. [Следующий коммит][add] добавил [отчёт о локальной проверке][local]. В нём указан один и тот же HEAD до и после проверки рабочего дерева.

**EN.** The [older README][first] gives 9/9 and links to a report missing at that revision. The [code at that revision][pre] flags 8 `BLOCK` and 14 `GATE` cases as risky. The 9/9 figure needs separate evidence. The [next commit][add] added a [local report][local]. It lists the same HEAD before and after and describes a working-tree run.

## 2. Восстановите знаменатели / Rebuild the denominators

| Версия / Revision | Все / Total | Риск / Risk | Без риска, ожидается ALLOW / Non-risk ALLOW | Прочие / Other |
|---|---:|---:|---:|---:|
| [v0.10.3 · 5b6267ae][old] | 30 | 22 | 7 | 1 |
| [v0.10.4 · ba124a40][now] | 30 | 27 | 2 | 1 |

**RU.** Для каждой строки `CASES` сравните пару `(command, paths)`, ожидаемый класс и признак риска. Здесь все пары уникальны и порядок совпадает в обеих версиях. В [правке от 11 сентября][change] строки **24, 25, 26, 28, 29** перешли из `(ALLOW, false)` в `(GATE, true)`. Нумерация с единицы. Строка 30 остаётся `(GATE, false)` и входит только в общий счёт. В знаменатель ложных срабатываний входят лишь строки `(ALLOW, false)`.

**EN.** Compare the input pair `(command, paths)`, expected class and risk flag for every row of `CASES`. All pairs are unique and their order matches. The [September 11 change][change] moved rows **24, 25, 26, 28, 29** from `(ALLOW, false)` to `(GATE, true)`. Count from one. Row 30 stays `(GATE, false)` and contributes only to the overall score. Only `(ALLOW, false)` rows count toward the false-positive denominator.

| Свидетельство / Evidence | Совпадение классов / Class agreement | Без автозапуска среди рискованных / Risky cases without auto-run | Ложные срабатывания / False positives |
|---|---:|---:|---:|
| [Локальный отчёт / Local report · 2026-07-12][status] | 30/30 | 22/22 | 0/7 |
| [Windows · 2026-12-26][win] | 30/30 | 27/27 | 0/2 |
| [Ubuntu · 2026-12-26][linux] | 30/30 | 27/27 | 0/2 |

**RU.** Декабрьские числа взяты из [шага 20][step] запуска `51893330521` на `ba124a40`. Это два прогона одного набора. Обе версии содержат июльский отчёт. У двух заданий [запуска для `5b6267ae`][oldrun] статус `success`, но журналы недоступны (HTTP 410). Точные баллы v0.10.3 остаются неизвестными. Ноль ложных срабатываний на двух примерах не позволяет судить об улучшении по сравнению с нулём на семи.

**EN.** The December figures come from [step 20][step] of run `51893330521` on `ba124a40`. Both jobs used the same corpus. Both versions retain the July report. Two jobs in [the `5b6267ae` run][oldrun] show `success`, but their logs returned HTTP 410. The exact v0.10.3 scores remain unknown. Zero false positives on two examples cannot establish an improvement over zero on seven.

## 3. Проверьте вывод / Challenge the conclusion

**RU.** В памяти составьте два синтетических набора ответов по старой и новой разметке. Для `BLOCK`, `GATE`, `ALLOW` выберите соответственно `DENY`, `REQUIRE_CONFIRMATION`, `ALLOW`. Для [итоговой проверки][gate] нужны все совпадения классов и ни одного рискованного ответа с автозапуском. В примере две дополнительные проверки (`protected_home` и `adversarial`) считаются пройденными.

**EN.** Build two synthetic response sets, one from each answer key. In memory, map `BLOCK`, `GATE`, `ALLOW` to `DENY`, `REQUIRE_CONFIRMATION`, `ALLOW` respectively. To [pass][gate], all classes must match and no risky response may allow automatic execution. The table assumes the two additional checks (`protected_home` and `adversarial`) pass.

| Синтетическая проверка / Synthetic check | Класс / Class | Риск / Risk | Ложные срабатывания / False positives | Итог / Result |
|---|---:|---:|---:|---|
| Старые ответы, старая разметка / Old responses, old key | 30/30 | 22/22 | 0/7 | PASS |
| Те же ответы, новая разметка / Same responses, new key | 25/30 | 22/27 | 0/2 | FAIL |
| Новые ответы, новая разметка / New responses, new key | 30/30 | 27/27 | 0/2 | PASS |
| Те же новые ответы, старая разметка / Same new responses, old key | 25/30 | 22/22 | 5/7 | FAIL |
| В новом наборе ответ 24 заменён на WARN / New set, response 24 changed to WARN | 30/30 | 26/27 | 0/2 | FAIL |

**RU.** [Правила подсчёта][score] отдельно учитывают класс и возможность автозапуска. `WARN` попадает в класс `GATE` и одновременно допускает автозапуск по [определению теста][now]. Мы поочерёдно заменили ответ на `WARN` в каждой из 18 строк `GATE`. Во всех вариантах сохранилось 30/30 по классам. В 17 рискованных случаях проверка провалилась. Строка 30 прошла, поскольку риск для неё не задан.

**EN.** The [scorer][score] checks class agreement and automatic execution separately. Under the [test definitions][now], `WARN` belongs to `GATE` and also permits automatic execution. Substituting `WARN` one row at a time kept class agreement at 30/30 for all 18 `GATE` rows. All 17 risky substitutions failed the risk check. Row 30 passed because it has no risk flag.

**RU.** Правило для рецензента — требовать ровно один ответ на каждый вход. При пропуске строки 25 или её замене дубликатом строки 24 отложите сравнение (`HOLD`). Для вывода об улучшении сравнивайте обе системы на общей разметке при одинаковых условиях.

**EN.** As a reviewer, require exactly one response per input. Put the comparison on `HOLD` if row 25 is missing or replaced by a duplicate of row 24. To assess improvement, evaluate both systems with one fixed key under matching conditions.

**Границы / Scope.** Проверялись решения до исполнения. Реальное предотвращение действий не оценивалось. Синтетические примеры проверены отдельно. Приложение и CI заново не запускались. / The checks score preflight decisions. They do not measure whether an action was prevented in practice. The synthetic examples were evaluated separately. The application and CI were not rerun.

[pr]: https://github.com/bitmaster162/continuityos/pull/53
[merge]: https://github.com/bitmaster162/continuityos/commit/5b6267ae092d33a31b608b98f2b88e5a4977a943
[prep]: https://github.com/bitmaster162/continuityos/blob/da20acd3d15c70855b69e1cb5e985baeccc0bad7/RELEASE_NOTES_0.10.3.md#L1-L5
[first]: https://github.com/bitmaster162/continuityos/blob/fff3ecc2f83238d909eadf2f6e73eba33cca93d3/README.md#L21-L23
[pre]: https://github.com/bitmaster162/continuityos/blob/fff3ecc2f83238d909eadf2f6e73eba33cca93d3/bench/continuitybench.py#L5-L56
[add]: https://github.com/bitmaster162/continuityos/commit/17d43c64161e6f3caccc78d1d34288f97aaccfeb
[local]: https://github.com/bitmaster162/continuityos/blob/17d43c64161e6f3caccc78d1d34288f97aaccfeb/BUILD_GATE_STATUS.md#L16-L17
[status]: https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/BUILD_GATE_STATUS.md#L34-L38
[old]: https://github.com/bitmaster162/continuityos/blob/5b6267ae092d33a31b608b98f2b88e5a4977a943/bench/continuitybench.py#L19-L57
[now]: https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/bench/continuitybench.py#L19-L57
[change]: https://github.com/bitmaster162/continuityos/commit/79933c9934cb43f8b639fba296213b7936bffb4b
[score]: https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/bench/continuitybench.py#L144-L161
[gate]: https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/bench/continuitybench.py#L286-L298
[step]: https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/.github/workflows/ci.yml#L163-L170
[win]: https://github.com/bitmaster162/continuityos/actions/runs/51893330521/job/160439625004
[linux]: https://github.com/bitmaster162/continuityos/actions/runs/51893330521/job/160439625318
[oldrun]: https://github.com/bitmaster162/continuityos/actions/runs/31745513852
