# Что доказывает запись? / What does a record prove?

**RU** · У вымышленной записи `sample-17` появилась ревизия с `deleted=true`. На более раннюю дату исходная запись по-прежнему видна. Так работает логическая пометка удаления (tombstone). Физическое удаление требует отдельных подтверждений от хранилищ, включая резервные копии в пределах заявленного объёма.

**EN** · Fictional record `sample-17` gains a revision with `deleted=true`. An earlier snapshot still shows the original. That is how a logical tombstone works. Physical erasure needs separate evidence from each store, including backups in scope.

## От схемы до доставки / From schema to delivery

| RU | EN |
| --- | --- |
| **Схема** допускает `{}` внутри `records` и проверяет формат хешей по шаблону `^[0-9a-f]{64}$`. Полнота записей, соответствие `record_count`, пересчёт хешей, права и доставка требуют отдельных проверок. | **Schema validation** allows `{}` inside `records` and checks hash strings against `^[0-9a-f]{64}$`. Completeness, count agreement, hash recomputation, permissions and delivery need separate checks. |
| **Правомерный экспорт** требует основания, допустимой цели, полномочий, учёта прав источника и разрешённого получателя. Список `authorized_scopes` сам по себе прав не даёт. | **Lawful export** requires a valid basis, permitted purpose, verified authority, source permissions and an authorized recipient. Supplying `authorized_scopes` grants no rights. |
| **Доставка.** Модуль копирует только имеющиеся поля происхождения. Источник, ревизию, цепочку хранения и получение проверяют отдельно. `receipt_hash` вычисляется до передачи. | **Delivery.** The module copies available provenance fields. Source, revision, chain of custody and recipient acknowledgment need independent evidence. It computes `receipt_hash` before delivery. |

[Схема / Schema](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/docs/schemas/company_twin_lifecycle_p2e_r4.schema.json#L105-L139) · [Сборка пакета / Bundle construction](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/company_twin_lifecycle.py#L262-L323) · [Политика / Policy](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/docs/COMPANY_TWIN_P2C.md#L33-L70)

## 12 требований к контракту / 12 contract requirements

[Задача / Issue #141](https://github.com/bitmaster162/continuityos/issues/141) · [Контракт / Contract](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/docs/COMPANY_TWIN_P2E_R4.md#L5-L67)

| # | RU | EN |
| --- | --- | --- |
| 1 | Нужна точная пара `tenant_id` и `record_id`. Название, сходство или выбор модели недостаточны. | Require one exact tenant and record ID pair. Reject title, similarity and model selection. |
| 2 | Только логическая пометка новой ревизией. Физическое удаление исключено. | Add a logical tombstone revision only. No physical deletion. |
| 3 | Класс и дата окончания хранения определяются политикой арендатора. Допустимо бессрочное хранение. | Derive the retention class and expiry timestamp from tenant policy, or retain indefinitely. |
| 4 | Предписание о сохранении или явный запрет блокирует очистку. | A legal or explicit hold blocks purge eligibility. |
| 5 | Активная ссылка или использование записи как доказательства блокирует очистку. | An active reference or evidence dependency also blocks eligibility. |
| 6 | `eligible=true` носит рекомендательный характер. Исполнителя очистки нет. | `eligible=true` is advisory. There is no purge executor. |
| 7 | Экспорт ограничен арендатором и разрешённой областью. Сохраняются происхождение, класс достоверности, пометки по запросу и воспроизводимые хеши манифеста и квитанции. | Limit exports to the authorized tenant and scopes. Preserve provenance, truth class, requested tombstones and deterministic manifest and receipt hashes. |
| 8 | При несовпадении арендатора или области доступа запись исключается. Полномочия не расширяются. | Exclude tenant or scope mismatches. Export cannot elevate authority. |
| 9 | Агент ограничен `READ/PROPOSE`. Он не может сам разрешить экспорт, удалить запись, изменить срок, снять запрет или выполнить очистку. | Agents stay within `READ/PROPOSE`. They cannot self-authorize export, delete, override retention, release holds or purge. |
| 10 | Воспроизведение истории сохраняет состояния до и после пометки. | Preserve historical replay before and after the tombstone. |
| 11 | Модуль и тесты работают в памяти без сетевых вызовов и внешних клиентов. | Keep the module and tests in memory, without live clients or network calls. |
| 12 | До рассмотрения слияния должны пройти проверки исходников, изолированного wheel, полная регрессия в режиме editable, P0 и CodeQL. | Require source, wheel-only, full editable regression, P0 and CodeQL checks before merge consideration. |

## Как читать результаты / Reading the results

| Этап / Stage | GitHub Actions | Check runs |
| --- | --- | --- |
| [Кандидат / Candidate `d74f2036`](https://github.com/bitmaster162/continuityos/commit/d74f2036a9738fc84770f0d4c6799add4e2a7dbc) | 3/3 · [Review](https://github.com/bitmaster162/continuityos/actions/runs/32770240561) · [P0](https://github.com/bitmaster162/continuityos/actions/runs/32770240509) · [CodeQL](https://github.com/bitmaster162/continuityos/actions/runs/32770240524) | 5/5 |
| [После слияния / After merge `97b05ba3`](https://github.com/bitmaster162/continuityos/commit/97b05ba317c4d3c5f576359ba083afbcb2b9f598) | 2/2 · [Review](https://github.com/bitmaster162/continuityos/actions/runs/32771887122) · [CodeQL](https://github.com/bitmaster162/continuityos/actions/runs/32771887116) | 3/3 |

**RU** · GitHub подтвердил 5/5 запусков workflow и 8/8 проверок (check runs). Это разные единицы учёта. Автор [PR #142] сообщил, что локально прошли [19/19 случаев][original]. Независимого подтверждения нет. При сверке GitHub вернул HTTP 410 для журналов четырёх заданий Review. [В версии `ba124a40`][later] уже 23 случая, включая четыре новых. Прежний результат к ним не относится.

**EN** · GitHub recorded 5/5 successful workflow runs and 8/8 successful check runs. These counts use different units. The [PR #142] author reported [19/19 local cases][original] passing. That claim remains unverified. GitHub returned HTTP 410 for all four Review job logs at review time. [Version `ba124a40`][later] contains 23 cases, including four additions. The earlier result does not cover them.

**Runtime — UNKNOWN / HOLD.** Автоматического разрешения на выпуск, передачу или удаление нет. / No automatic release, transfer or deletion is authorized.

[PR #142]: https://github.com/bitmaster162/continuityos/pull/142
[original]: https://github.com/bitmaster162/continuityos/blob/d74f2036a9738fc84770f0d4c6799add4e2a7dbc/tests/test_company_twin_lifecycle.py#L76-L318
[later]: https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/tests/test_company_twin_lifecycle.py#L321-L334
