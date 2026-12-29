# Как читать журнал прерванной попытки / Reviewing an interrupted attempt

ContinuityOS [0.10.4](../../continuityos/_version.py#L3) · `ba124a40b206bce25f2d15ee6275911b3414b059` · Разбор без запуска / Read-only review

**RU.** В журнале осталась фаза `ATTEMPT_STARTED`, а повторная проверка вернула `1`. Сколько раз вызывали `subprocess.call`? По этим двум признакам число вызовов определить нельзя. [Код записывает начало попытки](../../continuityos/gate/cli.py#L661-L694) до обращения к `subprocess.call`. При отсутствии финальной квитанции [обработчик останавливается](../../continuityos/gate/cli.py#L620-L628). Не повторяйте действие для диагностики.

**EN.** The ledger shows `ATTEMPT_STARTED` and the last check returned `1`. How many times was `subprocess.call` invoked? Those two fields cannot tell you. The code records the attempt before calling `subprocess.call`. The handler stops when the started attempt has no terminal receipt. Do not repeat the action to diagnose it.

## Два случая и контроль / Two cases and a control

В таблице приведены ожидания из исходного текста тестов. Коды относятся к `_execute_approved`. Счётчик охватывает все вызовы подменённой функции в данном примере. / These are assertions in the test source. Codes belong to `_execute_approved`. Counts cover all calls to the test double in each example.

| Сценарий / Fixture | Фаза / Phase | Коды / Codes | Вызовы / Calls |
|---|---|---|---:|
| [A · Начало записано вручную / Start recorded manually](../../tests/test_gate_hardening.py#L1179-L1202) | `ATTEMPT_STARTED` | 1 | 0 |
| [B · Не удалось записать итог / Terminal write failed](../../tests/test_gate_hardening.py#L1236-L1263) | `ATTEMPT_STARTED` | 4 → 1 | 1 |
| [C · Повтор вернул сохранённый итог / Cached replay](../../tests/test_gate_hardening.py#L1125-L1146) | `TERMINAL` | 0 → 0 | 1 |

**RU.** В B при повторе счётчик остался равен одному. В C два успешных ответа относятся к одному вызову. В [отдельном тесте](../../tests/test_gate_hardening.py#L1053-L1084) обработчик сообщает об ошибке записи кодом `4`, хотя резервная запись содержит `process_exit_code=0`.

**EN.** In B the counter stays at one on retry. In C two successful responses refer to one call. A [separate test](../../tests/test_gate_hardening.py#L1053-L1084) expects handler code `4` for a receipt failure while the fallback record contains `process_exit_code=0`.

## Карточка разбора / Review card

| Шаг | RU | EN |
|---|---|---|
| 1 | В одном проверенном журнале найдите попытку по `preflight_hash`. Если привязку `binding_sha256` к действию подтвердить нельзя, остановитесь. Запишите фазу и наличие `terminal_hash`. | In one verified ledger, locate the attempt by `preflight_hash`. Stop unless `binding_sha256` matches the intended action. Record the phase and whether `terminal_hash` is present. |
| 2 | Если фаза `ATTEMPT_STARTED` и итог отсутствует, ищите в резервном журнале того же источника точную пару `preflight_hash` и `execution_started_hash`. Чужие попытки исключите. | For `ATTEMPT_STARTED` without a terminal receipt, match both `preflight_hash` and `execution_started_hash` in the fallback log from the same source. Exclude other attempts. |
| 3 | Принимайте локальный код только из проверенной записи со статусом `EXECUTED_BUT_RECEIPT_FAILED`. Для целого нуля требуется `execution_completed`, для ненулевого целого — `execution_failed`. Точные копии учтите один раз. При пробеле, конфликте или непроверенном происхождении оставьте `UNKNOWN`. | Accept a local code only from a verified `EXECUTED_BUT_RECEIPT_FAILED` record. Integer zero requires `execution_completed`, a nonzero integer requires `execution_failed`. Collapse identical copies. Keep `UNKNOWN` for missing, conflicting or unverified evidence. |

[Поля / Fields](../../continuityos/gate/ledger.py#L49-L61) · [Фаза / Phase](../../continuityos/gate/ledger.py#L266-L282) · [Привязка / Binding](../../continuityos/gate/ledger.py#L424-L430) · [Резервная запись / Fallback](../../continuityos/gate/cli.py#L349-L369) · [Код процесса / Process code](../../continuityos/gate/cli.py#L724-L737) · [Ответ брокера / Broker response](../../continuityos/gate/broker.py#L628-L644)

**Пример заключения / Example finding** · Ищем пару `P1/S1`. Ей соответствует код 0. Код 7 относится к другому запросу `P2/S2`. / Match `P1/S1` to code 0. Code 7 belongs to a different request, `P2/S2`.

> Локальный код по резервной записи — 0. Основной итог отсутствует. Внешний эффект неизвестен. Повтор приостановлен до независимой сверки с получателем.
>
> Fallback reports local exit 0. The primary terminal receipt is missing. External effect unknown. Hold any retry pending independent reconciliation with the recipient.

**Проверка правила / Rule check.** В памяти проверены 12 синтетических примеров. Два случая дали 0 (рядом с чужой записью и при точном повторе), один дал 7. Девять ответов `UNKNOWN` дали чужая попытка, другой запрос, отсутствие записи, конфликт кодов, пропущенный ключ начала, непроверенный источник, пустой код, неверный статус и логическое значение вместо числа. Автоматических повторов разрешено 0. Это метод разбора. Приложение и его тесты не запускались.

Twelve synthetic examples were checked in memory. Two yielded 0 (an unrelated record alongside a match, then an exact duplicate). One yielded 7. Nine yielded `UNKNOWN` for another attempt, a different request, no record, conflicting codes, missing start key, unverified origin, null code, wrong status or a Boolean code. No case authorized an automatic retry. This is a review method. The application and its tests were not run.
