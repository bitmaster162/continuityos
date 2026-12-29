# Что подтверждает успешная симуляция? / What does a successful simulation prove?

**RU.** В отчёте видны успех и один вызов API. Можно ли утверждать, что задачу выполнил внешний движок? Проверьте путь вызова и независимую квитанцию. За 15 минут составьте одну проверяемую фразу о демонстрации. Доступ к сервису и запуск программы не нужны.

**EN.** A report shows success and one API call. Can you claim that an external engine completed the task? Check the call path and independent receipt. In 15 minutes, write one verifiable sentence about the demo. This exercise requires no service access or program execution.

## 1. Прочитайте путь вызова / Trace the call

Статическая проверка / Static review · ContinuityOS [ba124a40](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/README.md#L418)

| Вопрос / Question | Что видно в исходниках / Source evidence |
|---|---|
| Какой движок выбран? / Which engine is selected? | [Цикл / Loop](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/sim/loop.py#L20-L37) импортирует и вызывает `run_simulation` из `pandora_mock`. / The loop imports and calls `run_simulation` from `pandora_mock`. |
| Что меняет флаг `--mock`? / What does `--mock` change? | [Параметр / Flag](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/sim/loop.py#L165-L172) передаёт `allow_stub` в [выбор хранилища / memory selection](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/sim/loop.py#L56-L60). [Фабрика / Factory](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/sim/memory_plane.py#L192-L198) выбирает память процесса или постоянное хранилище. / The flag passes `allow_stub` to the memory factory, which selects an ephemeral or durable store. |
| Откуда взялась единица? / Where does the count of one come from? | [Локальная имитация / Local mock](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/sim/pandora_mock.py#L59-L74) сама присваивает `api_calls_used=1`. / The mock sets `api_calls_used=1` itself. |
| Что означает `verified_success`? / What does `verified_success` mean? | [Цикл / Loop](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/sim/loop.py#L126-L142) выставляет этот статус после внутренней проверки. В [тесте / test](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/tests/test_sim.py#L74-L78) функцию подменяют и ожидают тот же статус. / The loop sets this status after internal verification. The test substitutes a function and expects the same status. |

**Контрольный вопрос.** Если убрать `--mock`, куда пойдёт вызов? В этой редакции импорт движка остаётся прежним. При успешном открытии постоянного хранилища результаты локальной имитации могут сохраняться. [Описание модуля](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/sim/README.md#L50-L60) отдельно указывает границы проверки.

**Check.** If you omit `--mock`, where does the call go? The engine import stays the same in this revision. If the durable store opens, it can retain local simulation results. The [module notes](https://github.com/bitmaster162/continuityos/blob/ba124a40b206bce25f2d15ee6275911b3414b059/continuityos/sim/README.md#L50-L60) describe the verification limits.

## 2. Проверьте шесть попыток / Review six attempts

**RU.** Вымышленная задача для проверки метода. Для каждой попытки проверьте утверждение «Сборка v1 продукта Demo завершила задание S на внешнем движке E». Все шесть клиентских карточек показывают успех и счётчик 1. Идентификатор попытки меняется при каждом повторе. Серверные записи считаются независимо проверенными. Одна попытка допускает один окончательный исход.

**EN.** Fictional exercise. For each attempt, assess the claim “Build v1 of Demo completed task S on external engine E.” All six client cards display success and a count of 1. Each retry gets its own attempt ID. Assume server records have been independently verified. Each attempt has one final outcome.

| Попытка / Attempt | Проверенный путь клиента / Verified client path |
|---|---|
| T1 | Внешний / External |
| T2 | Локальная имитация / Local mock |
| T3 | Внешний / External |
| T4 | Внешний / External |
| T5 | Неизвестен / Unknown |
| T6 | Внешний / External |

| Продукт / Product | Сборка / Build | Движок / Engine | Задание / Task | Попытка / Attempt | Итог / Outcome |
|---|---|---|---|---|---|
| Demo | v1 | E | S | T1 | OK |
| Demo | v1 | E | S | T4 | FAILED |
| Demo | v1 | E | S | T5 | OK |
| Demo | v1 | E | S | T6 | OK |
| Demo | v1 | E | S | T6 | FAILED |
| Demo | v2 | E | S | T3 | OK |
| Demo | v1 | F | S | T3 | OK |
| Demo | v1 | E | Z | T3 | OK |

### Правило проверки / Review rule

**RU.** Сопоставьте все пять полей до столбца «Итог» в одной и той же записи. Надпись об успехе на клиенте описывает местный результат. Она не участвует в проверке серверного итога. Успех другой сборки, задачи или попытки оставьте за пределами проверки. Точное повторение квитанции учитывайте один раз. Если свидетельства противоречат друг другу, сначала отметьте U и сохраните оба.

**EN.** Match all five fields before the outcome column in the same record. A client success label describes the local result. Exclude it from the server outcome check. Exclude successes for a different build, task or attempt. Count an identical receipt once. If evidence conflicts, record U first and retain both records.

| Ответ / Decision | Когда выбрать / When to choose it |
|---|---|
| Y | Внешний путь подтверждён, совпала квитанция OK. / The external path is verified and the matching receipt says OK. |
| N | Подтверждён локальный путь либо внешний путь с точным FAILED. / The path is confirmed local, or the verified external path has a matching FAILED receipt. |
| U | Путь неизвестен, для внешнего пути нет точного итога или данные конфликтуют. / The path is unknown, an external path lacks a matching outcome, or the evidence conflicts. |

**Ваш ответ / Your answer** · `T1 ___` · `T2 ___` · `T3 ___` · `T4 ___` · `T5 ___` · `T6 ___`

**RU.** До раскрытия ключа составьте фразу для отчёта. Заявляйте о внешнем выполнении только при Y. При N назовите опровергающий факт, при U укажите пробел или противоречие.

**EN.** Write a sentence for the report before opening the key. Claim external completion only for Y. For N, cite the contrary evidence. For U, identify the gap or conflict.

<details>
<summary>Ключ и проверка / Answer key and checks</summary>

| ID | Итог / Decision | Основание / Evidence |
|---|---|---|
| T1 | Y | Подтверждены обе стороны. / Both sides agree. |
| T2 | N | Вызов остался локальным. / The call stayed local. |
| T3 | U | Три квитанции, ни одного полного совпадения. / Three receipts, zero complete matches. |
| T4 | N | Сервер зафиксировал неудачу этой попытки. / The server recorded failure for this attempt. |
| T5 | U | Нет независимого подтверждения пути клиента. / Client routing remains unverified. |
| T6 | U | Два несовместимых итога одной попытки. / Two incompatible outcomes for one attempt. |

**Образец.** Из шести попыток внешнее завершение подтверждено для T1, опровергнуто для T2 и T4, а для T3, T5 и T6 остаётся неопределённым. По этим данным нельзя оценить надёжность рабочего сервиса.

**Example.** Of six attempts, external completion is supported for T1, contradicted for T2 and unresolved for T3, T5 and T6. These data cannot estimate service reliability.

**Самопроверка.** Для T3 исправьте только сборку v2 на v1 в шестой серверной строке. Теперь T3 даёт Y. Верните исходные данные и поменяйте местами две строки T6. Конфликт сохранится.

**Check your reasoning.** For T3, change only v2 to v1 in the sixth server row. T3 now yields Y. Restore the original data and swap the two T6 rows. The conflict remains.

</details>

## 3. Применение / Reuse

**RU.** Для новой демонстрации сначала установите владельца проекта и точную редакцию. Одного совпадения названия недостаточно. Сохраните проверенные ссылки на путь вызова и серверный итог вместе с ключом попытки. Если известна только конфигурация, описывайте выбор движка в коде. Фактическое завершение оставьте открытым до получения подтверждений.

**EN.** For another demo, establish the project owner and exact revision first. A matching name alone is insufficient. Keep verified references for the call path and server outcome alongside the attempt key. If only the configuration is available, describe the engine selected in code. Leave actual completion open until the evidence arrives.

**Проверка методики / Method check.** В расчёте на вымышленных данных перебраны все 8! = 40 320 порядков серверных строк. Каждый порядок проверили дважды, с меткой временного и с меткой постоянного хранилища. Ответы для шести попыток совпали с заранее заданным ключом во всех 483 840 проверках. Правило «успех и счётчик 1» дало бы шесть Y, из них пять без достаточных оснований. Это шесть учебных попыток. Программа и внешний сервис не запускались.

An in-memory calculation covered all 8! = 40,320 server row orders with both storage labels, ephemeral and durable. All 483,840 decisions for the six attempts matched the predefined key. A “success and count of 1” rule would issue six Y decisions, five without sufficient support. There are six teaching cases. Neither the application nor the external service was run.
