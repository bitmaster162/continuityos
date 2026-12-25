# ContinuityOS: Evidence-first decision continuity / Проверяемая преемственность решений

Two offline methods for trustworthy decision handoffs. These are local acceptance practices, not an installed feature or efficacy claim.

# Когда отмена одного аргумента меняет вывод / When one argument is withdrawn

**RU.** При обсуждении формата инструкции два независимых наблюдения A и B поддержали один вывод. Позже A отозвали из-за неверной методики. В журнале нужно исправить статус A, но не помечать весь вывод опровергнутым: основание B ещё действует. Если отозван и B, вывод становится **неизвестным**, а не ложным. Для отметки «опровергнуто в доступных свидетельствах» нужен отдельный источник, прямо противоречащий выводу. Если одновременно остаются основания за и против, это **противоречие**, а не голосование большинством.

- **EXP:** добавить новое основание с идентификатором, происхождением и ссылкой на исходные байты. Буквальная копия источника не образует независимого основания.
- **REV:** новая редакция заменяет только конкретный активный аргумент того же происхождения. Обе версии и ссылки на них остаются в истории.
- **DUP:** та же квитанция помечается как повтор; дополнительного основания нет. Повтор после отзыва не оживляет старый аргумент.
- **CON:** отдельное свидетельство отзыва деактивирует только указанный аргумент. Это не опровержение вывода само по себе.

В интерфейсе следует показывать отдельно: решение и его редакцию; состояние поддержки; источники; последовательность, на которую построена проекция. Если исходные байты отсутствуют или не совпадают с контрольной суммой, вернуть HOLD, а не «оснований нет». Разные указанные источники могут иметь общий первоисточник: даже различные байты и разные заявленные линии происхождения сами по себе не доказывают независимость.

**Локальный результат.** В синтетическом журнале проверены две отдельные основы, редактирование, повторы, отзыв, явное противоположное основание и чтение старой версии. Проверки работали через настоящий механизм SQLite-проекций; решение осталось «предложено». Смены рабочего решения, выпуска или развёртывания не было.

**EN.** Two independently attributed observations support a proposed instruction format. After a flawed observation A is retracted, B still supports the proposal. If B is also withdrawn, mark the case **unknown**, not false. A refuted status requires separate admitted evidence explicitly contradicting the proposition. If both sides still have active evidence, show **contested**, regardless of counts.

Use EXP to add a cited observation, REV to replace exactly one active version in the same lineage, DUP to record a true repeat without extra weight, and CON to withdraw one cited argument without erasing its history. Display the native decision and the evidence assessment separately. Show the ledger sequence and the exact receipt and primary source for every change. A missing citation means **hold**, not absence of evidence.

The local acceptance fixture uses the actual SQLite shadow-ledger interface on synthetic evidence. It demonstrates that a decision remains proposed regardless of its support status, and that a prior snapshot can be rebuilt. Provenance annotations and polarity are supplied by a reviewer, not inferred; neither source independence nor real-world correctness was established by these tests.


---

# ContinuityOS · Меняется порядок карточек, не ответ / Handoff order should not change the evidence

**Зачем.** Двум исполнителям можно дать один и тот же набор источников в разных порядках и получить разные ответы. Объём окна, количество ссылок и согласие двух читателей сами по себе не доказывают, что они учли нужный фрагмент. Проверяйте не только ответ, но и то, какой источник на него указывает и не упущена ли противоречащая запись.

**Проверка передачи.** Подготовьте один вопрос и карточки с постоянными ID. Зафиксируйте эталон до перестановок: ответ, статус («найдено», «конфликт», «неизвестно») и все относящиеся к ответу ID. Меняйте только порядок карточек. Сверяйте тройку целиком; приводите результаты по каждому типу случая. В настоящем пилоте отдельно фиксируйте модель, дату, настройки, объём входа, стоимость и время проверки. В этой работе пилот не проводился.

**Контроль на вымышленных карточках.** Для каждого из четырёх наборов по пять карточек проверены все 120 порядков. Программа, читавшая только первую и последнюю карточку, прошла 48/120 вариантов с одним свидетельством, 12/120 с конфликтом, 12/120 с двумя согласными источниками и 120/120 с отсутствующим ответом. В 72 из 120 перестановок конфликт ошибочно выглядел как однозначная находка. Простой просмотр всего набора прошёл 480/480. Это перебор четырёх фиксированных задач, не 480 независимых наблюдений и не сравнение реальных продуктов. При пропуске конфликтующего источника итог не принимаем даже при верном отдельном факте.

**English.** Hold the evidence set, question and answer key fixed; shuffle presentation order. Score the exact status, answer and supporting or contradicting source IDs. A large input limit does not establish complete use of that input. A deliberately truncated front/back reader passed 192/480 fixture permutations, while a complete exact-key scan passed 480/480. Seventy-two shuffled versions of the single conflict fixture incorrectly became “found” under truncation. This validates the test harness, not a vendor or a production workflow.

**Primary evidence and limits.** [Liu et al., TACL 2024](https://aclanthology.org/2024.tacl-1.9/) tested multi-document questions and key–value retrieval; performance on the tested models often varied with evidence position. It is not a head-to-head result for the products named in the historical report. [Google Research, scaling agent systems](https://research.google/blog/towards-a-science-of-scaling-agent-systems-when-and-why-agent-systems-work/) compared five architectures across four benchmarks: the task structure mattered. It does not prove that a fixed named pair of providers is universally best. No current model, subscription, context limit, fee or service capability is endorsed here.

---

## Сбой между внешней записью и квитанцией / Failure between external write and receipt

**RU.** В сравнительный тест надёжности включите сбой после принятия записи получателем, но до сохранения квитанции движком. Одна отметка завершения workflow не доказывает один внешний эффект. На вымышленном получателе при повторе используйте тот же идентификатор логического действия, а не ID новой попытки; отдельно сверяйте число принятых получателем записей (ровно одна), входную редакцию и привязанную квитанцию. Если прочитать состояние получателя нельзя, ставьте HOLD вместо повтора вслепую. Возможность возобновления после сбоя не даёт разрешения повторять реальную отправку и не доказывает выбор платформы.

**EN.** Include a failure after the recipient accepts a write but before the engine checkpoints its receipt. Exactly one recorded workflow completion does not establish exactly one external effect. In a fictional recipient fixture, preserve the same logical-effect identifier across retries, not a new attempt ID; independently verify exactly one accepted recipient record, matching input revision and bound receipt. If recipient state cannot be read, mark HOLD instead of retrying blindly. Durable retries neither authorize a real resend nor establish a platform choice.

Primary references: [Temporal activity definition](https://docs.temporal.io/activity-definition); [DBOS Go step tutorial](https://docs.dbos.dev/golang/tutorials/step-tutorial); [DBOS Python step tutorial](https://docs.dbos.dev/python/tutorials/step-tutorial). This is a proposed comparative acceptance test, not a completed platform benchmark.
