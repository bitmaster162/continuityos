# ContinuityOS · Сначала уточните, что именно доказано / Establish what the evidence actually covers

## Русский

Это учебная карточка для проверки одного утверждения перед продолжением проекта. Все примеры вымышлены; они не описывают возможности ContinuityOS или другого продукта, не показывают результатов реальных тестов и не дают разрешения на действия.

### Пять вопросов к доказательству

1. Какое именно утверждение проверяем: о каком компоненте, версии и условиях идёт речь?
2. Когда получено наблюдение? Прошлое наблюдение сохраняет ценность, но не доказывает текущий статус.
3. Что действительно наблюдалось: текст заявления производителя, первичный результат или независимая повторная проверка?
4. Совпадает ли область доказательства с утверждением, включая обязательные дополнения и исключения?
5. Есть ли отдельное текущее разрешение на действие? Совпадение хеша подтверждает соответствие байтов ожидаемому значению, но если файл и этот хеш пришли из одного непроверенного источника, происхождение файла не установлено. Для проверки происхождения используйте заранее доверенную опись или подпись, сверенную с ожидаемой личностью подписанта. Для программных артефактов SLSA отдельно проверяет подпись сведений о сборке, соответствие хеша конкретному артефакту и ожидаемый источник ([SLSA 1.2](https://slsa.dev/spec/v1.2/verifying-artifacts)). Ни один из этих шагов не даёт текущего разрешения на действие.

### Один вымышленный пример

В учебной системе версия 2.0 основного модуля проверена на работе без сети вчера. Для расширения X результата нет. Автор документа заявляет о прохождении четырёх примеров; независимый повтор не проводился. Хеш документа совпадает.

Ответьте до сверки: доказана ли работа расширения X? Можно ли считать весь продукт проверенным сегодня? Являются ли четыре примера независимым результатом? Разрешает ли совпавший хеш активировать расширение?

<details>
<summary>Сверка после первой самостоятельной записи</summary>

- Для основного модуля 2.0 есть историческое наблюдение в заданных условиях; для X доказательство отсутствует.
- Текущий статус всего продукта неизвестен: вчерашнее наблюдение нельзя переносить на сегодня или другую редакцию.
- Четыре примера — заявление источника; независимый результат не подтверждён.
- Хеш не даёт разрешения на активацию. Ничего не выполняйте по одному документу.

</details>

### Хватит ли мест для обеих заявок?

В заметке для следующей смены указано четыре свободных места. В актуальном списке на то же занятие осталось три. Помощник уверен, что можно принять две разные заявки по два места. В чём ошибка?

**Сверка.** На каждую заявку по отдельности мест хватает. Сложите число мест по обеим заявкам и сравните с текущим остатком. 2 + 2 = 4 > 3 — HOLD. Для 2 + 1 мест хватает ровно. Если ID заявки повторяется, занятия разные или запрошенное количество не является положительным целым числом, поставьте HOLD. Если нет свежего остатка или неизвестен размер заявки, поставьте UNKNOWN. При изменении списка пересчитайте. Сама проверка не даёт права бронировать места.

### Сигнал мониторинга не равен инциденту

В учебных 1000 интервалах сбой независимо подтверждён в десяти; монитор обнаружил девять из них и ошибочно сигнализировал в 99 из остальных 990. Полнота обнаружения 9/10 = 90%, доля ложных сигналов среди нормальных интервалов 99/990 = 10%, а доля верных среди всех сигналов (precision) 9/108 ≈ 8,3%. Если в другом вымышленном наборе из 1000 интервалов сбой подтверждён в ста, при тех же долях будет 90 верных и 90 ложных сигналов: precision = 50%. [Определения метрик](https://developers.google.com/machine-learning/crash-course/classification/accuracy-precision-recall). Сначала зафиксируйте интервал наблюдения, сигнал системы, независимую метку факта и её неизвестные значения; несколько интервалов одного инцидента связывайте отдельным ID, не считая их новыми инцидентами. Без независимых меток точность мониторинга и частота реальных сбоев неизвестны: число тревог остаётся числом тревог. Эти числа иллюстрируют зависимость от доли реальных случаев, не работу реальной системы и не основание менять пороги.

### Откуда взялся показатель?

Для каждого показателя укажите источник, его версию и способ получения значения. Если источник или версия неизвестны, отметьте происхождение как неизвестное и отложите вывод. Разберём одну попытку в учебном тренажёре.

- **Исходный результат.** Балл, который выдала программа проверки, показывает только то, как эта версия программы оценила ответ.
- **Из журнала событий.** Если одни и те же часы зафиксировали начало и конец попытки, разница между отметками показывает её длительность. Для оценки качества ответа этого недостаточно.
- **Расчётный показатель.** Если среднее по оценкам рецензентов выдали за балл программы, отложите вывод до исправления подписи.
- **Косвенный показатель.** Длительность попытки даёт лишь косвенное представление о знаниях. Чтобы проверить их, предложите новое задание и оцените ответ.
- **Значение недоступно.** Если балл отсутствует, оставьте его неизвестным. Не подставляйте ноль или косвенный показатель.

### Успех проверки не означает, что тест выполнен

В вымышленном CI версии 2.0 обязательный тест A прошёл, а тест B пропущен по условию. GitHub Actions может считать пропущенное задание успешной проверкой даже при обязательности этой проверки ([документация GitHub](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-jobs-with-conditions)). Не выводите 2/2 из двух зелёных индикаторов: здесь доказан 1 PASS, 1 SKIPPED, полный набор не подтверждён. Сверьте точный запуск, версию и ожидаемые ID тестов с фактическими результатами; записывайте SKIPPED/ERROR/INCONCLUSIVE/UNKNOWN отдельно, а FAIL — при установленном несоответствии. Для заявления «все обязательные тесты прошли» только полный набор наблюдавшихся PASS достаточен в заявленных условиях; недостающий результат оставляет вывод HOLD, не доказывая отказ продукта. Разрешение на выпуск проверяется отдельно.

### Одинаковый симптом не устанавливает одну причину

В трёх вымышленных запусках помощник не показал ожидаемое время работы 09:00. В A нужный фрагмент отсутствует в зафиксированной выдаче поиска: первое наблюдаемое расхождение на этой границе, причина пропуска неизвестна. В B поиск вернул нужный фрагмент, но черновик не сохранён: источник расхождения после поиска не локализован. В C и выдача, и сохранённый черновик содержат 09:00, но показанный ответ не содержит: проверяйте границу представления, не объявляя конкретный механизм сбоя установленным. Запишите точный запуск, версию, ожидаемое и наблюдаемое на каждой доступной границе, кандидатов причин и отдельные подтверждающие или опровергающие свидетельства. [Google SRE, Effective Troubleshooting](https://sre.google/sre-book/effective-troubleshooting/) описывает последовательную проверку гипотез и контролируемые различающие тесты. Если допустимой безопасной проверки нет или результат не различает гипотезы, причина UNKNOWN. Учебная локализация не подтверждает причину реального сбоя и не разрешает менять систему.

### Равные количества не означают одни и те же записи

В вымышленном реестре четыре определения задач A, B, C, D. За фиксированный период записано шесть отдельных запусков: три A со статусом succeeded, по одному B, C и X со статусом failed. Это шесть строк запусков, четыре различных ID задач в них (A, B, C, X), три ID из пересечения с реестром (A, B, C), одно определение без найденного запуска (D) и один ID запуска вне реестра (X). Три строки succeeded численно равны трём совпавшим ID, но успешный статус относится только к A; фактический результат даже A требует квитанции. Избыток строк 6 − 4 = 2 относится к одному повторявшемуся ID, а не двум отдельным задачам. Сначала сопоставьте устойчивые ID в одинаковом временном окне; сохраните уникальные ID и отдельные строки с ID запуска раздельно. [PostgreSQL, FULL OUTER JOIN](https://www.postgresql.org/docs/current/queries-table-expressions.html#QUERIES-JOIN) описывает соединение, в котором сохраняются несовпавшие записи обеих сторон; для учёта уникальных ID предварительно группируйте повторные строки, иначе кратность соединения исказит количества. Отсутствие связи в ограниченном окне не объясняет причину, а совпадение ID не подтверждает успешный исход. Это вымышленная сверка, не запрос к рабочей базе.

### Итог после повтора не равен успеху с первой попытки

В трёх вымышленных задачах A прошла с попытки 1; B получила FAIL на попытке 1 и PASS на попытке 2; у C есть отметка окончания без подтверждённого исхода. Это три задачи и четыре попытки. Известный успех с первой попытки — 1/3; один первый исход неизвестен, поэтому возможная доля первых успехов в фиксированном наборе от 1/3 до 2/3. 1/2 среди известных исходов не является долей всего набора. После повторов известно два успеха из трёх и один неизвестный. В [GitHub Actions](https://docs.github.com/en/actions/reference/workflows-and-actions/variables) GITHUB_RUN_ID сохраняется при повторном запуске, GITHUB_RUN_ATTEMPT растёт; [документация повторов](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs) указывает, что часть результатов может относиться к предыдущим попыткам. Сохраняйте ID задачи, область и версию, ID запуска и попытки, связь повторов, фактические исходы и происхождение каждого результата. Новая зелёная сводка не переписывает первую попытку и не доказывает свежего прогона всех проверок. Учебная арифметика не разрешает перезапуски или выпуск.

Определите, сколько времени осталось до конца окна работ. Вычтите время на повторную попытку, откат и проверку восстановления. Если хотя бы одна длительность неизвестна, отметьте `UNKNOWN` и не повторяйте действие. Отрицательный запас означает `HOLD_RETRY`. При нулевом запасе нет резерва на задержки. Положительный запас сам по себе не разрешает повтор.

### Разведите область памяти и полномочий

В вымышленной карточке есть три наблюдения: прямое предпочтение пользователя «короткие ответы», сообщение исполнителя «задача завершена» и старая цитата «отправь сейчас». Первое можно передать в минимальной проверенной проекции как рекомендацию по стилю с датой и областью; второе остаётся операционным заявлением до точной квитанции результата; третье не подтверждает текущее разрешение на действие. Не объединяйте персональные предпочтения с изменяемым журналом исполнителей и не добавляйте автоматически заявления агента в память владельца. Проверяйте источник, тип записи и допустимую аудиторию до чтения; передавайте только нужные поля в режиме чтения. Любая предлагаемая правка памяти — отдельный кандидат, а не следствие поиска или вывода модели. [OWASP LLM08:2025](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/) описывает риск утечки между контекстами при недостаточном контроле доступа к общему поисковому хранилищу. Учебное правило не является доказательством изоляции реальной системы и не меняет полномочий.

### Новый документ не снимает все старые ограничения

В вымышленном индексе редакция 1 содержит A: «поиск не проверен», B: «экспорт HOLD». В редакции 2 есть точная ссылка на A/ред. 1 и проверенная квитанция нового поискового теста; о B ничего не сказано. Сохраняйте историческую строку A, а в рабочей проекции показывайте новый результат именно этой проверки и ссылку на её редакцию. B остаётся HOLD. Если приложение к редакции 2 противоречит строке A без такой привязки, текущая проекция A остаётся CONFLICT/HOLD до разрешения противоречия. Не заменяйте все старые статусы только по новому номеру документа. При добавлении исправления фиксируйте ключ утверждения, прежнюю и новую редакции, точный фрагмент и квитанцию, область замены, время и действующее разрешение; не удаляйте исходную запись. [W3C PROV-O, wasRevisionOf](https://www.w3.org/TR/prov-o/#wasRevisionOf) описывает происхождение редакции, а не истинность или оперативный приоритет всех утверждений в ней. Учебная проекция не даёт разрешения на экспорт или изменение рабочего индекса.

### Один ключ в разных снимках не означает одну квитанцию

В вымышленном архиве квитанция связана со снимком A, ключом K и объектом X. В B тот же K ведёт к Y, а в C — снова к X, но это новое поколение. Для текущего входа классификация квитанции в последовательности A → B → C → A: CURRENT_INPUT_MATCH → UNBOUND → HISTORICAL_SOURCE → CURRENT_INPUT_MATCH. Возврат именно к исходному поколению восстанавливает логическую привязку, а не подтверждает текущие байты. Кеш только по K способен ошибочно вернуть первый статус во всех четырёх состояниях. Проверьте переходы на вымышленных данных, учитывая поколение, ключ, идентичность объекта и саму квитанцию при кешировании или сбрасывая кеш при смене контекста. [Python functools.lru_cache](https://docs.python.org/3/library/functools.html#functools.lru_cache) иллюстрирует кеширование вызовов по аргументам. Независимая проверка нативной системы и байтов остаётся отдельной; эта модель не доказывает реальный дефект, не разрешает изменение снимка или перепривязку.

В учебном журнале найдите по точному ID каждого решения ровно одну итоговую квитанцию. Для разрешённого действия это квитанция о результате попытки, для запрета — квитанция об отказе. Если связанной квитанции нет, отметьте `UNKNOWN`. Если их несколько или квитанция противоречит решению, отметьте `HOLD`. Связь с квитанцией сама по себе не доказывает внешний эффект. Проверьте его отдельно.

**Разные часы.** В этом упражнении решение должно предшествовать выдаче квитанции. На общей шкале времени укажите, когда могли принять решение (интервал A) и выдать квитанцию (интервал B). Учтите погрешность каждого источника времени. Если хотя бы одна граница неизвестна или интервалы пересекаются либо касаются, отметьте `UNKNOWN`. Ожидаемый порядок подтверждается только при `max(A) < min(B)`. При `max(B) < min(A)` отметьте `HOLD`. Такая проверка не доказывает синхронизацию часов или выполнение действия.

### Общий статус не обязательно является корректным состоянием прогноза

В вымышленной марковской модели есть три состояния: A — ожидание источника, B — ожидание проверки, C — проверено. Строки матрицы переходов (в порядке A, B, C) равны `(0.4,0.4,0.2)`, `(0.3,0.3,0.4)`, `(0.1,0.1,0.8)`. Если объединить A и B в «ожидание», то вероятность следующего перехода в C составляет 0,2 из A и 0,4 из B: агрегированный статус теряет различие, необходимое для прогноза. Контрольный пример: замените вторую строку на `(0.2,0.6,0.2)`; суммы вероятностей перехода в блоки {A,B} и {C} теперь одинаковы для A и B: (0,8; 0,2). По [Kemeny и Snell, Finite Markov Chains, теорема 6.3.2](https://math.pku.edu.cn/teachers/yaoy/Fall2011/Kemeny-Snell_Chapter6.3-4.pdf#page=2) такое совпадение сумм для **каждого** целевого блока и всех состояний внутри каждого исходного блока необходимо и достаточно для сильной агрегируемости (strong lumpability) заданной конечной однородной цепи. Это математическая проверка на вымышленных вероятностях: применяя её к прогнозу, сначала обоснуйте марковскую модель и оцените переходы по независимым данным. Прохождение теста не доказывает равенство прав, содержания свидетельств, качества памяти или реальной работы системы; исходные состояния и ограничения сохраняйте.

### Как проверить обновление помощника школьной газеты

1. **Сверьте каждый тест.** Запишите версии модели, инструкции и набора тестов для обоих прогонов. Сверьте список заданий, их версии и критерии. Если задание пропущено или изменено, сравнение неполно. Раньше помощник верно указал дату встречи, но ошибся с местом. Теперь место указано верно, а дата ошибочна. В обоих случаях пройден один тест из двух. Новая ошибка в дате — регрессия.
2. **Проверьте заметку о месте встречи.** Используйте только подтверждённую заметку текущего проекта в пределах срока действия. Когда срок истечёт, исключите её из рабочего контекста, сохранив в архиве для разрешённой проверки. Восстановление снимка не продлевает срок и не возвращает отозванные права.
3. **Уточните права корректора.** Редактор вправе изменить статью. Корректор может только читать и комментировать. Получив поручение исправить дату, он может предложить правку в комментарии. Само поручение не расширяет его прав.
4. **Сравните предложенные правки.** При одинаковых входных данных и настройках сравните хеши двух текстов в одной кодировке. Если хеши различаются, найдите и объясните причину. Изменился только перенос строки или сама дата? Даже если смысл сохранился, точного повтора текста нет.

### Карточка решения

Утверждение / компонент / версия: ___  
Условия и исключения: ___  
Источник и проверяемый фрагмент: ___  
Дата и время наблюдения: ___  
Тип свидетельства: заявление / первичное наблюдение / независимая проверка / неизвестно  
Какие обязательные свидетельства отсутствуют: ___  
Разрешение на конкретное действие: ___  
Вывод в пределах проверенного: подтверждено / неизвестно / противоречие; действие остаётся HOLD до отдельного разрешения.

**Контрольный пример: версия совпала, объект — нет.** В учебной описи модуль A и модуль B оба имеют редакцию 2.0, но разные устойчивые идентификаторы. Квитанция PASS привязана только к A/2.0 и заданным условиям. Для A допустим подтверждённый результат ровно этой проверки; для B статус UNKNOWN/HOLD, а не PASS и не FAIL. Сверяйте идентификатор объекта, редакцию, среду, условия и квитанцию вместе; одинаковое обозначение версии не переносит результат или разрешение на другой объект. Пример не подтверждает текущее исполнение и не разрешает действие.

Не превращайте неизвестное в отрицание: если результат расширения X отсутствует, это не доказанный отказ X. Одна учебная проверка не устанавливает качество продукта или устойчивость обучения.

## English

This is a practice card for checking one claim before continuing a project. All examples are fictional; they do not describe the capabilities of ContinuityOS or any other product, show actual test outcomes or authorize actions.

### Five questions about evidence

1. What precise claim are we checking: which component, version and conditions?
2. When was the observation made? Historical evidence retains value but does not establish present status.
3. What was actually observed: a maker's assertion, a primary result or independent reproduction?
4. Does the evidence's scope match the claim, including required extensions and exceptions?
5. Is there separate current authority for an action? A matching digest ties bytes to an expected value; if the file and digest arrive from the same unverified source, its origin is not established. To verify origin, use a previously trusted manifest or a signature checked against the expected signer. For software artifacts, SLSA separately checks the build attestation signature, the artifact digest and expected source ([SLSA 1.2](https://slsa.dev/spec/v1.2/verifying-artifacts)). None of these checks grants current authority for an action.

### One fictional example

In a practice system, version 2.0 of the core module was checked offline yesterday. There is no result for extension X. The document's author reports four passing examples; no independent reproduction was performed. The document digest matches.

Answer before opening the key: is offline operation of extension X established? Is the whole product verified today? Are the four examples an independent result? Does the matching digest authorize activating the extension?

<details>
<summary>Check after your first independent record</summary>

- For core module 2.0 there is a historical observation under the stated conditions; evidence for X is absent.
- The current status of the whole product is unknown: yesterday's observation cannot establish today's status or another edition.
- Four examples are a claim from the source; independent reproduction is unverified.
- The digest does not authorize activation. Do not perform an action on the basis of that document alone.

</details>

### Is there room for both requests?

The handoff note says four seats are free. The current roster for the same class shows three. The assistant is confident that two distinct requests for two seats each will fit. What went wrong?

**Check.** Each request fits on its own. Add the seats requested and compare the total with the current number of free seats. 2 + 2 = 4 > 3 means HOLD. Requests for 2 + 1 seats fit exactly. Mark HOLD if a request ID repeats, the classes differ or a requested quantity is not a positive integer. If the current number of free seats or a request size is unknown, mark UNKNOWN. Recheck if the roster changes. This check alone gives no permission to book seats.

### A monitoring signal is not an incident

In a fictional set of 1,000 observation intervals, a fault is independently confirmed in ten; the monitor detects nine and raises 99 false signals across the other 990. Recall is 9/10 = 90%, the false positive rate among normal intervals is 99/990 = 10%, and precision among all signals is 9/108 ≈ 8.3%. In another fictional set of 1,000 intervals with 100 fault-positive intervals, the same rates yield 90 true and 90 false signals: precision = 50%. [Metric definitions](https://developers.google.com/machine-learning/crash-course/classification/accuracy-precision-recall). First record observation interval, system signal, independent truth label and unknown labels separately; link multiple intervals of one incident by a separate ID rather than count them as new incidents. Without independent labels, monitor precision and actual fault frequency remain unknown: an alert count is only an alert count. These figures illustrate dependence on the underlying event frequency, not actual system performance or grounds for changing thresholds.

### Where did the metric come from?

For each metric, record the source, its version and how you obtained the value. If the source or version is missing, mark the origin as unknown and defer the conclusion. Consider one attempt at a practice exercise.

- **Native result.** A score from an automated grader shows only how that version of the grader assessed the answer.
- **Extracted from the event log.** If the same clock recorded the start and end of the attempt, the difference gives its duration. Those timestamps alone cannot establish answer quality.
- **Derived metric.** If someone labels the average of reviewers’ ratings as the automated grader’s score, defer the conclusion until the label is corrected.
- **Proxy only.** Time spent on the exercise is at best an indirect indicator of mastery. To check understanding, give a new exercise and assess the answer.
- **Unavailable.** If the score is missing, leave it unknown. Never substitute zero or a proxy.

### A successful check does not establish that its test ran

In fictional CI for version 2.0, required test A passes while test B is skipped by a condition. GitHub Actions may record a skipped job as a successful check even if that check is required ([GitHub documentation](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-jobs-with-conditions)). Do not infer 2/2 from two green indicators: here there is evidence of 1 PASS and 1 SKIPPED; the full set is unverified. Match the exact run, version and expected test IDs to observed results; keep SKIPPED/ERROR/INCONCLUSIVE/UNKNOWN separate, and record FAIL when a mismatch is established. For the claim 'all required tests passed', only the complete set of observed PASS outcomes suffices within the stated conditions; a missing outcome keeps the conclusion on HOLD, without establishing product failure. Release authority is checked separately.

### The same symptom does not establish the same cause

In three fictional runs an assistant fails to show the expected opening time, 09:00. In A the recorded retrieval output lacks the required passage: the first observed divergence is at that boundary; why it is missing remains unknown. In B retrieval includes the passage but the draft was not retained: the post-retrieval divergence is not localized. In C both retrieval and the retained draft contain 09:00, but the displayed answer does not: investigate the presentation boundary without claiming a specific failure mechanism is established. Record the exact run, version, expected and observed results at each accessible boundary, candidate causes and separate supporting or disconfirming evidence. [Google SRE, Effective Troubleshooting](https://sre.google/sre-book/effective-troubleshooting/) describes iterative hypothesis testing and controlled discriminating tests. If no authorized safe check exists or a result cannot distinguish hypotheses, the cause remains UNKNOWN. Practice localization neither establishes the cause of a real incident nor authorizes system changes.

### Equal counts do not establish the same records

A fictional registry has four task definitions A, B, C, D. In a fixed period there are six distinct run rows: three A runs marked succeeded, and one failed run each for B, C and X. These are six run rows, four distinct routine IDs in them (A, B, C, X), three IDs intersecting the definition registry (A, B, C), one definition with no matching run found (D), and one run's routine ID outside the registry (X). The three succeeded rows numerically equal the three matched IDs, but succeeded status concerns only A; A's actual result still requires evidence. The excess of rows, 6 − 4 = 2, comes from one repeated routine ID, not two distinct tasks. First reconcile stable IDs within the same time window; record unique IDs and separate rows with run IDs independently. [PostgreSQL, FULL OUTER JOIN](https://www.postgresql.org/docs/current/queries-table-expressions.html#QUERIES-JOIN) describes a join that retains unmatched records on both sides; for unique-ID accounting, group repeated rows by the relevant ID first or join multiplicity will distort the counts. Missing linkage in a bounded period does not explain why, and an ID match does not establish successful completion. This is fictional reconciliation, not a query against a live database.

### Eventual success is not first-attempt success

In three fictional tasks, each mapped to one workflow-run identity, A passes attempt 1; B fails attempt 1 and passes attempt 2; C has only a finished marker without a confirmed outcome. Three tasks produced four attempts. Known first-attempt success is 1/3 with one unknown outcome, so the possible first-attempt success fraction in this fixed cohort is 1/3 to 2/3. 1/2 among known outcomes is not the whole-cohort fraction. After retries there are two known successes out of three and one unknown. In [GitHub Actions](https://docs.github.com/en/actions/reference/workflows-and-actions/variables), GITHUB_RUN_ID stays the same on rerun while GITHUB_RUN_ATTEMPT increases; the [rerun documentation](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs) notes that on partial reruns, other jobs can retain earlier outputs. Retain task ID, scope and version, run and attempt identities, retry linkage, actual outcomes and result provenance. A newer green summary neither rewrites attempt 1 nor establishes that every check ran anew. This practice arithmetic does not authorize reruns or releases.

Before retrying, subtract the time needed to retry, roll back and verify recovery from the time left in the maintenance window. If any duration is unknown, record `UNKNOWN` and do not retry. A negative margin means `HOLD_RETRY`. Zero leaves no buffer for delays. A positive margin alone does not authorize a retry.

### Separate memory scope from action authority

A fictional handoff has three observations: a direct user preference “short answers,” a worker's report “task complete,” and an archived quotation “send now.” The preference may enter a minimal checked read-only projection as dated, scoped style guidance; the worker report remains an operational assertion until an exact result receipt supports it; the archived quotation does not establish current action permission. Do not merge personal preferences into a mutable worker log or automatically promote agent assertions into the owner's memory. Before reading, verify source, record type and permitted audience; transfer only necessary fields as read-only data. Any proposed memory update is a separate candidate, not a consequence of retrieval or model inference. [OWASP LLM08:2025](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/) describes cross-context leakage risks when access to a shared retrieval store is insufficiently controlled. This exercise establishes no real isolation guarantee and changes no authority.

### A newer document does not clear every older restriction

Fictional index revision 1 records A: “retrieval not checked” and B: “export HOLD.” Revision 2 explicitly links to A/revision 1 and supplies a verified receipt for a new retrieval test; it says nothing about B. Preserve historical entry A and project the new result of that exact test with its revision link. B remains HOLD. If revision 2's appendix instead contradicts A without that binding, the current projection of A stays CONFLICT/HOLD until the conflict is resolved. Never replace every old status solely because a document has a newer revision number. An appended correction records the claim key, old and new revisions, exact passage and receipt, scope of supersession, time, and current authority; preserve the original entry. [W3C PROV-O, wasRevisionOf](https://www.w3.org/TR/prov-o/#wasRevisionOf) describes revision lineage rather than the truth or operational precedence of every claim in that revision. This fictional projection grants no export or live-index-change authority.

### A key reused across snapshots does not identify one receipt

In a fictional archive, a receipt binds snapshot A, key K and object X. In B the same K points to Y; in C it points to X again but belongs to a new generation. The receipt's input-binding classification along A → B → C → A is CURRENT_INPUT_MATCH → UNBOUND → HISTORICAL_SOURCE → CURRENT_INPUT_MATCH. Returning to the exact original generation restores the logical binding, not proof of current bytes. A cache keyed only by K can incorrectly return the first status in all four states. Exercise these transitions on fictional data, accounting for snapshot generation, key, object identity and receipt when caching, or clearing cached results when that context changes. [Python functools.lru_cache](https://docs.python.org/3/library/functools.html#functools.lru_cache) illustrates argument-based memoization. Native behavior and byte verification remain separate; this model neither establishes a real defect nor authorizes snapshot changes or rebinding.

In this exercise, match each decision by its exact ID to exactly one terminal receipt. For an allowed action, look for a post-action receipt recording the outcome of the attempt. For a denial, look for a denial receipt. If no receipt matches the ID, mark `UNKNOWN`. If several match or the receipt contradicts the decision, mark `HOLD`. The link alone does not prove an external effect. Verify it separately.

**Different clocks.** In this exercise, the decision must come before the receipt is issued. Use each clock’s error bounds to express the possible times of the decision (interval A) and receipt issuance (interval B) on a common time scale. If any bound is unknown or the intervals overlap or touch, mark `UNKNOWN`. Only `max(A) < min(B)` establishes the expected order. If `max(B) < min(A)`, mark `HOLD`. This check does not establish clock synchronization or action execution.

### A shared status need not be a valid predictive state

Consider a fictional Markov model with A = awaiting source, B = awaiting review, C = checked. Transition rows in state order A, B, C are `(0.4,0.4,0.2)`, `(0.3,0.3,0.4)`, `(0.1,0.1,0.8)`. Merging A and B as “pending” loses a predictive distinction: the next-step probability of C is 0.2 from A but 0.4 from B. Positive control: replace the second row with `(0.2,0.6,0.2)`; sums into blocks {A,B} and {C} are now (0.8, 0.2) for both A and B. [Kemeny and Snell, Finite Markov Chains, Theorem 6.3.2](https://math.pku.edu.cn/teachers/yaoy/Fall2011/Kemeny-Snell_Chapter6.3-4.pdf#page=2) establishes that equality of transition-probability sums into **every** destination block for all states within each origin block is necessary and sufficient for strong lumpability of the specified finite homogeneous chain. This is a mathematical check on fictional probabilities: before using it for prediction, justify the Markov model and estimate transitions from independent observations. Passing the test does not establish equivalence of permissions, evidence content, memory quality or actual system behavior; preserve the underlying states and restrictions.

### How to check an update to a school newspaper assistant

1. **Check each test.** Record the model, instruction and test suite versions for both runs. Match the cases, their versions and the scoring criteria. A missing or changed case makes the comparison incomplete. The assistant used to get the meeting date right and the venue wrong. Now it gets the venue right and the date wrong. Both runs passed one of two tests. The date error is a regression.
2. **Check the venue note.** Use only a confirmed, unexpired note for the current project. When it expires, exclude it from the working context and retain it in the archive for authorized review. Restoring a snapshot neither extends the note’s validity nor reinstates revoked permissions.
3. **Check the proofreader’s permissions.** The editor can edit the article. The proofreader can only read and comment. Asked to correct the date, the proofreader can suggest an edit in a comment. The assignment grants no additional permissions.
4. **Compare the proposed edits.** Given identical inputs and settings, compare the hashes of the two texts using the same encoding. If the hashes differ, find and explain the cause. Did only a line break change, or did the date itself change? Even if the meaning stayed the same, the text did not repeat exactly.

### Decision card

Claim / component / version: ___  
Conditions and exceptions: ___  
Source and checkable passage: ___  
Observation date and time: ___  
Evidence type: assertion / primary observation / independent check / unknown  
Missing required evidence: ___  
Authority for the specific action: ___  
Scoped conclusion: supported / unknown / contested; keep action on HOLD until separately authorized.

**Boundary test: same version, different object.** In a fictional inventory, modules A and B both have edition 2.0 but distinct stable object IDs. The PASS receipt is bound only to A/2.0 under stated conditions. A has a supported result for that exact check; B remains UNKNOWN/HOLD, not PASS or FAIL. Match object identity, edition, environment, conditions and receipt together; a shared version label does not transfer a result or authorization to another object. This example establishes no current execution and grants no authority to act.

Do not turn unknown into a negative conclusion: absent evidence for extension X does not establish failure of X. One practice check does not establish product quality or lasting learning.
