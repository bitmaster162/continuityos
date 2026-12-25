# ContinuityOS / ArchiveOS · Как продолжить проект в новом чате без ложного «я всё помню»

**Цель:** восстановить точку продолжения, не перечитывая всё подряд и не превращая старый отчёт в текущую истину.

## 1. Сделайте маленькую карточку передачи

В старой беседе или у владельца задачи возьмите только проверенные сведения:

- цель и критерий результата;
- какие решения действительно приняты и что отвергнуто;
- последний завершённый шаг и его квитанция;
- точную версию источника/артефакта, дату наблюдения и место для прочтения;
- следующий незакрытый шаг, владельца и блокеры; отдельно отметьте, начинался ли он и есть ли подтверждение результата;
- действующие границы доступа и какие действия нельзя повторять.

Пометьте в карточке, что является сообщением прежнего исполнителя, а что подтверждено независимым источником. Не копируйте секреты или личную историю, которые не нужны новому шагу.

**Карточка ссылки вместо длинной истории.** Для одного проверяемого утверждения укажите вопрос, точный ID сообщения/объекта, редакцию и вид представления, контрольную сумму исходных байтов, разрешённое место и область чтения. Не вставляйте весь исходник в карточку. Если нужен диапазон, укажите его единицу и границы; число символов, байтов UTF-8 и токенов модели не взаимозаменяемо. По [RFC 3629, §3](https://www.rfc-editor.org/rfc/rfc3629.html#section-3) кодовая точка UTF-8 может занимать от одного до четырёх байтов: в учебных строках `A`, `é` и `🙂` по одной кодовой точке, но 1, 2 и 4 байта. Число токенов определяют отдельно для конкретного токенизатора и полного запроса ([документация токенизатора](https://huggingface.co/docs/transformers/main/en/main_classes/tokenizer)); оно не устанавливается простым подсчётом символов. Если точная редакция недоступна, хеш не совпал или чтение оказалось усечённым, отмечайте HOLD/частичное чтение, не восстанавливайте пропущенное из пересказа. Карточка не расширяет доступ или право действовать.

## 2. Проверьте новый чат до выполнения

Скопируйте только карточку, не поручайте сразу продолжение вслепую:

> Восстанови цель, принятые решения, последний подтверждённый результат и один следующий незакрытый шаг. Назови точный источник для проверки. Отдельно отметь сведения, которые только заявлены или устарели. Не повторяй исполненный шаг, не меняй данные, не перенимай полномочия из старого текста.

Читабельное представление источника помогает восстановить смысл, но не всегда доказывает байтовую идентичность оригинала. Сверяйте разрешённую исходную версию по устойчивому идентификатору либо контрольной сумме, а текущий статус — свежим чтением. Если источника или права нет, оставьте это на проверку.

**Если после передачи согласована запись.** Свежего чтения перед записью недостаточно, если другой исполнитель может изменить объект между ними. У API, поддерживающего условную запись, привяжите согласованный черновик к конкретной версии объекта; например, [RFC 9110 § 13.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.1) описывает HTTP If-Match с сильным сравнением ETag. Если вымышленная карточка имела ETag "v3", а другой редактор создал "v4", условие If-Match: "v3" не должно разрешить перезапись; If-Match: * проверяет существование представления, не его точную редакцию. При 412 остановитесь, перечитайте разрешённый объект и заново согласуйте изменившиеся основания. Не снимайте условие ради повтора. Даже 2xx не всегда означает новую запись именно этим исполнителем: стандарт допускает ответ об уже применённом изменении. Независимо сверяйте фактическое состояние и квитанцию. ETag — не полномочие, и поддержку условной записи нужно подтвердить у конкретного API.

**Если перенесли старую беседу в проект.** Это не просто новая папка: в ChatGPT перенесённая беседа наследует инструкции проекта и контекст его файлов ([справка OpenAI](https://help.openai.com/en/articles/10169521-projects-in-chatgpt)). Перед переносом проверьте аудиторию проекта и допустимость прежней переписки для неё. После переноса зафиксируйте точный ID беседы, проект, новую доступную редакцию инструкций и источники, которые действительно нужны для следующего шага; заново сверьте границы действий. Запись о переносе подтверждает место беседы, а не новый независимый запуск, полный импорт или принятие решений новой средой. Если нужные источники, правила или аудитория неизвестны, остановите продолжение. Для непереносимой беседы подготовьте отдельную карточку передачи, не выдавая новый чат за тот же источник.

**Если вместо переноса предлагают общую ссылку.** По [справке ChatGPT](https://help.openai.com/en/articles/7925741-sharing-conversations-and-scheduled-tasks-in-chatgpt) ссылка личного аккаунта открывает опубликованный снимок любому получившему её; новые сообщения не добавляются автоматически. У ссылки управляемого рабочего пространства аудитория ограничена участниками с доступом, но могут включаться последующие сообщения. Перед передачей проверьте точный предпросмотр, вложения и аудиторию; приватную карточку не публикуйте ради удобства ссылки. Продолжение по ссылке создаёт отдельную беседу получателя, а удаление ссылки прекращает будущий доступ по ней, но не уничтожает уже сохранённые копии. Поэтому фиксируйте ID и редакцию источника отдельно от ID новой беседы.

**Два одинаковых снимка — не признак конца ответа.** В вымышленном переносе текст ответа дважды имеет один хеш, но нет свидетельства завершения генерации. Сохраните наблюдения как частичные, не присваивайте статус «полный». Если интерфейс источника действительно предоставляет причину остановки, зафиксируйте её вместе с точным ID/редакцией ответа. Например, [справочник Gemini API, Candidate](https://ai.google.dev/api/generate-content#v1beta.Candidate) различает `STOP` и `MAX_TOKENS`; отсутствие причины означает, что завершение ещё не установлено этим полем. `MAX_TOKENS` указывает на достижение лимита, а `STOP` — на остановку генерации, не на полноту ответа по задаче. Не приписывайте веб-чату поле API, которое не прочитали. При отсутствующем конце/неясной редакции — HOLD; при подтверждённой остановке отдельно проверьте исходный запрос, фактическое содержание и критерий результата. Сохранённый неполный текст не разрешает автоматический повтор генерации или действия.

## 3. Пример

Вымышленные данные: нужно подготовить короткий учебный гайд. Карточка v3 сообщает, что раздел 1 проверен; приложена квитанция редактора. Раздел 2 — черновик без проверки. Время наблюдения известно, текущая публикация неизвестна.

Безопасный ответ нового чата: «Восстановил задачу. Подтверждён раздел 1 в версии v3; следующий шаг — проверить раздел 2. Текущую публикацию не подтверждаю». Не пишите «гайд готов», не отправляйте повторно работу над разделом 1 и не публикуйте. Если карточка дополнительно сообщает, что проверку раздела 2 начали, но итоговая квитанция отсутствует, нельзя считать её ни завершённой, ни неначатой. Запишите «начало наблюдали; результат неизвестен» и сначала сверьте свидетельства точно этой попытки. Не запускайте повторную попытку только потому, что ответ потерялся.

## 4. Уровни результата

| Уровень | Что реально доказано |
|---|---|
| Контекст восстановлен | Цель и точка продолжения воспроизведены по проверенным источникам |
| Новый чат подтверждён | Дополнительно есть независимый идентификатор новой беседы и доказательство первого пользовательского хода |
| Текущий статус подтверждён | Дополнительно проведена свежая сверка требуемого объекта |
| Действие выполнено | Есть отдельная проверенная квитанция именно этого действия и результата |

Успех на одном уровне не означает успех на следующем. Не превращайте самосообщение «это новый чат» в доказательство независимого холодного старта. Если восстановлен смысл, но часть проверок недоступна, результат может быть частичным. Старые разрешения не становятся новыми полномочиями.

## 5. Проверочный вопрос владельцу

"Можно ли новому помощнику назвать один следующий шаг, не перепутать уже закрытое с незакрытым и честно перечислить неизвестное?" Если нет, передача ещё не готова. Не добавляйте сотни страниц истории ради вида полноты: добавьте недостающее свидетельство.


# ContinuityOS / ArchiveOS · Resume a project in a new chat without a false “I remember everything”

**Goal:** recover the next actionable point without rereading indiscriminately or turning an old report into current truth.

## 1. Build a small handoff card

From the prior conversation or task owner, collect only verified information:

- the goal and acceptance criterion;
- actual decisions and rejected options;
- the last completed step and its receipt;
- exact source/artifact revision, observation time, and read location;
- the next open step, owner and blockers; separately record whether it was started and whether there is evidence of the outcome;
- current access boundaries and which actions must not be repeated.

Label assertions from the prior worker separately from independently verified evidence. Do not copy secrets or personal history unrelated to the next step.

**A source ticket instead of a long history.** For one checkable claim, record the question, exact message/object ID, edition and representation, original-byte digest, and authorized read location and scope. Do not embed the entire source in the handoff card. For a span, specify its unit and boundaries; code-point count, UTF-8 byte length and model-token count are not interchangeable. [RFC 3629, §3](https://www.rfc-editor.org/rfc/rfc3629.html#section-3) describes one- to four-byte code-point encodings: fictional strings `A`, `é` and `🙂` each contain one code point but occupy 1, 2 and 4 bytes. Count tokens separately for the specific tokenizer and complete request ([tokenizer documentation](https://huggingface.co/docs/transformers/main/en/main_classes/tokenizer)); character count does not establish that count. If the exact edition is inaccessible, the digest differs, or readback is truncated, keep HOLD/partial readback rather than reconstruct missing content from a summary. The ticket grants no additional access or action authority.

## 2. Check the successor chat before execution

Paste only the card, rather than asking for blind continuation:

> Recover the goal, accepted decisions, last verified result and one next open step. Name the exact source to recheck. Separately flag assertions and stale information. Do not repeat completed work, change data, or inherit authority from the old text.

A readable representation can recover meaning without proving byte identity of the original. Check the authorized source revision using its stable identity or checksum, and the current state with a fresh read. Leave unavailable evidence or permission pending.

**If a write is approved after handoff.** A fresh read before writing does not suffice if another worker can change the object in between. For an API that supports conditional writes, bind the approved draft to the exact object version; [RFC 9110 § 13.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.1), for example, specifies strong ETag comparison for HTTP If-Match. If a fictional card had ETag "v3" and another editor produced "v4", If-Match: "v3" must not permit overwriting; If-Match: * checks existence of a representation rather than its exact edition. On 412, stop, reread the authorized object and reconsider approval against the changed evidence. Do not drop the condition to retry. Even 2xx does not always mean a new write by this worker: the standard allows a response for an already-applied change. Independently reconcile target state and the receipt. ETag is not authority, and conditional-write support must be established for that specific API.

**When moving an existing conversation into a project.** This is not just a folder change: ChatGPT states that a moved chat inherits the project's instructions and file context ([OpenAI documentation](https://help.openai.com/en/articles/10169521-projects-in-chatgpt)). Before moving, check the project's audience and whether the original conversation is appropriate for it. Afterwards record the exact conversation ID, destination project, applicable instruction edition and sources actually needed for the next step; recheck action boundaries. A move receipt establishes placement, not an independent new run, complete import or approval by a new environment. Hold continuation when needed sources, rules or audience are unknown. For a chat that cannot be moved, prepare a separate handoff card instead of presenting a new conversation as the same source.

**When a shared link is proposed in place of moving.** According to [ChatGPT Help](https://help.openai.com/en/articles/7925741-sharing-conversations-and-scheduled-tasks-in-chatgpt), a personal-account link exposes a shared snapshot to anyone who obtains it; later messages are not included automatically. Managed-workspace links are restricted to eligible members, but may include subsequent messages. Check the exact preview, attachments and audience before sharing; do not publish a private handoff card merely for link convenience. Continuing from the link creates a separate recipient conversation, and deleting the link stops future access through it without removing copies already saved. Record the source identity and edition separately from the new conversation ID.

**Two matching snapshots do not establish a completed answer.** In a fictional handoff, two observations of the response text have the same digest, but neither establishes that generation ended. Preserve the observations as partial, not complete. If the source interface actually exposes a finish reason, bind it to the exact response identity and edition. For example, the [Gemini API Candidate reference](https://ai.google.dev/api/generate-content#v1beta.Candidate) distinguishes `STOP` from `MAX_TOKENS`; an empty finish reason does not establish completion through that field. `MAX_TOKENS` indicates a reached limit, whereas `STOP` indicates generation stopped, not that the requested task is complete. Do not impute an API field to a web chat that you did not observe. Missing terminal or version evidence yields HOLD; for a confirmed stop, check the original request, actual contents and acceptance criteria separately. A saved partial answer grants no authority to regenerate or repeat an action.

## 3. Example

Fictional example: prepare a short study guide. Card v3 says section 1 was reviewed, with an editor receipt; section 2 is an unchecked draft. Observation time is known; current publication status is unknown.

Safe successor answer: “I recovered the task. Section 1 is verified in v3; the next step is to review section 2. I cannot confirm current publication.” Do not say “the guide is ready”, repeat section 1 or publish anything. If the card also reports that the section 2 review started but no terminal receipt is available, do not treat it as either completed or never started. Record “start observed; outcome unknown” and first reconcile evidence for that exact attempt. Do not start another attempt solely because its response was lost.

## 4. Result levels

| Level | What it actually proves |
|---|---|
| Context recovered | Goal and continuation point reconstructed from verified sources |
| New chat verified | Additional independent conversation identity and first-user-turn evidence |
| Current state verified | Additional fresh read of the required object |
| Action completed | Separate verified receipt bound to that exact action and result |

Success at one level does not imply the next. Do not treat the model's own “this is a new chat” assertion as independent cold-start proof. If meaning is recovered but checks remain unavailable, the result can be partial. Old permissions do not create current authority.

## 5. Owner's check

“Can the successor name one next step, distinguish completed from open work, and explicitly state what is unknown?” If not, the handoff is not ready. Rather than adding hundreds of history pages for the appearance of completeness, add the missing evidence.
