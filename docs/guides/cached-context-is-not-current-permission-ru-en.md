# ContinuityOS: сохранённый контекст не продлевает разрешение / Saved context does not extend permission

## Русский

Память помогает не перечитывать материалы, но не заменяет действующее разрешение владельца. Даже если задача продолжается в том же чате, перед следующим действием нужно сверить его с текущими ограничениями. Если разрешение отозвано, прежняя карточка задачи и сохранённый контекст остаются историей, а не основанием завершить начатое действие.

Учебная ситуация: в 10:00 владелец разрешил редактировать вымышленную таблицу; помощник сохранил эту инструкцию. В 10:05 владелец изменил правило: только чтение. В 10:06 помощник дошёл до очередной правки. Остановите правку, даже если запись памяти об отзыве намечена на конец этапа. Если текущую версию правила нельзя проверить, также остановите правку. Отдельное чтение допустимо только при подтверждённом действующем разрешении на чтение.

При отзыве доступа к подключённому сервису отделяйте распоряжение владельца, остановку исполнителя и технический отзыв доступа. По [RFC 7009, §2.1–2.2](https://www.rfc-editor.org/rfc/rfc7009#section-2.2) OAuth-сервис может ответить HTTP 200 как на успешный отзыв, так и на уже недействительный токен; распространение отзыва между серверами может задержаться, а охват связанных токенов зависит от политики сервиса. Остановите запрещённое действие сразу, независимо от ответа сервиса. Не используйте отозванный токен для проверки и не восстанавливайте доступ автоматически; при необходимости сверяйте состояние через разрешённый интерфейс администратора. Отдельно отмечайте, что техническое завершение отзыва пока не установлено.

Проверка перед следующим шагом:
- Что именно собираемся сделать и с каким объектом?
- Какое разрешение действует сейчас, а не при начале задачи?
- Не было ли отзыва или сужения области разрешения?
- Если текущий ответ недоступен или противоречив, отметьте HOLD и зафиксируйте незавершённый шаг.

Не стирайте исторические записи ради обновления разрешения. Это учебный порядок проверки, не описание реализованной защиты или работающего механизма отзыва.

## English

Saved context avoids rereading material; it cannot replace the owner's current permission. Even in an uninterrupted chat, check the next action against current limits. After a revocation, the earlier task card and cached context remain history, not a reason to finish an earlier action.

Fictional example: at 10:00 an owner allowed editing a sample spreadsheet; the assistant saved that instruction. At 10:05 the owner changed the rule to read-only. At 10:06 the assistant reached the next edit. Hold that edit even if the memory update is planned for the end of the phase. If the current rule cannot be checked, hold the edit as well. A separate read is allowed only when current read permission is confirmed.

When withdrawing access to a connected service, distinguish the owner's instruction, the worker stopping and technical credential revocation. Under [RFC 7009, §§2.1–2.2](https://www.rfc-editor.org/rfc/rfc7009#section-2.2), an OAuth revocation endpoint can return HTTP 200 for either a successfully revoked or an already invalid token; revocation propagation may lag across servers, and related-token coverage depends on service policy. Stop the prohibited action immediately regardless of the service response. Do not reuse the revoked token to test access or silently reauthorize; if needed, use an authorized administrative status interface. Record technical revocation completion separately as unknown when unverified.

Before the next step, record the action and object, the current permission, any revocation or narrowing, and HOLD if the current answer is unavailable or contradictory. Preserve historical records. This is a teaching checklist, not a claim about implemented protection or a working revocation mechanism.
