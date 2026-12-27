# Как читать квитанцию Semantic Close v1.2 / Reading a Semantic Close v1.2 receipt

**RU.** Квитанция `ANTI_AMNESIA_CLOSE_RECEIPT_V1_2` в режиме `SHADOW` показывает результат пробной проверки. Даже при `WOULD_ACCEPT` проверка не закрывает задачу и не разрешает никаких действий.

**EN.** A `SHADOW` receipt with schema `ANTI_AMNESIA_CLOSE_RECEIPT_V1_2` reports a dry-run assessment. Even `WOULD_ACCEPT` does not close the task or authorize any action.

## 1. Входные данные / Check the input

**RU.** Сверьте `command.name=close` и `command.dry_run=true`. Допустимы пять классов работы только для чтения. Для вложенного результата v1.1 проверьте условия ниже. Класс `IMPLEMENTATION` выходит за эти рамки.

**EN.** Check for `command.name=close` and `command.dry_run=true`. Five read-only task classes are eligible. Check the conditions below on the nested v1.1 return. The `IMPLEMENTATION` class is outside this scope.

| Поле / Field | Условие / Condition |
|---|---|
| `work_order_binding.task_class` | `RESEARCH`, `AUDIT`, `TRANSPORT`, `CONTENT`, `OTHER` |
| `proposed_delta`, `git.required` | `[]`, `false` |
| `effects.effect_class` | `REVERSIBLE` |
| `effects.requested` | `capital_permission=DENY`. Остальные флаги / All other flags = `false`. |

[Условия v1.2 / v1.2 scope](ANTI_AMNESIA_SEMANTIC_CLOSE_V1_2.md#L28-L48) · [Проверка входа / Input checks](../continuityos/gate/semantic_close_v12.py#L119-L160) · [Пробный режим / Dry run](../continuityos/gate/semantic_close.py#L651-L657)

## 2. Решение / Read the decision

| `outcome` | `status` | Действие оператора / Operator response |
|---|---|---|
| `WOULD_HOLD` | `SHADOW_HOLD` | Остановитесь и разберите `errors`. / Stop and inspect `errors`. |
| `PENDING_HUMAN_APPROVAL` | `SHADOW_PENDING_HUMAN_APPROVAL` | Уточните основание запроса. Квитанция не подтверждает одобрение. / Check why approval was requested. This receipt does not establish approval. |
| `WOULD_ACCEPT_WITH_WARNINGS` | `SHADOW_ACCEPTABLE_WITH_WARNINGS` | Изучите `warnings` до передачи результата. / Review `warnings` before handoff. |
| `WOULD_ACCEPT` | `SHADOW_ACCEPTABLE` | Зафиксируйте только результат пробной проверки. / Record only the dry-run assessment. |

**RU.** В JSON Schema для полей заданы отдельные списки. Например, `WOULD_ACCEPT` вместе с `SHADOW_HOLD` проходит проверку двух списков, но Python-валидатор отклоняет такую квитанцию. Сохраните противоречие для разбора. Непустой список `errors` допустим только при `WOULD_HOLD` и обязателен для него. При отсутствии ошибок проверьте в `session_context_verification` поля `verified=true`, `session_context_verdict_status=SESSION_CONTEXT_PASS` и `effect_ceiling=READ_ONLY`.

**EN.** The JSON Schema lists the two fields independently. For example, `WOULD_ACCEPT` with `SHADOW_HOLD` satisfies both lists, but the Python validator rejects that receipt. Preserve the discrepancy for review. A nonempty `errors` list is required exactly for `WOULD_HOLD`. When there are no errors, check `session_context_verification` for `verified=true`, `session_context_verdict_status=SESSION_CONTEXT_PASS` and `effect_ceiling=READ_ONLY`.

[Схема / Schema · outcome](../continuityos/gate/schemas/anti_amnesia_close_receipt_v1_2.schema.json#L139-L149) · [status](../continuityos/gate/schemas/anti_amnesia_close_receipt_v1_2.schema.json#L359-L366) · [Контекст / Session](../continuityos/gate/semantic_close_v12.py#L675-L693) · [Проверка пары / Pair validation](../continuityos/gate/semantic_close_v12.py#L709-L727)

**RU.** Все четыре пары объявлены. Ветка ожидания человека требует `approval.required=true` во вложенной квитанции v1.1 при отсутствии ошибок. Ограничения v1.2 исключают перечисленные в v1.1 причины такого запроса. Для обычного пути v1.2 достижимость этой ветки не подтверждена.

**EN.** All four pairs are declared. The pending branch requires no errors and `approval.required=true` in the nested v1.1 receipt. The v1.2 input restrictions exclude the approval triggers listed in v1.1. Reachability of this branch on the ordinary v1.2 path remains unverified.

[Причины / Triggers](../continuityos/gate/semantic_close.py#L282-L290) · [Флаг / Flag](../continuityos/gate/semantic_close.py#L811-L825) · [Приоритет / Decision order](../continuityos/gate/semantic_close_v12.py#L538-L552)

## 3. Границы результата / Check the limits

**RU.** Проверьте `closed=false`, `enforced=false`, `live_state_modified=false` и `writes_performed=[]`. Пустой список не доказывает отсутствие дисковых операций. Для повторной проверки v1.1 программа создаёт временный каталог и записывает туда нормализованную копию входных данных.

**EN.** Check `closed=false`, `enforced=false`, `live_state_modified=false` and `writes_performed=[]`. An empty list does not establish zero disk I/O. To replay v1.1 validation, the program creates a temporary directory and writes a normalized copy of the input there.

[Поля квитанции / Receipt checks](../continuityos/gate/semantic_close_v12.py#L614-L629) · [Временный каталог / Temporary directory](../continuityos/gate/semantic_close_v12.py#L461-L473) · [Запись копии / Copy writes](../continuityos/gate/semantic_close_v12.py#L198-L212)

Статическая сверка исходников / Static source review · `ba124a40b206bce25f2d15ee6275911b3414b059`.
