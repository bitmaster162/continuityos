# PostgreSQL 17 · Готовность логических слотов / Logical slot readiness

**RU.** PASS в этой учебной памятке подтверждает одну предпосылку переключения. Само переключение требует отдельного разрешения.

**EN.** PASS in this educational checklist confirms one prerequisite. Failover requires separate authorization.

## 1. Настройки / Configuration

[§9.28.6](https://www.postgresql.org/docs/17/functions-admin.html) · [CREATE SUBSCRIPTION](https://www.postgresql.org/docs/17/sql-createsubscription.html) · [§47.2.3](https://www.postgresql.org/docs/17/logicaldecoding-explanation.html)

**RU.** Для слота, созданного вручную, проверьте, что параметр `failover` функции `pg_create_logical_replication_slot` имеет значение `true`. Если слот создаёт подписка, проверьте `CREATE SUBSCRIPTION … WITH (failover = true)`. При `create_slot = false` значения `failover` у существующего слота издателя и подписки должны совпадать.

**EN.** For a manually created slot, check that the `failover` parameter of `pg_create_logical_replication_slot` is `true`. If the subscription creates the slot, check `CREATE SUBSCRIPTION … WITH (failover = true)`. With `create_slot = false`, the existing publisher slot and the subscription must agree on `failover`.

**RU.** Для автоматической синхронизации на резервном сервере проверьте, что `primary_slot_name` указывает на физический слот основного сервера, `primary_conninfo` содержит действительный `dbname`, а `hot_standby_feedback` и `sync_replication_slots` включены. Копирование выполняется периодически и асинхронно.

**EN.** For automatic synchronization, verify that the standby’s `primary_slot_name` names a physical slot on the primary, `primary_conninfo` includes a valid `dbname`, and both `hot_standby_feedback` and `sync_replication_slots` are enabled. Slot copying is periodic and asynchronous.

## 2. Полнота и состояние / Coverage and state

[§29.3](https://www.postgresql.org/docs/17/logical-replication-failover.html) · [§51.55](https://www.postgresql.org/docs/17/catalog-pg-subscription-rel.html) · [§52.19](https://www.postgresql.org/docs/17/view-pg-replication-slots.html)

**RU.** На подписчике выберите подписки нужного издателя с включённым `failover`. Составьте полный непустой список имён их слотов. В каждой затронутой базе добавьте слоты синхронизации таблиц этих подписок только при завершённом копировании (`srsubstate = 'f'`).

**EN.** On the subscriber, list all named slots for the chosen publisher’s failover-enabled subscriptions. Require a complete, nonempty list. In each affected database, include their table synchronization slots only for finished table copies (`srsubstate = 'f'`).

**RU.** Перед переключением найдите на выбранном резервном сервере каждое ожидаемое имя в `pg_replication_slots`. Для каждой строки требуется `synced AND NOT temporary AND invalidation_reason IS NULL`. Пропуск, ложный результат или неполные данные означают HOLD.

**EN.** Before promotion, match every expected name against `pg_replication_slots` on the intended standby. Each row must satisfy `synced AND NOT temporary AND invalidation_reason IS NULL`. A missing name, false result or incomplete evidence means HOLD.

## 3. Доставка WAL и COMMIT / WAL delivery and COMMIT

[§19.6](https://www.postgresql.org/docs/17/runtime-config-replication.html) · [§19.5.1](https://www.postgresql.org/docs/17/runtime-config-wal.html)

**RU.** До передачи изменений подписчику резервный сервер должен получить и записать на диск соответствующий WAL. При включении его физического слота в `synchronized_standby_slots` на основном сервере отправитель логических изменений ждёт подтверждения от всех перечисленных слотов. Подтверждение COMMIT клиенту зависит отдельно от `synchronous_commit` и `synchronous_standby_names`. Копирование слотов до COMMIT не гарантировано.

**EN.** The standby must receive and flush the corresponding WAL before changes reach the subscriber. Listing its physical slot in `synchronized_standby_slots` on the primary makes the logical WAL sender wait for confirmation from every listed slot. Client acknowledgement of COMMIT depends separately on `synchronous_commit` and `synchronous_standby_names`. Slot synchronization offers no guarantee of copying slots before COMMIT.

## 4. Вымышленные примеры / Fictional examples

**RU.** Ожидаются `demo_a` и `demo_b`. Слоты копирования таблиц не требуются. Все найденные строки удовлетворяют условию из раздела 2. Остальные условия выполнены.

**EN.** Expect `demo_a` and `demo_b`. No table synchronization slots are required. Every observed row meets the condition in section 2. Other prerequisites hold.

| Найдено / Observed | Решение / Decision |
| --- | --- |
| `demo_a`, `demo_b` | PASS · Оба имени найдены / Both names are present |
| `demo_a` | HOLD · Нет `demo_b` / Missing `demo_b` |
| `demo_a`, `demo_c` | HOLD · Число совпало. Нет `demo_b` / Count matches, `demo_b` is missing |
| `demo_a`, `demo_b`, `demo_c` | HOLD до уточнения роли `demo_c`. PASS, если он вне области проверки / HOLD pending review of `demo_c`. PASS if confirmed unrelated |

**RU.** Приостановка из-за лишнего слота с неясной ролью — мера предосторожности этой памятки. PostgreSQL допускает слоты других подписок.

**EN.** Holding an unexplained extra slot for review is a checklist precaution. PostgreSQL permits slots for other subscriptions.
