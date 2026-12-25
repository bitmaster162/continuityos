# ContinuityOS · Проверьте порядок задач до продолжения / Check task dependencies before continuing

## Русский

Это вымышленное учебное упражнение, не проверка работы реального планировщика. Оно помогает отличить аккуратный список задач от плана, в котором можно обосновать следующий шаг.

### Что нужно записать

Для каждого шага укажите устойчивую метку, ожидаемый результат и обязательные предпосылки. Сохраните исходную редакцию плана. Стрелка «A → B» здесь означает: результат A должен быть проверен до начала B. Это не утверждение, что A уже выполнен.

### Разберите три карточки до сверки

| Шаг | Ожидаемый результат | Обязательная предпосылка |
|---|---|---|
| A | Проверен учебный источник | Нет |
| B | Подготовлен черновик | A |
| C | Проверен черновик | B |

1. Какой порядок допускают эти предпосылки?
2. В новой записи для A появляется предпосылка C, а для B и C всё остаётся прежним. Можно ли начать какой-либо шаг, если все три ещё не выполнены?
3. Исходная карточка B требует A. Позже человек говорит, что A больше не нужен, но новой согласованной редакции нет. Что нужно сохранить и что сверить?

Запишите ответы, основания и неизвестное, не меняя ни одной карточки.

<details>
<summary>Сверка после самостоятельной попытки</summary>

1. A → B → C задаёт возможный порядок, но не подтверждает выполнения A или готовности всего проекта.
2. Если все три условия обязательны для одной редакции, получается замкнутая цепочка A → B → C → A. Ни у одного шага нет выполненной предпосылки. Не угадывайте, какую связь убрать: отметьте конфликт и передайте его владельцу плана.
3. Сохраните исходную карточку и новую предложенную связь отдельно. Нужна подтверждённая редакция с изменившимся условием и её основание; сообщение о возможности изменения не заменяет саму редакцию.

</details>

Повторяющаяся работа может быть нормальной, если явно разделены разные проходы и их результаты. Не путайте это с циклом обязательных предпосылок, которые должны быть выполнены в одном и том же проходе.

Если B ссылается на X, а карточки X нет, отметьте отсутствующую предпосылку до сортировки. Например, Python TopologicalSorter автоматически добавляет неизвестный узел-предшественник без собственных зависимостей: это не подтверждает существование задачи X и не разрешает B. Если в циклическом плане есть независимый шаг D без предпосылок, выделите его как кандидата к отдельной проверке, а не блокируйте весь план; сам факт готовности узла не подтверждает результат или полномочия. [Документация graphlib](https://docs.python.org/3.14/library/graphlib.html#graphlib.TopologicalSorter.add).

### Короткая карточка проверки

Редакция плана: ___  
Шаг и ожидаемый результат: ___  
Обязательная предпосылка и её подтверждение: ___  
Какая связь неизвестна, противоречива или изменилась: ___  
Объяснение возможного порядка: ___  
Следующий шаг, который можно предложить владельцу: ___

Согласованный порядок не является доказательством выполнения, причинного объяснения или разрешения на действие. Если связь не подтверждена или существует конфликт, оставьте действие на HOLD. Учебная задача не измеряет надёжность продукта или навык человека.

## English

This is a fictional practice exercise, not a test of a real scheduler. It helps distinguish a tidy task list from a plan that supports an accountable next step.

### What to record

Give each step a stable label, expected result and mandatory prerequisites. Retain the original plan edition. Here, an arrow “A → B” means that A's result must be verified before B starts. It does not assert that A is complete.

### Review three cards before opening the key

| Step | Expected result | Mandatory prerequisite |
|---|---|---|
| A | Study source verified | None |
| B | Draft prepared | A |
| C | Draft reviewed | B |

1. What order does this set of prerequisites allow?
2. A revised entry gives A prerequisite C, with B and C unchanged. Can any step start if all three are still incomplete?
3. The original B card requires A. A person later says A is no longer needed, but no agreed revised plan exists. What should be preserved and checked?

Write your answers, reasons and unknowns without changing the cards.

<details>
<summary>Check after your independent attempt</summary>

1. A → B → C is a possible order, not proof of A's completion or the project's readiness.
2. If all three conditions are mandatory in the same edition, they form a cycle, A → B → C → A. No step has a completed prerequisite. Do not guess which dependency to remove: flag the conflict for the plan owner.
3. Preserve the original card and the proposed changed dependency separately. Obtain the confirmed revision and the basis for the change; a suggestion to revise is not the revision itself.

</details>

Repeated work can be valid when separate passes and their outputs are explicit. Do not confuse that with a cycle of mandatory prerequisites that must all be satisfied in one pass.

If B names X as a prerequisite but no X card exists, flag the missing prerequisite before sorting. Python's TopologicalSorter, for example, inserts an unknown predecessor as a node with no prerequisites; that does not prove X exists or authorize B. If the cyclic plan also contains an independent step D with no prerequisites, surface D for separate checks rather than holding the whole plan. A ready node still does not establish a result or permission. [graphlib documentation](https://docs.python.org/3.14/library/graphlib.html#graphlib.TopologicalSorter.add).

### Compact review card

Plan edition: ___  
Step and expected result: ___  
Mandatory prerequisite and confirming evidence: ___  
Unknown, conflicting or changed dependency: ___  
Reason for proposed ordering: ___  
Next step to propose to the owner: ___

Consistent ordering is not evidence of execution, causal explanation or authority to act. If a dependency is unsupported or conflicting, leave the action on HOLD. This practice task does not measure product reliability or a person's skill.
