# Менялся ли файл? / Did the file change?

ContinuityOS [0.10.4](../../continuityos/_version.py#L3) · `ba124a40b206bce25f2d15ee6275911b3414b059` · Ручная проверка / Manual review

**RU.** Вы проверили последний коммит и не нашли нужный файл в списке изменений. Можно ли сказать то же обо всём периоде? Проверьте каждый переход между версиями. Отсутствие событий в трассе ничего не говорит о полноте поиска. Например, при решении [OpenTelemetry `DROP`](https://github.com/open-telemetry/opentelemetry-specification/blob/7ebe673dafaf0309679b7a5cbab8f27738efe59d/specification/trace/sdk.md#L410-L411) события не записываются.

**EN.** The file is absent from the last commit’s change list. Can you say it stayed unchanged throughout the interval? Enumerate every revision transition first. An empty trace leaves gaps in the history. For example, OpenTelemetry’s `DROP` decision discards the span’s events.

## Правило / Rule

1. **RU.** До поиска задайте репозиторий, точный путь, начальную и конечную ревизии. Здесь история линейна. Начните с ревизии A. Проверьте каждый переход к следующему коммиту вплоть до C. Изменением считаем появление, удаление или смену типа, режима либо идентификатора объекта по этому пути.

   **EN.** Fix the repository, exact path and endpoints before searching. This history is linear. Include every parent → child pair after A through C. Count an addition, removal or change of type, mode or object ID at that path.

2. **RU.** Получите ожидаемые пары из истории родителей. Сверьте полные деревья и списки изменений. Каждую подтверждённую пару учтите один раз. Найденное изменение привяжите к конкретной паре. При отсутствии находок укажите, сколько пар проверено. Любой пробел оставляет поиск незавершённым.

   **EN.** Derive the expected pairs from commit parents. Compare complete trees with change lists. Count each verified pair once. Tie a finding to its pair. With no finding, state how many pairs were covered. Any gap leaves the search incomplete.

## Проверенный пример / Worked example

`A = db9ca6b6` · `B = ad1db1d0` · `C = 86cb0333`

[A → B](https://github.com/bitmaster162/continuityos/compare/db9ca6b6ecdcdc6f52945517e879def539d16e12...ad1db1d05392d714f3b1547e5c6bf8f847bbb101) добавил / added `docs/research/simulation-and-external-execution.ru-en.md` (**X**).

[B → C](https://github.com/bitmaster162/continuityos/compare/ad1db1d05392d714f3b1547e5c6bf8f847bbb101...86cb03333cc94e39866f2efc2524a4143e7cab19) добавил / added `docs/research/interrupted-attempt-review.ru-en.md`.

**Y** = `continuityos/gate/causal_spine.py`. Один и тот же объект Git во всех трёх деревьях / Same blob in all three trees · `7d27bcf803042316e8c8c41cf44634f05d8e180b`.

| Путь / Path | Проверено / Reviewed | Покрытие / Coverage | Вывод по поиску / Search decision |
|---|---|---:|---|
| X | B → C | 1/2 | `SEARCH_INCOMPLETE` |
| X | B → C дважды / twice | 1/2 | `SEARCH_INCOMPLETE` |
| X | A → B, B → C | 2/2 | `FOUND` |
| Y | A → B, B → C | 2/2 | `NO_MATERIAL_PIVOT_FOUND` |

**RU.** Формулировка для отчёта — «Файл Y не менялся в двух проверенных переходах (A, C]». В контрольном примере V1 → V2 → V1 сравнение крайних снимков даёт ноль различий, хотя файл менялся дважды.

**EN.** Report “Path Y was unchanged across the two verified transitions in (A, C].” In the control V1 → V2 → V1, the endpoints have zero differences even though the file changed twice.

## Квитанция для Y / Search receipt for Y

```json
{
  "search_id": "gate-file-review-86cb0333",
  "scope": "bitmaster162/continuityos (db9ca6b6ecdcdc6f52945517e879def539d16e12, 86cb03333cc94e39866f2efc2524a4143e7cab19] first-parent, continuityos/gate/causal_spine.py, any path entry change",
  "sources_checked": [
    {
      "source_system": "github",
      "object_id": "bitmaster162/continuityos",
      "revision_id": "ad1db1d05392d714f3b1547e5c6bf8f847bbb101",
      "sha256": null,
      "locator": "parent=db9ca6b6ecdcdc6f52945517e879def539d16e12"
    },
    {
      "source_system": "github",
      "object_id": "bitmaster162/continuityos",
      "revision_id": "86cb03333cc94e39866f2efc2524a4143e7cab19",
      "sha256": null,
      "locator": "parent=ad1db1d05392d714f3b1547e5c6bf8f847bbb101"
    }
  ],
  "completed": true,
  "completed_at": "2026-12-29T17:18:11Z"
}
```

**RU.** Мы заполнили `pivot_search` вручную. В `revision_id` указан коммит, в `locator` — его родитель. Проверяющий сверяет пары с заранее определённым списком. [Функция `is_complete()`](../../continuityos/gate/causal_spine.py#L120-L145) проверяет переданные сведения. Если оставить только B → C или дважды указать B → C, структура JSON по-прежнему соответствует схеме. Покрытие в обоих случаях — 1/2. Для `NO_MATERIAL_PIVOT_FOUND` нужны `pivot=null` и завершённый поиск. Происхождение и текущее состояние проверяются отдельно. Квитанция не даёт разрешений.

**EN.** This is a manually prepared `pivot_search` example. Each `revision_id` identifies a commit and `locator` names its parent. The reviewer checks the pairs against the predefined list. The receipt check validates supplied fields. Keeping B → C alone or listing it twice still satisfies the JSON schema. Both variants cover 1/2. `NO_MATERIAL_PIVOT_FOUND` requires `pivot=null` and a completed search. Origin and current state require separate evidence. This receipt grants no permissions.

[Источники / Evidence references](../../continuityos/gate/causal_spine.py#L68-L90) · [Решение / Decision](../../continuityos/gate/causal_spine.py#L413-L455) · [Схема / Schema](../../continuityos/causal_spine_schemas/causal_spine_v1.schema.json#L63-L74) · [Тесты / Tests](../../tests/test_causal_spine_v1.py#L148-L195) · [CausalBench](../../bench/causalbench.py#L146-L162)

**Границы / Scope.** Проверены два реальных перехода Git. Строки с частичным покрытием смоделированы. В четырёх синтетических примерах чужая ревизия, неверный родитель и неполное сравнение оставили поиск незавершённым. Возврат к исходной версии дал `FOUND`. Приложение и его тесты не запускались.

Two real Git transitions were checked. The partial coverage rows are simulated. In four synthetic controls an unrelated revision, a wrong parent and a truncated comparison left the search incomplete. A return to the original version yielded `FOUND`. The application and its tests were not run.
