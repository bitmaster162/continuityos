# Execution receipts: start, exit, and effect

An educational design note for building reliable asynchronous agents and integrations. It describes a verification pattern, not the guarantees or deployment status of a particular implementation.

## Three independent observations

| Observation | What it can establish | What it cannot establish |
| --- | --- | --- |
| Durable start marker | The operation crossed a recorded invocation boundary. | The worker necessarily began, completed, or changed a remote system. |
| Confirmed process-exit receipt | The process ended with a recorded exit status. | The intended external effect happened, or did not happen. |
| Verified effect receipt | An authoritative destination reports a final outcome for the exact operation. | Anything about another operation or target outside its scope. |

A marker written before dispatch is not proof of successful dispatch. A missing marker is not automatically proof that no attempt occurred. A zero exit status is normally a process-level success signal; a nonzero status or timeout may occur after an effect. Neither is sufficient to establish an external outcome.

## Example: submitting a report to a demonstration catalog

Suppose a worker sends a generated report to a test catalog, then loses its connection before recording the catalog response.

A teaching receipt might say:

```json
{
  "operation_id": "demo-report-001",
  "start_marker_present": true,
  "process_exit_confirmed": false,
  "external_effect": "UNKNOWN",
  "automatic_retry_authorized": false
}
```

This is an illustrative schema, not a ContinuityOS API contract. Unknown means unverified, not absent.

| Evidence available | Safe claim |
| --- | --- |
| Start marker only, no independent receipt | Invocation boundary recorded; effect unknown. |
| Exit status 0, no destination receipt | Process exited; effect unknown. |
| Nonzero exit, destination confirms this report was stored | Process failed or reported an error; storage effect confirmed independently. |
| Destination reports a final, exact rejection and guarantees no effect | No effect confirmed for that operation, subject to the provider's stated scope. |
| Destination evidence missing, stale, or mismatched | Hold; do not claim success or automatically repeat. |

## Retry policy

1. Before an effectful operation, allocate a durable, stable operation identity. Bind the intended target and version, canonical payload digest, and relevant authorization to it.
2. Record the invocation boundary and process-exit evidence separately from the effect evidence.
3. Reconcile ambiguous outcomes against the destination's authoritative, independently read record. Check the same operation identity, target, payload binding, and final state.
4. If the result is unknown, keep that status and withhold automatic retry. Do not mint a new identity merely to repeat an unresolved operation.
5. Permit a retry only under an explicit policy: either the original operation is proven not to have taken effect, or a verified idempotency contract covers the same logical operation, identity, intent, scope, and relevant retention window. Authorization and retry budgets still apply.

Durable local bookkeeping does not by itself make a remote operation idempotent. A request identifier is useful only if the destination's contract gives it the required semantics. A transport acknowledgment, an HTTP response, or a process exit should be interpreted according to the exact contract rather than treated as a universal effect receipt.

A useful acceptance exercise is to simulate loss of the response both before and after a harmless fixture effect, reuse the exact operation identifier under the chosen policy, and check that uncertain results cannot authorize another effect. Also test a mismatched payload and a stale receipt. Synthetic tests validate the design conditions; they do not prove a production transport or provider.

## References and related reading

- [Python subprocess documentation: CompletedProcess.returncode](https://docs.python.org/3/library/subprocess.html#subprocess.CompletedProcess.returncode) — child-process exit status.
- [RFC 9110, section 9.2.2: Idempotent Methods](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2) — limits on automatic HTTP retries.
- [AWS Builders' Library: Making retries safe with idempotent APIs](https://aws.amazon.com/builders-library/making-retries-safe-with-idempotent-APIs/) — request identity and semantic equivalence.
- Related ContinuityOS concepts: [Completion Claim Gate](COMPLETION_CLAIM_GATE_V1.md), [Durable Human Approval Replay Guard](R18_DURABLE_APPROVAL_REPLAY.md). Those documents describe their own specific contracts; this note is a general teaching aid.

## Кратко по-русски

Маркер запуска, подтверждённый выход процесса и независимо подтверждённый внешний результат — разные свидетельства. Даже код выхода 0 не доказывает сохранение отчёта, а ошибка не доказывает, что запись не произошла. Если результат неопределён, сохраняем UNKNOWN и не повторяем действие автоматически. Для безопасного повтора нужны точное связывание операции и цели, подтверждённый контракт идемпотентности либо доказанное отсутствие эффекта, а также действующее разрешение. Проверка на искусственных примерах не доказывает рабочий production-контракт.
