/* Approved-path experiment with laboratory pins, NOT production H3 admission. */
#include "h3_probe_common.h"
#include <stdio.h>
#include <string.h>
#include <strsafe.h>

typedef struct LabBindingState {
    RPC_BINDING_HANDLE binding;
    BYTE nonce[32];
    int proof_verified;
} LabBindingState;

typedef struct LabObservation {
    RPC_STATUS rpc_status;
    unsigned long application_bytes_attempted;
    unsigned long application_bytes_acknowledged;
    unsigned long challenge_count;
    int proof_verified;
} LabObservation;

static DWORD WINAPI watchdog(void *unused)
{
    (void)unused;
    Sleep(20000);
    /* RPC's local transport does not enforce RPC_C_OPT_CALL_TIMEOUT. */
    fputs("{\"event\":\"error\",\"reason\":\"PROCESS_DEADLINE\"}\n", stdout);
    fflush(stdout);
    ExitProcess(30);
    return 0;
}

static int emit_result(const char *verdict, const char *reason, const LabObservation *observation, int exit_code)
{
    printf("{\"event\":\"result\",\"verdict\":\"%s\",\"reason\":\"%s\","
        "\"rpc_status\":%lu,\"application_bytes_attempted\":%lu,"
        "\"application_bytes_acknowledged\":%lu,\"challenge_count\":%lu,"
        "\"proof_verified\":%s,\"production_admitted\":false}\n", verdict, reason,
        observation->rpc_status, observation->application_bytes_attempted,
        observation->application_bytes_acknowledged, observation->challenge_count,
        observation->proof_verified ? "true" : "false");
    fflush(stdout);
    return exit_code;
}

static int import_pin(const wchar_t *path, BCRYPT_ALG_HANDLE *algorithm, BCRYPT_KEY_HANDLE *key)
{
    BYTE blob[LAB_PUBLIC_BYTES];
    BCRYPT_ECCKEY_BLOB header;
    LARGE_INTEGER size;
    DWORD bytes_read = 0;
    int valid = 0;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    BY_HANDLE_FILE_INFORMATION info;
    if (file == INVALID_HANDLE_VALUE) return 0;
    if (GetFileInformationByHandle(file, &info)
            && !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            && GetFileSizeEx(file, &size) && size.QuadPart == LAB_PUBLIC_BYTES
            && ReadFile(file, blob, sizeof(blob), &bytes_read, NULL)
            && bytes_read == sizeof(blob)) valid = 1;
    CloseHandle(file);
    if (!valid) return 0;
    memcpy(&header, blob, sizeof(header));
    if (header.dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || header.cbKey != 32) return 0;
    if (BCryptOpenAlgorithmProvider(algorithm, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) < 0) return 0;
    if (BCryptImportKeyPair(*algorithm, NULL, BCRYPT_ECCPUBLIC_BLOB,
            key, blob, sizeof(blob), 0) < 0) {
        BCryptCloseAlgorithmProvider(*algorithm, 0);
        *algorithm = NULL;
        return 0;
    }
    return 1;
}

/* The nonce and proof state live inside this binding's stack-owned state.
 * PID is a relay observation, NOT a cryptographic channel identifier. */
static const char *verify_proof(LabBindingState *state, BCRYPT_KEY_HANDLE key, const H3LabProof *proof)
{
    BYTE digest[32];
    BYTE empty_instance[16] = {0};
    state->proof_verified = 0;
    if (!lab_proof_digest(proof, digest)) return "HASH_FAILED";
    if (BCryptVerifySignature(key, NULL, digest, sizeof(digest),
            (PUCHAR)proof->signature, sizeof(proof->signature), 0) < 0) return "SIGNATURE_INVALID";
    if (proof->version != 1) return "PROOF_VERSION_MISMATCH";
    if (memcmp(proof->nonce, state->nonce, sizeof(state->nonce)) != 0) return "CHALLENGE_MISMATCH";
    if (memcmp(proof->installation, lab_installation, 16) != 0) return "INSTALLATION_MISMATCH";
    if (memcmp(proof->session, lab_session, 16) != 0) return "SESSION_MISMATCH";
    if (proof->epoch != 1) return "EPOCH_MISMATCH";
    if (memcmp(proof->instance, empty_instance, sizeof(empty_instance)) == 0) return "INSTANCE_MISSING";
    if (proof->client_pid != GetCurrentProcessId()) return "CALLER_PID_MISMATCH";
    state->proof_verified = 1;
    return NULL;
}

static const char *challenge(LabBindingState *state, BCRYPT_KEY_HANDLE key,
    H3LabProof *proof, LabObservation *observation, int verify)
{
    const char *reason;
    state->proof_verified = 0;
    observation->proof_verified = 0;
    ZeroMemory(proof, sizeof(*proof));
    SecureZeroMemory(state->nonce, sizeof(state->nonce));
    if (!lab_random(state->nonce, sizeof(state->nonce))) return "RNG_FAILED";
    observation->challenge_count += 1;
    observation->rpc_status = RPC_S_OK;
    RpcTryExcept {
        Rpc_Challenge(state->binding, state->nonce, proof);
    }
    RpcExcept(RpcExceptionFilter(RpcExceptionCode())) {
        observation->rpc_status = RpcExceptionCode();
    }
    RpcEndExcept
    if (observation->rpc_status != RPC_S_OK) return "RPC_CHALLENGE_FAILED";
    if (!verify) return "INDEPENDENT_PROOF_REQUIRED";
    reason = verify_proof(state, key, proof);
    observation->proof_verified = state->proof_verified;
    return reason;
}

static void clear_binding(LabBindingState *state)
{
    state->proof_verified = 0;
    SecureZeroMemory(state->nonce, sizeof(state->nonce));
    lab_close_binding(&state->binding);
}

static int wait_for_restart(const wchar_t *prefix)
{
    wchar_t ready_path[1024], continue_path[1024];
    HANDLE file;
    ULONGLONG deadline;
    if (FAILED(StringCchPrintfW(ready_path, ARRAYSIZE(ready_path), L"%s.ready", prefix))
            || FAILED(StringCchPrintfW(continue_path, ARRAYSIZE(continue_path), L"%s.continue", prefix))) return 0;
    /* A preexisting resume marker would make the restart test vacuous. */
    if (GetFileAttributesW(continue_path) != INVALID_FILE_ATTRIBUTES) return 0;
    file = CreateFileW(ready_path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    CloseHandle(file);
    fputs("{\"event\":\"proof_ready\",\"application_bytes_attempted\":0}\n", stdout);
    fflush(stdout);
    deadline = GetTickCount64() + 15000;
    while (GetTickCount64() < deadline) {
        if (GetFileAttributesW(continue_path) != INVALID_FILE_ATTRIBUTES) return 1;
        Sleep(20);
    }
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    LabBindingState first = {0}, second = {0};
    LabObservation observation = {0};
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    H3LabProof proof, earlier_proof;
    BYTE canary[LAB_CANARY_BYTES];
    const wchar_t *mode;
    const char *reason = NULL;
    HANDLE watchdog_thread;
    unsigned long acknowledged = 0;
    int result = 10;
    int wrong_sid;
    if ((argc != 5 && argc != 6) || wcscmp(argv[1], L"--lab") != 0 || !lab_endpoint_valid(argv[2]))
        return emit_result("ERROR", "LAB_ARGUMENTS_REQUIRED", &observation, 30);
    mode = argv[4];
    if (wcscmp(mode, L"verify") != 0 && wcscmp(mode, L"wrong_sid") != 0
            && wcscmp(mode, L"ssp_only") != 0 && wcscmp(mode, L"cross_binding") != 0
            && wcscmp(mode, L"pause_restart") != 0)
        return emit_result("ERROR", "UNKNOWN_LAB_MODE", &observation, 30);
    if ((wcscmp(mode, L"pause_restart") == 0) != (argc == 6))
        return emit_result("ERROR", "PAUSE_ARGUMENTS_INVALID", &observation, 30);
    watchdog_thread = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (watchdog_thread == NULL) return emit_result("ERROR", "DEADLINE_UNAVAILABLE", &observation, 30);
    CloseHandle(watchdog_thread);
    if (!import_pin(argv[3], &algorithm, &key))
        return emit_result("HOLD", "PUBLIC_PIN_INVALID", &observation, 10);
    wrong_sid = wcscmp(mode, L"wrong_sid") == 0;
    observation.rpc_status = lab_fast_bind(argv[2], wrong_sid, &first.binding);
    if (observation.rpc_status != RPC_S_OK) {
        reason = "RPC_BINDING_FAILED";
        goto done;
    }
    reason = challenge(&first, key, &proof, &observation, wcscmp(mode, L"ssp_only") != 0);
    if (reason != NULL) goto done;

    if (wcscmp(mode, L"cross_binding") == 0) {
        /* Fault injection: valid proof A is transplanted to a separately
         * initialized, live binding B in this SAME process. Both native
         * challenge round trips run; the client must reject A for B. */
        memcpy(&earlier_proof, &proof, sizeof(proof));
        observation.rpc_status = lab_fast_bind(argv[2], 0, &second.binding);
        if (observation.rpc_status != RPC_S_OK) {
            reason = "SECOND_BINDING_FAILED";
            goto done;
        }
        reason = challenge(&second, key, &proof, &observation, 1);
        if (reason != NULL) goto done;
        second.proof_verified = 0;
        reason = verify_proof(&second, key, &earlier_proof);
        observation.proof_verified = second.proof_verified;
        if (reason == NULL) {
            reason = "CROSS_BINDING_PROOF_ACCEPTED";
            result = 30;
        }
        goto done;
    }

    if (wcscmp(mode, L"pause_restart") == 0) {
        if (!wait_for_restart(argv[5])) {
            reason = "RESTART_COORDINATION_FAILED";
            result = 30;
            goto done;
        }
        /* Old proof is invalidated. No unbind/rebind/retry is allowed here.
         * A fresh challenge on the old fast binding must fail after restart. */
        reason = challenge(&first, key, &proof, &observation, 1);
        if (reason != NULL) goto done;
        /* If orchestration did not actually break the binding, fail the test
         * rather than manufacturing a successful restart denial. */
        reason = "OLD_BINDING_SURVIVED_RESTART";
        result = 30;
        goto done;
    }

    if (!first.proof_verified) {
        reason = "PROOF_REQUIRED";
        goto done;
    }
    memcpy(canary, lab_canary, sizeof(canary));
    /* Consume once BEFORE dispatch. A failed call is never replayed. */
    first.proof_verified = 0;
    observation.application_bytes_attempted = LAB_CANARY_BYTES;
    observation.rpc_status = RPC_S_OK;
    RpcTryExcept {
        acknowledged = Rpc_SyntheticCanary(first.binding, first.nonce, canary);
    }
    RpcExcept(RpcExceptionFilter(RpcExceptionCode())) {
        observation.rpc_status = RpcExceptionCode();
    }
    RpcEndExcept
    if (observation.rpc_status != RPC_S_OK) {
        reason = "CANARY_DELIVERY_UNKNOWN";
        goto done;
    }
    if (acknowledged != LAB_CANARY_BYTES) {
        reason = "CANARY_ACK_MISMATCH";
        goto done;
    }
    observation.application_bytes_acknowledged = acknowledged;
    reason = "FRESH_NATIVE_PROOF_AND_CANARY_ACK";
    result = 0;

done:
    clear_binding(&second);
    clear_binding(&first);
    if (key != NULL) BCryptDestroyKey(key);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    return emit_result(result == 0 ? "LAB_VERIFIED_CANARY_SENT" : result == 10 ? "HOLD" : "ERROR",
        reason != NULL ? reason : "UNKNOWN_FAILURE", &observation, result);
}
