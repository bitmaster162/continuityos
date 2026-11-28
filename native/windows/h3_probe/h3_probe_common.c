#include "h3_probe_common.h"

#include <stdint.h>
#include <string.h>

#ifndef RPC_QUERY_IS_CLIENT_LOCAL
#error The native lab requires RPC_QUERY_IS_CLIENT_LOCAL; no identity fallback is permitted.
#endif

const BYTE lab_installation[16] = {
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
};
const BYTE lab_session[16] = {
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
};
const BYTE lab_canary[LAB_CANARY_BYTES] = {
    'H', '3', '_', 'N', 'A', 'T', 'I', 'V', 'E', '_', 'L', 'A', 'B', '_',
    'S', 'Y', 'N', 'T', 'H', 'E', 'T', 'I', 'C', '_', 'C', 'A', 'N', 'A',
    'R', 'Y', '!', '!'
};

static const BYTE lab_proof_domain[] =
    "continuityos.h3.native-lab.challenge/v1|"
    "37446b12-8f76-46b8-bc85-12e13836fc90|1.0|";

static int lab_nt_success(NTSTATUS status)
{
    return status >= 0;
}

static RPC_STATUS lab_last_error_status(void)
{
    DWORD error = GetLastError();
    /* A failed helper must never accidentally return RPC_S_OK. */
    return error == ERROR_SUCCESS ? RPC_S_CALL_FAILED : (RPC_STATUS)error;
}

int lab_sha256(const BYTE *data, ULONG length, BYTE out[32])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BYTE *object = NULL;
    ULONG object_length = 0;
    ULONG digest_length = 0;
    ULONG copied = 0;
    int success = 0;

    if (out == NULL || (length != 0 && data == NULL)) {
        return 0;
    }
    SecureZeroMemory(out, 32);
    if (!lab_nt_success(BCryptOpenAlgorithmProvider(
            &algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
        goto cleanup;
    }
    if (!lab_nt_success(BCryptGetProperty(
            algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&object_length,
            (ULONG)sizeof(object_length), &copied, 0)) ||
        copied != sizeof(object_length) || object_length == 0 ||
        object_length > LAB_MAX_ALLOCATION) {
        goto cleanup;
    }
    if (!lab_nt_success(BCryptGetProperty(
            algorithm, BCRYPT_HASH_LENGTH, (PUCHAR)&digest_length,
            (ULONG)sizeof(digest_length), &copied, 0)) ||
        copied != sizeof(digest_length) || digest_length != 32) {
        goto cleanup;
    }
    object = (BYTE *)HeapAlloc(GetProcessHeap(), 0, object_length);
    if (object == NULL) {
        goto cleanup;
    }
    if (!lab_nt_success(BCryptCreateHash(
            algorithm, &hash, object, object_length, NULL, 0, 0))) {
        goto cleanup;
    }
    if (length != 0 && !lab_nt_success(BCryptHashData(
            hash, (PUCHAR)data, length, 0))) {
        goto cleanup;
    }
    if (!lab_nt_success(BCryptFinishHash(hash, out, 32, 0))) {
        goto cleanup;
    }
    success = 1;

cleanup:
    if (hash != NULL) {
        (void)BCryptDestroyHash(hash);
    }
    if (object != NULL) {
        SecureZeroMemory(object, object_length);
        (void)HeapFree(GetProcessHeap(), 0, object);
    }
    if (algorithm != NULL) {
        (void)BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    if (!success) {
        SecureZeroMemory(out, 32);
    }
    return success;
}

void lab_hex(const BYTE *data, size_t length, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t index;

    if (out == NULL) {
        return;
    }
    out[0] = '\0';
    if ((length != 0 && data == NULL) || length > (SIZE_MAX - 1) / 2) {
        return;
    }
    for (index = 0; index < length; ++index) {
        out[index * 2] = digits[data[index] >> 4];
        out[index * 2 + 1] = digits[data[index] & 0x0f];
    }
    out[length * 2] = '\0';
}

int lab_random(BYTE *out, ULONG length)
{
    if (out == NULL) {
        return 0;
    }
    if (length == 0) {
        return 1;
    }
    if (!lab_nt_success(BCryptGenRandom(
            NULL, out, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        SecureZeroMemory(out, length);
        return 0;
    }
    return 1;
}

static void lab_store_u32_le(BYTE out[4], ULONG value)
{
    unsigned int index;
    for (index = 0; index < 4; ++index) {
        out[index] = (BYTE)(value >> (index * 8));
    }
}

static void lab_store_u64_le(BYTE out[8], ULONGLONG value)
{
    unsigned int index;
    for (index = 0; index < 8; ++index) {
        out[index] = (BYTE)(value >> (index * 8));
    }
}

int lab_proof_digest(const H3LabProof *proof, BYTE out[32])
{
    /* 4 + 32 + 16 + 16 + 8 + 16 + 4 bytes after the non-NUL domain. */
    BYTE transcript[sizeof(lab_proof_domain) - 1 + 96];
    BYTE *cursor = transcript;

    if (proof == NULL || out == NULL) {
        return 0;
    }
    memcpy(cursor, lab_proof_domain, sizeof(lab_proof_domain) - 1);
    cursor += sizeof(lab_proof_domain) - 1;
    lab_store_u32_le(cursor, proof->version);
    cursor += 4;
    memcpy(cursor, proof->nonce, sizeof(proof->nonce));
    cursor += sizeof(proof->nonce);
    memcpy(cursor, proof->installation, sizeof(proof->installation));
    cursor += sizeof(proof->installation);
    memcpy(cursor, proof->session, sizeof(proof->session));
    cursor += sizeof(proof->session);
    lab_store_u64_le(cursor, proof->epoch);
    cursor += 8;
    memcpy(cursor, proof->instance, sizeof(proof->instance));
    cursor += sizeof(proof->instance);
    lab_store_u32_le(cursor, proof->client_pid);
    return lab_sha256(transcript, (ULONG)sizeof(transcript), out);
}

int lab_current_sid(BYTE *buffer, DWORD capacity, PSID *out)
{
    HANDLE token = NULL;
    TOKEN_USER *user = NULL;
    DWORD required = 0;
    DWORD sid_length = 0;
    DWORD error = ERROR_SUCCESS;
    int success = 0;

    if (out == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *out = NULL;
    if (buffer == NULL || capacity == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        error = GetLastError();
        goto cleanup;
    }
    if (GetTokenInformation(token, TokenUser, NULL, 0, &required) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
        required == 0 || required > LAB_MAX_ALLOCATION) {
        error = ERROR_INVALID_DATA;
        goto cleanup;
    }
    user = (TOKEN_USER *)HeapAlloc(GetProcessHeap(), 0, required);
    if (user == NULL) {
        error = ERROR_NOT_ENOUGH_MEMORY;
        goto cleanup;
    }
    if (!GetTokenInformation(token, TokenUser, user, required, &required)) {
        error = GetLastError();
        goto cleanup;
    }
    if (!IsValidSid(user->User.Sid)) {
        error = ERROR_INVALID_SID;
        goto cleanup;
    }
    sid_length = GetLengthSid(user->User.Sid);
    if (sid_length == 0 || sid_length > SECURITY_MAX_SID_SIZE) {
        error = ERROR_INVALID_SID;
        goto cleanup;
    }
    if (sid_length > capacity) {
        error = ERROR_INSUFFICIENT_BUFFER;
        goto cleanup;
    }
    if (!CopySid(capacity, buffer, user->User.Sid)) {
        error = GetLastError();
        goto cleanup;
    }
    *out = buffer;
    success = 1;

cleanup:
    if (user != NULL) {
        (void)HeapFree(GetProcessHeap(), 0, user);
    }
    if (token != NULL) {
        (void)CloseHandle(token);
    }
    if (!success && error == ERROR_SUCCESS) {
        error = ERROR_GEN_FAILURE;
    }
    SetLastError(success ? ERROR_SUCCESS : error);
    return success;
}

int lab_endpoint_valid(const wchar_t *endpoint)
{
    static const wchar_t prefix[] = L"cos_h3_lab_";
    const size_t prefix_length = sizeof(prefix) / sizeof(prefix[0]) - 1;
    size_t index;

    if (endpoint == NULL) {
        return 0;
    }
    for (index = 0; index < prefix_length; ++index) {
        if (endpoint[index] != prefix[index]) {
            return 0;
        }
    }
    for (; index <= LAB_MAX_ENDPOINT_CHARS; ++index) {
        wchar_t value = endpoint[index];
        if (value == L'\0') {
            return index > prefix_length;
        }
        if (index == LAB_MAX_ENDPOINT_CHARS ||
            !((value >= L'a' && value <= L'z') ||
              (value >= L'A' && value <= L'Z') ||
              (value >= L'0' && value <= L'9') ||
              value == L'_' || value == L'-')) {
            return 0;
        }
    }
    return 0;
}

RPC_STATUS lab_fast_bind(
    const wchar_t *endpoint,
    int wrong_sid,
    RPC_BINDING_HANDLE *out)
{
    union { DWORD alignment; BYTE bytes[SECURITY_MAX_SID_SIZE]; } current;
    union { DWORD alignment; BYTE bytes[SECURITY_MAX_SID_SIZE]; } different;
    PSID expected_sid = NULL;
    DWORD different_size = (DWORD)sizeof(different.bytes);
    RPC_SECURITY_QOS_V3_W qos;
    RPC_BINDING_HANDLE_TEMPLATE_V1_W binding_template;
    RPC_BINDING_HANDLE_SECURITY_V1_W security;
    RPC_BINDING_HANDLE binding = NULL;
    RPC_STATUS status;

    if (out == NULL) {
        return RPC_S_INVALID_ARG;
    }
    *out = NULL;
    if (!lab_endpoint_valid(endpoint)) {
        return RPC_S_INVALID_ENDPOINT_FORMAT;
    }
    if (!lab_current_sid(current.bytes, (DWORD)sizeof(current.bytes), &expected_sid)) {
        return lab_last_error_status();
    }
    if (wrong_sid) {
        if (!CreateWellKnownSid(WinLocalSystemSid, NULL, different.bytes, &different_size)) {
            return lab_last_error_status();
        }
        if (EqualSid(expected_sid, different.bytes)) {
            different_size = (DWORD)sizeof(different.bytes);
            if (!CreateWellKnownSid(WinLocalServiceSid, NULL, different.bytes, &different_size)) {
                return lab_last_error_status();
            }
        }
        if (!IsValidSid(different.bytes) || EqualSid(expected_sid, different.bytes)) {
            return RPC_S_INVALID_ARG;
        }
        expected_sid = different.bytes;
    }

    ZeroMemory(&qos, sizeof(qos));
    qos.Version = 3;
    qos.Capabilities = RPC_C_QOS_CAPABILITIES_MUTUAL_AUTH;
    qos.IdentityTracking = RPC_C_QOS_IDENTITY_STATIC;
    qos.ImpersonationType = RPC_C_IMP_LEVEL_IDENTIFY;
    qos.Sid = expected_sid;

    ZeroMemory(&binding_template, sizeof(binding_template));
    binding_template.Version = 1;
    binding_template.ProtocolSequence = RPC_PROTSEQ_LRPC;
    binding_template.StringEndpoint = (RPC_WSTR)endpoint;

    ZeroMemory(&security, sizeof(security));
    security.Version = 1;
    security.AuthnLevel = RPC_C_AUTHN_LEVEL_PKT_PRIVACY;
    security.AuthnSvc = RPC_C_AUTHN_WINNT;
    security.AuthIdentity = NULL;
    security.SecurityQos = (RPC_SECURITY_QOS *)&qos;

    /* RpcBindingCreate copies the supplied security data. No endpoint-derived pin.
     * RPC_C_OPT_CALL_TIMEOUT does not bound ncalrpc; the runner owns the deadline.
     */
    status = RpcBindingCreateW(&binding_template, &security, NULL, &binding);
    if (status != RPC_S_OK) {
        return status;
    }
    status = RpcBindingBind(NULL, binding, Rpc_h3_probe_v1_0_c_ifspec);
    if (status != RPC_S_OK) {
        /* Failed binds remain unbound: do not call RpcBindingUnbind here. */
        (void)RpcBindingFree(&binding);
        return status;
    }
    *out = binding;
    return RPC_S_OK;
}

void lab_close_binding(RPC_BINDING_HANDLE *binding)
{
    RPC_BINDING_HANDLE owned;
    if (binding == NULL || *binding == NULL) {
        return;
    }
    owned = *binding;
    *binding = NULL;
    (void)RpcBindingUnbind(owned);
    (void)RpcBindingFree(&owned);
}

int lab_call_attributes(
    RPC_BINDING_HANDLE binding,
    RPC_CALL_ATTRIBUTES_V2_W *attributes)
{
    RPC_STATUS status;
    ULONG_PTR client_pid;

    if (attributes == NULL) {
        return 0;
    }
    ZeroMemory(attributes, sizeof(*attributes));
    attributes->Version = 2;
    attributes->Flags = RPC_QUERY_CLIENT_PID | RPC_QUERY_IS_CLIENT_LOCAL;
    status = RpcServerInqCallAttributesW(binding, attributes);
    if (status != RPC_S_OK) {
        /* Failed calls leave undefined data, which must not become evidence. */
        ZeroMemory(attributes, sizeof(*attributes));
        return 0;
    }
    client_pid = (ULONG_PTR)attributes->ClientPID;
    return attributes->ProtocolSequence == RPC_PROTSEQ_LRPC &&
        attributes->AuthenticationService == RPC_C_AUTHN_WINNT &&
        attributes->AuthenticationLevel == RPC_C_AUTHN_LEVEL_PKT_PRIVACY &&
        attributes->NullSession == FALSE &&
        attributes->IsClientLocal == rcclLocal &&
        client_pid != 0 && client_pid <= MAXDWORD;
}

void *__RPC_USER midl_user_allocate(size_t size)
{
    if (size > LAB_MAX_ALLOCATION) {
        return NULL;
    }
    return HeapAlloc(GetProcessHeap(), 0, size == 0 ? 1 : size);
}

void __RPC_USER midl_user_free(void *pointer)
{
    if (pointer != NULL) {
        (void)HeapFree(GetProcessHeap(), 0, pointer);
    }
}
