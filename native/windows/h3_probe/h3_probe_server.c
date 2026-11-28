/* Disposable Windows lab only. No memory database or production authority. */
#include "h3_probe_common.h"
#include <sddl.h>
#include <stdio.h>
#include <string.h>
#include <strsafe.h>

static BCRYPT_ALG_HANDLE signing_algorithm;
static BCRYPT_KEY_HANDLE signing_key;
static BYTE instance_id[16];
static BYTE expected_sid[SECURITY_MAX_SID_SIZE];
static const wchar_t *server_mode;
static const wchar_t *upstream_endpoint;
static volatile LONG callback_count;
static volatile LONG application_bytes;
static SRWLOCK state_lock = SRWLOCK_INIT;
static BYTE last_nonce[32];
static DWORD last_client_pid;
static int nonce_available;

static DWORD WINAPI watchdog(void *unused)
{
    (void)unused;
    Sleep(60000);
    fputs("{\"event\":\"error\",\"reason\":\"PROCESS_DEADLINE\"}\n", stdout);
    fflush(stdout);
    ExitProcess(30);
    return 0;
}

static void fail(const char *reason, unsigned long status)
{
    printf("{\"event\":\"error\",\"reason\":\"%s\",\"status\":%lu}\n", reason, status);
    fflush(stdout);
    ExitProcess(30);
}

static int mode_is(const wchar_t *mode)
{
    return wcscmp(server_mode, mode) == 0;
}

/* The narrow interface DACL is an ephemeral RPC object, not a host ACL edit. */
static PSECURITY_DESCRIPTOR make_interface_descriptor(char digest_hex[65])
{
    LPWSTR sid_text = NULL;
    wchar_t sddl[256];
    PSECURITY_DESCRIPTOR descriptor = NULL;
    BYTE digest[32];
    ULONG size = 0;
    if (!ConvertSidToStringSidW((PSID)expected_sid, &sid_text)) return NULL;
    if (FAILED(StringCchPrintfW(sddl, ARRAYSIZE(sddl), L"D:P(A;;GA;;;%s)", sid_text))) {
        LocalFree(sid_text);
        return NULL;
    }
    LocalFree(sid_text);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &descriptor, &size)) return NULL;
    if (!lab_sha256((BYTE *)descriptor, size, digest)) {
        LocalFree(descriptor);
        return NULL;
    }
    lab_hex(digest, sizeof(digest), digest_hex);
    return descriptor;
}

static RPC_STATUS RPC_ENTRY security_callback(RPC_IF_HANDLE interface_handle, void *context)
{
    RPC_CALL_ATTRIBUTES_V2_W attributes;
    HANDLE token = NULL;
    BYTE user_buffer[512];
    BYTE integrity_buffer[512];
    BYTE capabilities_buffer[4096];
    DWORD returned = 0, appcontainer = 0, integrity = 0, capabilities = 0;
    SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
    BYTE digest[32];
    char sid_digest[65] = {0};
    int token_ok = 0;
    RPC_STATUS status, revert_status;
    LONG count;
    (void)interface_handle;
    ZeroMemory(&attributes, sizeof(attributes));
    if (!lab_call_attributes((RPC_BINDING_HANDLE)context, &attributes))
        return RPC_S_ACCESS_DENIED;
    status = RpcImpersonateClient((RPC_BINDING_HANDLE)context);
    if (status != RPC_S_OK) return RPC_S_ACCESS_DENIED;
    /* Never substitute the server's process token when impersonation fails. */
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)
            && GetTokenInformation(token, TokenUser, user_buffer, sizeof(user_buffer), &returned)
            && IsValidSid(((TOKEN_USER *)user_buffer)->User.Sid)
            && EqualSid(((TOKEN_USER *)user_buffer)->User.Sid, (PSID)expected_sid)
            && GetTokenInformation(token, TokenImpersonationLevel, &level, sizeof(level), &returned)
            && GetTokenInformation(token, TokenIsAppContainer, &appcontainer, sizeof(appcontainer), &returned)
            && GetTokenInformation(token, TokenIntegrityLevel, integrity_buffer, sizeof(integrity_buffer), &returned)
            && GetTokenInformation(token, TokenCapabilities, capabilities_buffer, sizeof(capabilities_buffer), &returned)) {
        PSID integrity_sid = ((TOKEN_MANDATORY_LABEL *)integrity_buffer)->Label.Sid;
        PSID caller_sid = ((TOKEN_USER *)user_buffer)->User.Sid;
        if (IsValidSid(integrity_sid) && *GetSidSubAuthorityCount(integrity_sid) > 0
                && lab_sha256((BYTE *)caller_sid, GetLengthSid(caller_sid), digest)) {
            integrity = *GetSidSubAuthority(integrity_sid,
                (DWORD)*GetSidSubAuthorityCount(integrity_sid) - 1);
            capabilities = ((TOKEN_GROUPS *)capabilities_buffer)->GroupCount;
            lab_hex(digest, sizeof(digest), sid_digest);
            token_ok = (level == SecurityIdentification);
        }
    }
    if (token != NULL) CloseHandle(token);
    revert_status = RpcRevertToSelf();
    if (revert_status != RPC_S_OK) fail("REVERT_FAILED_PROCESS_QUARANTINED", revert_status);
    count = InterlockedIncrement(&callback_count);
    printf("{\"event\":\"callback\",\"count\":%ld,\"opnum\":%u,\"protocol_sequence\":%lu,"
        "\"rpc_reported_authn_service\":%lu,\"authentication_level\":%lu,"
        "\"null_session\":%s,\"locality\":%d,\"client_pid\":%lu,"
        "\"token_user_sid_sha256\":\"%s\",\"impersonation_level\":%d,"
        "\"appcontainer\":%lu,\"integrity_rid\":%lu,\"capability_count\":%lu,"
        "\"revert_status\":%lu,\"accepted\":%s}\n",
        count, (unsigned)attributes.OpNum, attributes.ProtocolSequence, attributes.AuthenticationService,
        attributes.AuthenticationLevel, attributes.NullSession ? "true" : "false",
        (int)attributes.IsClientLocal, (DWORD)(ULONG_PTR)attributes.ClientPID,
        sid_digest, (int)level, appcontainer, integrity, capabilities,
        revert_status, token_ok ? "true" : "false");
    fflush(stdout);
    return token_ok ? RPC_S_OK : RPC_S_ACCESS_DENIED;
}

static int initialize_key(const wchar_t *public_path, char public_digest[65])
{
    BYTE public_blob[LAB_PUBLIC_BYTES], digest[32];
    ULONG exported = 0;
    DWORD written = 0;
    HANDLE file;
    int ok;
    if (BCryptOpenAlgorithmProvider(&signing_algorithm, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) < 0
            || BCryptGenerateKeyPair(signing_algorithm, &signing_key, 256, 0) < 0
            || BCryptFinalizeKeyPair(signing_key, 0) < 0
            || BCryptExportKey(signing_key, NULL, BCRYPT_ECCPUBLIC_BLOB,
                public_blob, sizeof(public_blob), &exported, 0) < 0
            || exported != LAB_PUBLIC_BYTES
            || !lab_sha256(public_blob, exported, digest)) return 0;
    lab_hex(digest, sizeof(digest), public_digest);
    /* Only the public key is exported. Existing files are never overwritten. */
    file = CreateFileW(public_path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(file, public_blob, sizeof(public_blob), &written, NULL)
        && written == sizeof(public_blob) && FlushFileBuffers(file);
    CloseHandle(file);
    return ok;
}

void Impl_Challenge(handle_t binding, unsigned char nonce[32], H3LabProof *proof)
{
    RPC_CALL_ATTRIBUTES_V2_W attributes;
    BYTE digest[32], nonce_digest[32];
    char transcript_hex[65], nonce_hex[65];
    ULONG signature_size = 0;
    RPC_STATUS relay_status = RPC_S_OK;
    RPC_BINDING_HANDLE upstream = NULL;
    DWORD client_pid;
    ZeroMemory(proof, sizeof(*proof));
    if (!lab_call_attributes(binding, &attributes)) RpcRaiseException(RPC_S_ACCESS_DENIED);
    client_pid = (DWORD)(ULONG_PTR)attributes.ClientPID;
    if (mode_is(L"relay")) {
        relay_status = lab_fast_bind(upstream_endpoint, 0, &upstream);
        if (relay_status == RPC_S_OK) {
            RpcTryExcept {
                Rpc_Challenge(upstream, nonce, proof);
            }
            RpcExcept(RpcExceptionFilter(RpcExceptionCode())) {
                relay_status = RpcExceptionCode();
            }
            RpcEndExcept
        }
        lab_close_binding(&upstream);
        if (relay_status != RPC_S_OK) RpcRaiseException(relay_status);
    } else {
        proof->version = 1;
        memcpy(proof->nonce, nonce, 32);
        memcpy(proof->installation, lab_installation, 16);
        memcpy(proof->session, lab_session, 16);
        proof->epoch = 1;
        memcpy(proof->instance, instance_id, 16);
        proof->client_pid = client_pid;
        if (mode_is(L"stale_nonce")) ZeroMemory(proof->nonce, 32);
        if (mode_is(L"wrong_epoch")) proof->epoch = 2;
        if (mode_is(L"wrong_installation")) proof->installation[0] ^= 1;
        if (mode_is(L"wrong_session")) proof->session[0] ^= 1;
        if (!lab_proof_digest(proof, digest)
                || BCryptSignHash(signing_key, NULL, digest, sizeof(digest),
                    proof->signature, sizeof(proof->signature), &signature_size, 0) < 0
                || signature_size != sizeof(proof->signature))
            RpcRaiseException(RPC_S_INTERNAL_ERROR);
        if (mode_is(L"bad_signature")) proof->signature[0] ^= 1;
    }
    if (!lab_proof_digest(proof, digest) || !lab_sha256(nonce, 32, nonce_digest))
        RpcRaiseException(RPC_S_INTERNAL_ERROR);
    lab_hex(digest, sizeof(digest), transcript_hex);
    lab_hex(nonce_digest, sizeof(nonce_digest), nonce_hex);
    AcquireSRWLockExclusive(&state_lock);
    memcpy(last_nonce, nonce, 32);
    last_client_pid = client_pid;
    nonce_available = 1;
    ReleaseSRWLockExclusive(&state_lock);
    printf("{\"event\":\"challenge\",\"client_pid\":%lu,\"signed_client_pid\":%lu,"
        "\"nonce_sha256\":\"%s\",\"transcript_sha256\":\"%s\",\"relay\":%s}\n",
        client_pid, proof->client_pid, nonce_hex, transcript_hex, mode_is(L"relay") ? "true" : "false");
    fflush(stdout);
}

unsigned long Impl_SyntheticCanary(handle_t binding, unsigned char nonce[32], unsigned char canary[32])
{
    RPC_CALL_ATTRIBUTES_V2_W attributes;
    LONG total;
    int accepted;
    /* Count actual handler arrival BEFORE validation. Never hide a denied arrival. */
    total = InterlockedExchangeAdd(&application_bytes, LAB_CANARY_BYTES) + LAB_CANARY_BYTES;
    printf("{\"event\":\"application\",\"bytes\":%u,\"cumulative_bytes\":%ld}\n",
        (unsigned)LAB_CANARY_BYTES, total);
    fflush(stdout);
    if (!lab_call_attributes(binding, &attributes)) RpcRaiseException(RPC_S_ACCESS_DENIED);
    AcquireSRWLockExclusive(&state_lock);
    accepted = nonce_available && last_client_pid == (DWORD)(ULONG_PTR)attributes.ClientPID
        && memcmp(nonce, last_nonce, 32) == 0 && memcmp(canary, lab_canary, LAB_CANARY_BYTES) == 0;
    nonce_available = 0;
    SecureZeroMemory(last_nonce, sizeof(last_nonce));
    ReleaseSRWLockExclusive(&state_lock);
    if (!accepted) RpcRaiseException(RPC_S_ACCESS_DENIED);
    return LAB_CANARY_BYTES;
}

int wmain(int argc, wchar_t **argv)
{
    PSID sid = NULL;
    PSECURITY_DESCRIPTOR descriptor;
    char public_digest[65], acl_digest[65];
    RPC_STATUS status;
    HANDLE watchdog_thread;
    const wchar_t *allowed[] = {L"good", L"stale_nonce", L"wrong_epoch", L"wrong_installation",
        L"wrong_session", L"bad_signature", L"relay"};
    size_t i;
    int valid_mode = 0;
    if ((argc != 5 && argc != 6) || wcscmp(argv[1], L"--lab") != 0 || !lab_endpoint_valid(argv[2]))
        return 30;
    server_mode = argv[4];
    for (i = 0; i < ARRAYSIZE(allowed); ++i) if (mode_is(allowed[i])) valid_mode = 1;
    if (!valid_mode || (mode_is(L"relay") && (argc != 6 || !lab_endpoint_valid(argv[5])))) return 30;
    if (!mode_is(L"relay") && argc != 5) return 30;
    upstream_endpoint = argc == 6 ? argv[5] : NULL;
    watchdog_thread = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (watchdog_thread == NULL) fail("DEADLINE_UNAVAILABLE", GetLastError());
    CloseHandle(watchdog_thread);
    if (!lab_current_sid(expected_sid, sizeof(expected_sid), &sid)) fail("OS_IDENTITY_UNAVAILABLE", GetLastError());
    if (!lab_random(instance_id, sizeof(instance_id))) fail("RNG_FAILED", 0);
    if (!initialize_key(argv[3], public_digest)) fail("EPHEMERAL_KEY_FAILED", GetLastError());
    descriptor = make_interface_descriptor(acl_digest);
    if (descriptor == NULL) fail("INTERFACE_DESCRIPTOR_FAILED", GetLastError());
    status = RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", 4, (RPC_WSTR)argv[2], descriptor);
    if (status != RPC_S_OK) fail("ENDPOINT_FAILED", status);
    status = RpcServerRegisterAuthInfoW(NULL, RPC_C_AUTHN_WINNT, NULL, NULL);
    if (status != RPC_S_OK) fail("AUTH_REGISTRATION_FAILED", status);
    status = RpcServerRegisterIf3(Impl_h3_probe_v1_0_s_ifspec, NULL, NULL,
        RPC_IF_ALLOW_LOCAL_ONLY | RPC_IF_ALLOW_SECURE_ONLY | RPC_IF_SEC_NO_CACHE,
        4, 4096, security_callback, descriptor);
    if (status != RPC_S_OK) fail("INTERFACE_REGISTRATION_FAILED", status);
    status = RpcServerListen(1, 4, TRUE);
    if (status != RPC_S_OK) fail("LISTEN_FAILED", status);
    printf("{\"event\":\"ready\",\"pid\":%lu,\"public_key_sha256\":\"%s\","
        "\"interface_acl_sha256\":\"%s\",\"lifetime_ms\":60000,"
        "\"production_admitted\":false}\n", GetCurrentProcessId(), public_digest, acl_digest);
    fflush(stdout);
    /* Orchestrator terminates only its own child processes. The watchdog also
     * terminates this process if listen/call cleanup is ever stuck. */
    (void)RpcMgmtWaitServerListen();
    (void)RpcServerUnregisterIf(Impl_h3_probe_v1_0_s_ifspec, NULL, TRUE);
    LocalFree(descriptor);
    BCryptDestroyKey(signing_key);
    BCryptCloseAlgorithmProvider(signing_algorithm, 0);
    return 0;
}
