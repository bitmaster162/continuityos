/* Exact original-service logon-session observation after controller exit.
 * This mode reads no profile, SCM, token, account database or user strings.
 * Neither a present nor an absent LSA session establishes profile cleanup.
 */
#include "h3_service_custody.h"
#include <ntsecapi.h>
#include <sddl.h>
#include <strsafe.h>
#include <string.h>

/* MS-ERREF STATUS_NO_SUCH_LOGON_SESSION; do not infer absence from a lossy map. */
#define H3S_STATUS_NO_SUCH_LOGON_SESSION 0xC000005FUL

static int parse_authentication_id(const wchar_t *text, LUID *value)
{
    DWORD halves[2] = {0, 0};
    size_t half, index;
    if (text == NULL || wcslen(text) != 17 || text[8] != L':') return 0;
    for (half = 0; half < 2; ++half) {
        for (index = 0; index < 8; ++index) {
            wchar_t character = text[half * 9 + index];
            DWORD digit;
            if (character >= L'0' && character <= L'9') digit = (DWORD)(character - L'0');
            else if (character >= L'a' && character <= L'f') digit = (DWORD)(character - L'a' + 10);
            else return 0;
            halves[half] = (halves[half] << 4) | digit;
        }
    }
    if (halves[0] == 0 && halves[1] == 0) return 0;
    value->HighPart = (LONG)halves[0]; value->LowPart = halves[1];
    return 1;
}

static int canonical_service_sid(PSID sid, const wchar_t *text)
{
    SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    wchar_t canonical[H3S_SID_CHARS];
    if (!IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 6
            || memcmp(GetSidIdentifierAuthority(sid), &nt_authority, sizeof(nt_authority)) != 0
            || *GetSidSubAuthority(sid, 0) != SECURITY_SERVICE_ID_BASE_RID) return 0;
    if (FAILED(StringCchPrintfW(canonical, ARRAYSIZE(canonical), L"S-1-5-80-%lu-%lu-%lu-%lu-%lu",
            *GetSidSubAuthority(sid, 1), *GetSidSubAuthority(sid, 2),
            *GetSidSubAuthority(sid, 3), *GetSidSubAuthority(sid, 4),
            *GetSidSubAuthority(sid, 5)))) return 0;
    return wcscmp(canonical, text) == 0;
}

int h3s_observe_logon_main(int argc, wchar_t **argv)
{
    /* Every string below is a complete JSON token, never unchecked argv. */
    const char *status = "NOT_ATTEMPTED", *reason = "INVALID_ARGUMENTS";
    const char *query_attempted = "false", *buffer_returned = "null";
    const char *authentication_id_match = "null", *sid_match = "null";
    const char *free_attempted = "false";
    char input_error[32] = "null", query_status[32] = "null", query_error[32] = "null";
    char free_status[32] = "null", free_error[32] = "null", returned_size[32] = "null";
    char requested_id[24] = "null", returned_id[24] = "null";
    char expected_hash[68] = "null", returned_hash[68] = "null";
    char logon_type[32] = "null", session_id[32] = "null", reason_json[96];
    BYTE expected_sid[SECURITY_MAX_SID_SIZE], digest[32];
    char hex[65];
    PSID converted_sid = NULL;
    PSECURITY_LOGON_SESSION_DATA data = NULL;
    LUID requested = {0};
    NTSTATUS query_result = 0, free_result;
    ULONG mapped_error;
    DWORD input_result;
    int success = 0, copied = 0;

    if (argc != 4 || wcscmp(argv[1], L"--observe-logon-session") != 0
            || !parse_authentication_id(argv[3], &requested)) goto emit;
    (void)StringCchPrintfA(requested_id, ARRAYSIZE(requested_id), "\"%08lx:%08lx\"",
        (DWORD)requested.HighPart, requested.LowPart);
    SetLastError(ERROR_SUCCESS);
    if (!ConvertStringSidToSidW(argv[2], &converted_sid)) {
        input_result = GetLastError();
        (void)StringCchPrintfA(input_error, ARRAYSIZE(input_error), "%lu", input_result);
        reason = "SID_CONVERSION_FAILED"; goto emit;
    }
    if (!canonical_service_sid(converted_sid, argv[2])) {
        reason = "INVALID_SERVICE_SID";
    } else {
        SetLastError(ERROR_SUCCESS);
        copied = CopySid(sizeof(expected_sid), expected_sid, converted_sid);
        if (!copied) {
            input_result = GetLastError();
            (void)StringCchPrintfA(input_error, ARRAYSIZE(input_error), "%lu", input_result);
            reason = "SID_COPY_FAILED";
        }
    }
    /* Release the parser allocation before the observation, including invalid input. */
    SetLastError(ERROR_SUCCESS);
    if (LocalFree(converted_sid) != NULL) {
        input_result = GetLastError();
        (void)StringCchPrintfA(input_error, ARRAYSIZE(input_error), "%lu", input_result);
        reason = "INPUT_BUFFER_RELEASE_FAILED"; goto emit;
    }
    converted_sid = NULL;
    if (!copied) goto emit;
    if (!lab_sha256(expected_sid, GetLengthSid(expected_sid), digest)) {
        reason = "SID_HASH_FAILED"; goto emit;
    }
    lab_hex(digest, sizeof(digest), hex);
    (void)StringCchPrintfA(expected_hash, ARRAYSIZE(expected_hash), "\"%s\"", hex);

    query_attempted = "true";
    query_result = LsaGetLogonSessionData(&requested, &data);
    mapped_error = LsaNtStatusToWinError(query_result);
    (void)StringCchPrintfA(query_status, ARRAYSIZE(query_status), "%lu", (ULONG)query_result);
    (void)StringCchPrintfA(query_error, ARRAYSIZE(query_error), "%lu", mapped_error);
    buffer_returned = h3s_bool(data != NULL);
    if (query_result != 0) {
        if ((ULONG)query_result == H3S_STATUS_NO_SUCH_LOGON_SESSION
                && mapped_error == ERROR_NO_SUCH_LOGON_SESSION && data == NULL) {
            status = "SESSION_NOT_FOUND"; reason = NULL; success = 1;
        } else {
            status = "QUERY_ERROR"; reason = "LSA_QUERY_FAILED";
        }
        goto release;
    }
    status = "INVALID_RETURN"; reason = "NULL_SUCCESS_BUFFER";
    if (data == NULL) goto release;
    (void)StringCchPrintfA(returned_size, ARRAYSIZE(returned_size), "%lu", data->Size);
    if (data->Size < offsetof(SECURITY_LOGON_SESSION_DATA, Sid) + sizeof(data->Sid)) {
        reason = "RETURNED_SIZE_TOO_SMALL"; goto release;
    }
    (void)StringCchPrintfA(returned_id, ARRAYSIZE(returned_id), "\"%08lx:%08lx\"",
        (DWORD)data->LogonId.HighPart, data->LogonId.LowPart);
    authentication_id_match = h3s_bool(data->LogonId.HighPart == requested.HighPart
        && data->LogonId.LowPart == requested.LowPart);
    if (data->Sid == NULL || !IsValidSid(data->Sid)) {
        reason = "INVALID_RETURNED_SID"; goto release;
    }
    if (!lab_sha256(data->Sid, GetLengthSid(data->Sid), digest)) {
        reason = "RETURNED_SID_HASH_FAILED"; goto release;
    }
    lab_hex(digest, sizeof(digest), hex);
    (void)StringCchPrintfA(returned_hash, ARRAYSIZE(returned_hash), "\"%s\"", hex);
    sid_match = h3s_bool(EqualSid(expected_sid, data->Sid));
    if (data->LogonId.HighPart != requested.HighPart || data->LogonId.LowPart != requested.LowPart
            || !EqualSid(expected_sid, data->Sid)) {
        status = "IDENTITY_MISMATCH"; reason = "RETURNED_IDENTITY_MISMATCH"; goto release;
    }
    (void)StringCchPrintfA(logon_type, ARRAYSIZE(logon_type), "%lu", data->LogonType);
    (void)StringCchPrintfA(session_id, ARRAYSIZE(session_id), "%lu", data->Session);
    status = "PRESENT_MATCHED"; reason = NULL; success = 1;

release:
    if (data != NULL) {
        free_attempted = "true";
        free_result = LsaFreeReturnBuffer(data);
        (void)StringCchPrintfA(free_status, ARRAYSIZE(free_status), "%lu", (ULONG)free_result);
        (void)StringCchPrintfA(free_error, ARRAYSIZE(free_error), "%lu", LsaNtStatusToWinError(free_result));
        data = NULL;
        if (free_result != 0) {
            status = "BUFFER_RELEASE_FAILED"; reason = "LSA_BUFFER_RELEASE_FAILED"; success = 0;
        }
    }
emit:
    if (reason == NULL) (void)StringCchCopyA(reason_json, ARRAYSIZE(reason_json), "null");
    else (void)StringCchPrintfA(reason_json, ARRAYSIZE(reason_json), "\"%s\"", reason);
    h3s_emit("{\"event\":\"h3s_logon_session_observation\",\"observer_pid\":%lu,"
        "\"requested_authentication_id\":%s,\"expected_sid_sha256\":%s,"
        "\"input_win32_error\":%s,\"reason\":%s,\"query_attempted\":%s,"
        "\"query_ntstatus\":%s,\"query_win32_error\":%s,\"buffer_returned\":%s,"
        "\"returned_size\":%s,\"returned_authentication_id\":%s,\"returned_sid_sha256\":%s,"
        "\"authentication_id_match\":%s,\"sid_match\":%s,\"logon_type\":%s,\"session_id\":%s,"
        "\"buffer_free_attempted\":%s,\"free_ntstatus\":%s,\"free_win32_error\":%s,"
        "\"observation_status\":\"%s\",\"read_only\":true,\"diagnostic_only\":true}\n",
        GetCurrentProcessId(), requested_id, expected_hash, input_error, reason_json, query_attempted,
        query_status, query_error, buffer_returned, returned_size, returned_id, returned_hash,
        authentication_id_match, sid_match, logon_type, session_id, free_attempted, free_status,
        free_error, status);
    return success ? 0 : 1;
}
