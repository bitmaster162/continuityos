/* Disposable Windows2022 controller. No production or owner-machine authority. */
#include "h3_service_custody.h"
#include <aclapi.h>
#include <authz.h>
#include <sddl.h>
#include <lm.h>
#include <userenv.h>
#include <strsafe.h>
#include <stdio.h>
#include <string.h>

#ifndef CWF_CREATE_ONLY
#define CWF_CREATE_ONLY 0x00000001u
#endif

typedef struct FileObservation {
    BYTE digest[32], security[32];
    ULONGLONG bytes;
    DWORD volume, high, low, directory;
} FileObservation;

typedef struct ProcessObservation {
    HANDLE process, thread;
    DWORD pid;
    wchar_t image[H3S_PATH_CHARS];
    BYTE image_hash[32], security_hash[32];
    FILETIME creation;
    int suspended;
} ProcessObservation;

typedef struct ProbeExitObservation {
    DWORD code, error;
    int attempted, observed;
} ProbeExitObservation;

typedef struct ScmDescriptorObservation {
    BYTE *data, digest[32];
    DWORD bytes;
    int observed, valid;
} ScmDescriptorObservation;

typedef struct ScmTokenObservation {
    TOKEN_USER *user;
    TOKEN_GROUPS *groups;
    TOKEN_PRIVILEGES *privileges;
    TOKEN_STATISTICS statistics;
    DWORD session;
    int valid;
} ScmTokenObservation;

typedef struct AuthzIdentityObservation {
    TOKEN_USER *user;
    TOKEN_GROUPS *groups, *restricted;
    TOKEN_PRIVILEGES *privileges;
    TOKEN_STATISTICS statistics;
    DWORD user_bytes, group_bytes, restricted_bytes, privilege_bytes, session;
    int valid;
} AuthzIdentityObservation;

typedef struct Host {
    H3sLedger ledger;
    wchar_t ledger_path[H3S_PATH_CHARS], bin[H3S_PATH_CHARS], data[H3S_PATH_CHARS];
    wchar_t run[H3S_PATH_CHARS], launch[H3S_PATH_CHARS], probe[H3S_PATH_CHARS];
    wchar_t service_image[H3S_PATH_CHARS], broker_image[H3S_PATH_CHARS], verifier_image[H3S_PATH_CHARS], pin[H3S_PATH_CHARS];
    wchar_t command[H3S_COMMAND_CHARS], environment[H3S_PATH_CHARS * 4u], desktop_name[160];
    wchar_t password[80], account[H3S_NAME_CHARS + 16u], comment[80];
    HANDLE job, pipe, finish, watchdog;
    SC_HANDLE scm, service;
    HWINSTA station, original_station;
    HDESK desktop, original_desktop;
    ProcessObservation targets[4], wrongpin;
    PROCESS_INFORMATION probe_process;
    const char *probe_phase;
    BYTE service_security[32], service_config[32], scm_before[32];
    ULONGLONG start, cleanup_deadline;
    DWORD reports, controls, ancestors, probes_passed, job_sequence;
    DWORD authz_actor_pid, authz_actor_session;
    LUID authz_actor_authentication_id;
    int authz_actor_observed;
    int root_created, control_created, ledger_written, ui_restored, child_cleanup_failed, probe_child_exited, scm_before_valid;
} Host;

static Host host;
static const DWORD public_access = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
static const DWORD service_write = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE;
static int absent_owned_names(const char *nonce, const char *phase);
static void diagnostic_dword(char out[32], DWORD value, int observed);

static DWORD remaining(DWORD requested)
{
    ULONGLONG elapsed = GetTickCount64() - host.start, available;
    if (elapsed >= H3S_ACTIVE_MS) return 0;
    available = H3S_ACTIVE_MS - elapsed;
    return available < requested ? (DWORD)available : requested;
}

static void *token_info(HANDLE token, TOKEN_INFORMATION_CLASS kind)
{
    DWORD bytes = 0;
    void *data;
    (void)GetTokenInformation(token, kind, NULL, 0, &bytes);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes == 0 || bytes > H3S_REPORT_LIMIT) return NULL;
    data = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
    if (data != NULL && !GetTokenInformation(token, kind, data, bytes, &bytes)) {
        HeapFree(GetProcessHeap(), 0, data); data = NULL;
    }
    return data;
}

static int same_luid(LUID first, LUID second)
{
    return first.LowPart == second.LowPart && first.HighPart == second.HighPart;
}

static int observe_token(HANDLE process, const char *role, const char *phase, int policy, DWORD *observed_session)
{
    HANDLE token = NULL;
    TOKEN_USER *user = NULL;
    TOKEN_GROUPS *groups = NULL, *restricted = NULL;
    TOKEN_PRIVILEGES *privileges = NULL;
    TOKEN_MANDATORY_LABEL *label = NULL;
    TOKEN_STATISTICS statistics;
    TOKEN_TYPE kind;
    TOKEN_ELEVATION elevation;
    TOKEN_ELEVATION_TYPE elevation_type;
    DWORD length, appcontainer = 0, session = 0, index, integrity, admin_present = 0, dangerous = 0;
    BYTE admin[SECURITY_MAX_SID_SIZE], digest[32];
    DWORD admin_size = sizeof(admin);
    LUID change_notify;
    LPWSTR user_text = NULL;
    char user_hex[65];
    int valid = 0, only_change = 1;
    const wchar_t *dangerous_names[] = {L"SeDebugPrivilege", L"SeTcbPrivilege", L"SeImpersonatePrivilege",
        L"SeAssignPrimaryTokenPrivilege", L"SeCreateTokenPrivilege", L"SeBackupPrivilege", L"SeRestorePrivilege",
        L"SeTakeOwnershipPrivilege", L"SeLoadDriverPrivilege", L"SeRelabelPrivilege"};
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) goto done;
    user = token_info(token, TokenUser); groups = token_info(token, TokenGroups);
    restricted = token_info(token, TokenRestrictedSids); privileges = token_info(token, TokenPrivileges);
    label = token_info(token, TokenIntegrityLevel);
    if (user == NULL || groups == NULL || restricted == NULL || privileges == NULL || label == NULL
            || !IsValidSid(user->User.Sid) || !IsValidSid(label->Label.Sid) || *GetSidSubAuthorityCount(label->Label.Sid) == 0
            || !GetTokenInformation(token, TokenType, &kind, sizeof(kind), &length)
            || !GetTokenInformation(token, TokenIsAppContainer, &appcontainer, sizeof(appcontainer), &length)
            || !GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &length)
            || !GetTokenInformation(token, TokenElevationType, &elevation_type, sizeof(elevation_type), &length)
            || !GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &length)
            || !GetTokenInformation(token, TokenStatistics, &statistics, sizeof(statistics), &length)
            || !CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admin, &admin_size)
            || !LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &change_notify)
            || !ConvertSidToStringSidW(user->User.Sid, &user_text)
            || !lab_sha256(user->User.Sid, GetLengthSid(user->User.Sid), digest)) goto done;
    integrity = *GetSidSubAuthority(label->Label.Sid, (DWORD)*GetSidSubAuthorityCount(label->Label.Sid) - 1);
    lab_hex(digest, sizeof(digest), user_hex);
    for (index = 0; index < groups->GroupCount; ++index) {
        LPWSTR text = NULL;
        if (!ConvertSidToStringSidW(groups->Groups[index].Sid, &text)) goto done;
        if (EqualSid(groups->Groups[index].Sid, admin)) admin_present = 1;
        h3s_emit("{\"event\":\"h3s_token_group\",\"role\":\"%s\",\"phase\":\"%s\",\"pid\":%lu,\"sid\":\"%S\",\"attributes\":%lu}\n",
            role, phase, GetProcessId(process), text, groups->Groups[index].Attributes);
        LocalFree(text);
    }
    for (index = 0; index < privileges->PrivilegeCount; ++index) {
        wchar_t name[128];
        DWORD count = ARRAYSIZE(name);
        size_t dangerous_index;
        if (!LookupPrivilegeNameW(NULL, &privileges->Privileges[index].Luid, name, &count)) goto done;
        if (!same_luid(privileges->Privileges[index].Luid, change_notify)) only_change = 0;
        for (dangerous_index = 0; dangerous_index < ARRAYSIZE(dangerous_names); ++dangerous_index)
            if (wcscmp(name, dangerous_names[dangerous_index]) == 0) ++dangerous;
        h3s_emit("{\"event\":\"h3s_token_privilege\",\"role\":\"%s\",\"phase\":\"%s\",\"pid\":%lu,\"name\":\"%S\",\"attributes\":%lu}\n",
            role, phase, GetProcessId(process), name, privileges->Privileges[index].Attributes);
    }
    valid = kind == TokenPrimary && appcontainer == 0;
    if (policy == 0) {
        valid = valid && elevation.TokenIsElevated && admin_present;
        if (valid && !CopySid(sizeof(host.ledger.controller_sid), host.ledger.controller_sid, user->User.Sid)) valid = 0;
    } else if (policy == 1) {
        valid = valid && EqualSid(user->User.Sid, host.ledger.user_sid) && !admin_present && !dangerous
            && integrity == SECURITY_MANDATORY_MEDIUM_RID && !elevation.TokenIsElevated
            && elevation_type == TokenElevationTypeDefault && restricted->GroupCount == 0 && !IsTokenRestricted(token);
    } else {
        valid = valid && EqualSid(user->User.Sid, host.ledger.service_sid) && !admin_present && !dangerous
            && restricted->GroupCount == 0 && !IsTokenRestricted(token) && only_change && privileges->PrivilegeCount == 1;
    }
    if (valid && observed_session != NULL) *observed_session = session;
    if (valid && policy == 1) {
        host.authz_actor_pid = GetProcessId(process); host.authz_actor_session = session;
        host.authz_actor_authentication_id = statistics.AuthenticationId;
        host.authz_actor_observed = host.authz_actor_pid != 0;
    }
    h3s_emit("{\"event\":\"h3s_token\",\"role\":\"%s\",\"phase\":\"%s\",\"pid\":%lu,"
        "\"user_sid\":\"%S\",\"user_sid_sha256\":\"%s\",\"primary\":%s,\"appcontainer\":%lu,"
        "\"integrity_rid\":%lu,\"elevated\":%lu,\"elevation_type\":%u,\"restricted_count\":%lu,"
        "\"admin_sid_present\":%s,\"dangerous_privilege_count\":%lu,\"privilege_count\":%lu,\"group_count\":%lu,"
        "\"session_id\":%lu,\"authentication_id\":\"%08lx:%08lx\",\"valid\":%s}\n",
        role, phase, GetProcessId(process), user_text, user_hex, h3s_bool(kind == TokenPrimary), appcontainer,
        integrity, elevation.TokenIsElevated, (unsigned int)elevation_type, restricted->GroupCount,
        h3s_bool(admin_present), dangerous, privileges->PrivilegeCount, groups->GroupCount, session,
        (DWORD)statistics.AuthenticationId.HighPart, statistics.AuthenticationId.LowPart, h3s_bool(valid));
done:
    if (user_text != NULL) LocalFree(user_text);
    if (user != NULL) HeapFree(GetProcessHeap(), 0, user);
    if (groups != NULL) HeapFree(GetProcessHeap(), 0, groups);
    if (restricted != NULL) HeapFree(GetProcessHeap(), 0, restricted);
    if (privileges != NULL) HeapFree(GetProcessHeap(), 0, privileges);
    if (label != NULL) HeapFree(GetProcessHeap(), 0, label);
    if (token != NULL) CloseHandle(token);
    return valid;
}

/* Existing SCM policy is observed, never replaced with the fixture policy.
 * QueryServiceObjectSecurity explicitly does not support LABEL information. */
static void observe_scm_descriptor(const char *phase, DWORD probe_pid, ScmDescriptorObservation *observation)
{
    const DWORD information = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    SC_HANDLE manager = NULL;
    PSID owner = NULL, group = NULL;
    PACL dacl = NULL;
    LPWSTR owner_text = NULL, group_text = NULL;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0, needed = 0, error = ERROR_SUCCESS, open_error, query_error = 0, close_error = 0;
    DWORD saved_error = GetLastError(), chunks = 0, offset, index = 0;
    BOOL owner_defaulted = FALSE, group_defaulted = FALSE, dacl_present = FALSE, dacl_defaulted = FALSE;
    int query_attempted = 0, close_attempted = 0;
    char owner_json[256] = "null", group_json[256] = "null", digest_hex[65], digest_json[68] = "null";
    char query_json[32], close_json[32], bytes_json[32], control_json[32], count_json[32];
    const char *stage = "OPEN", *same = "null";
    ZeroMemory(observation, sizeof(*observation));
    manager = OpenSCManagerW(NULL, NULL, READ_CONTROL | SC_MANAGER_CONNECT);
    open_error = manager != NULL ? ERROR_SUCCESS : GetLastError();
    if (manager == NULL) { error = open_error; goto done; }
    stage = "ALLOCATE";
    observation->data = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 8192u);
    if (observation->data == NULL) { error = ERROR_NOT_ENOUGH_MEMORY; goto done; }
    stage = "QUERY"; query_attempted = 1;
    if (!QueryServiceObjectSecurity(manager, information, observation->data, 8192u, &needed)) {
        query_error = GetLastError(); error = query_error; goto done;
    }
    stage = "VALIDATE";
    if (!IsValidSecurityDescriptor(observation->data)) { error = ERROR_INVALID_SECURITY_DESCR; goto done; }
    observation->bytes = GetSecurityDescriptorLength(observation->data);
    if (observation->bytes == 0 || observation->bytes > 8192u) { error = ERROR_INVALID_SECURITY_DESCR; goto done; }
    if (!GetSecurityDescriptorOwner(observation->data, &owner, &owner_defaulted)
            || !GetSecurityDescriptorGroup(observation->data, &group, &group_defaulted)
            || !GetSecurityDescriptorDacl(observation->data, &dacl_present, &dacl, &dacl_defaulted)
            || !GetSecurityDescriptorControl(observation->data, &control, &revision)) {
        error = GetLastError(); goto done;
    }
    if (owner == NULL || group == NULL || !IsValidSid(owner) || !IsValidSid(group)
            || (dacl != NULL && !IsValidAcl(dacl)) || !(control & SE_SELF_RELATIVE)) {
        error = ERROR_INVALID_SECURITY_DESCR; goto done;
    }
    stage = "SID_TEXT";
    if (!ConvertSidToStringSidW(owner, &owner_text) || !ConvertSidToStringSidW(group, &group_text)) {
        error = GetLastError(); goto done;
    }
    stage = "SID_FORMAT";
    if (!h3s_json_wide(owner_text, owner_json, sizeof(owner_json))
            || !h3s_json_wide(group_text, group_json, sizeof(group_json))) { error = ERROR_INVALID_DATA; goto done; }
    stage = "HASH";
    if (!lab_sha256(observation->data, observation->bytes, observation->digest)) { error = ERROR_INVALID_DATA; goto done; }
    lab_hex(observation->digest, sizeof(observation->digest), digest_hex);
    (void)StringCchPrintfA(digest_json, ARRAYSIZE(digest_json), "\"%s\"", digest_hex);
    observation->observed = 1; chunks = (observation->bytes + 511u) / 512u;
    if (strcmp(phase, "before_processes") == 0 && host.scm_before_valid)
        same = h3s_bool(memcmp(host.scm_before, observation->digest, sizeof(host.scm_before)) == 0);
    stage = "COMPLETE";
done:
    if (manager != NULL) {
        close_attempted = 1;
        if (!CloseServiceHandle(manager)) {
            close_error = GetLastError();
            if (error == ERROR_SUCCESS) { stage = "CLOSE"; error = close_error; }
        }
    }
    observation->valid = observation->observed && error == ERROR_SUCCESS && close_error == ERROR_SUCCESS;
    diagnostic_dword(query_json, query_error, query_attempted);
    diagnostic_dword(close_json, close_error, close_attempted);
    diagnostic_dword(bytes_json, observation->bytes, observation->observed);
    diagnostic_dword(control_json, (DWORD)control, observation->observed);
    diagnostic_dword(count_json, dacl != NULL ? (DWORD)dacl->AceCount : 0, observation->observed);
    h3s_emit("{\"event\":\"h3s_scm_descriptor\",\"phase\":\"%s\",\"controller_pid\":%lu,\"probe_pid\":%lu,"
        "\"mask\":%lu,\"security_information\":%lu,\"stage\":\"%s\",\"error\":%lu,"
        "\"open_error\":%lu,\"query_error\":%s,\"close_error\":%s,\"sd_bytes\":%s,\"sd_sha256\":%s,\"chunk_count\":%lu,"
        "\"owner_sid\":%s,\"group_sid\":%s,\"control\":%s,\"dacl_present\":%s,\"dacl_null\":%s,"
        "\"dacl_defaulted\":%s,\"ace_count\":%s,\"same_as_before\":%s,\"label_observed\":false,"
        "\"diagnostic_only\":true,\"valid\":%s}\n",
        phase, GetCurrentProcessId(), probe_pid, (DWORD)(READ_CONTROL | SC_MANAGER_CONNECT), information,
        stage, error, open_error, query_json, close_json, bytes_json, digest_json, chunks,
        observation->observed ? owner_json : "null", observation->observed ? group_json : "null", control_json,
        observation->observed ? h3s_bool(dacl_present) : "null", observation->observed ? h3s_bool(dacl == NULL) : "null",
        observation->observed ? h3s_bool(dacl_defaulted) : "null", count_json, same, h3s_bool(observation->valid));
    if (observation->observed) for (offset = 0; offset < observation->bytes; offset += 512u, ++index) {
        DWORD count = observation->bytes - offset;
        char hex[1025];
        if (count > 512u) count = 512u;
        lab_hex(observation->data + offset, count, hex);
        h3s_emit("{\"event\":\"h3s_scm_descriptor_chunk\",\"phase\":\"%s\",\"probe_pid\":%lu,"
            "\"index\":%lu,\"offset\":%lu,\"bytes\":%lu,\"hex\":\"%s\"}\n", phase, probe_pid, index, offset, count, hex);
    }
    if (owner_text != NULL) LocalFree(owner_text);
    if (group_text != NULL) LocalFree(group_text);
    SetLastError(saved_error);
}

static void *scm_token_data(HANDLE token, TOKEN_INFORMATION_CLASS kind, DWORD *length, DWORD *error)
{
    DWORD needed = 0, immediate;
    void *result;
    BOOL queried = GetTokenInformation(token, kind, NULL, 0, &needed);
    immediate = queried ? ERROR_SUCCESS : GetLastError();
    if (queried || immediate != ERROR_INSUFFICIENT_BUFFER) { *error = immediate != 0 ? immediate : ERROR_INVALID_DATA; return NULL; }
    if (needed == 0 || needed > H3S_REPORT_LIMIT) { *error = ERROR_INVALID_DATA; return NULL; }
    result = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, needed);
    if (result == NULL) { *error = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    if (!GetTokenInformation(token, kind, result, needed, length)) {
        *error = GetLastError(); HeapFree(GetProcessHeap(), 0, result); return NULL;
    }
    *error = ERROR_SUCCESS;
    return result;
}

static void scm_luid_json(char out[32], LUID value, int observed)
{
    if (observed) (void)StringCchPrintfA(out, 32, "\"%08lx:%08lx\"", (DWORD)value.HighPart, value.LowPart);
    else (void)StringCchCopyA(out, 32, "null");
}

static void observe_scm_token(HANDLE token, DWORD pid, const char *source, ScmTokenObservation *observation)
{
    DWORD error = ERROR_SUCCESS, length = 0, user_bytes = 0, group_bytes = 0, privilege_bytes = 0, index;
    LPWSTR user_text = NULL;
    char user_json[256] = "null", digest_json[68] = "null", hex[65], kind_json[32], level_json[32], session_json[32];
    char auth_json[32], token_json[32], modified_json[32], groups_json[32], privileges_json[32];
    BYTE digest[32];
    const char *stage = "TOKEN_USER";
    ZeroMemory(observation, sizeof(*observation));
    observation->user = scm_token_data(token, TokenUser, &user_bytes, &error);
    if (observation->user == NULL) goto done;
    stage = "TOKEN_GROUPS";
    observation->groups = scm_token_data(token, TokenGroups, &group_bytes, &error);
    if (observation->groups == NULL) goto done;
    stage = "TOKEN_PRIVILEGES";
    observation->privileges = scm_token_data(token, TokenPrivileges, &privilege_bytes, &error);
    if (observation->privileges == NULL) goto done;
    stage = "TOKEN_STATISTICS";
    if (!GetTokenInformation(token, TokenStatistics, &observation->statistics, sizeof(observation->statistics), &length)) {
        error = GetLastError(); goto done;
    }
    stage = "TOKEN_SESSION";
    if (!GetTokenInformation(token, TokenSessionId, &observation->session, sizeof(observation->session), &length)) {
        error = GetLastError(); goto done;
    }
    stage = "TOKEN_LAYOUT";
    if (user_bytes < sizeof(TOKEN_USER) || group_bytes < (DWORD)FIELD_OFFSET(TOKEN_GROUPS, Groups)
            || privilege_bytes < (DWORD)FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges)
            || observation->groups->GroupCount > 1024u || observation->privileges->PrivilegeCount > 128u
            || group_bytes < (DWORD)FIELD_OFFSET(TOKEN_GROUPS, Groups) + observation->groups->GroupCount * sizeof(SID_AND_ATTRIBUTES)
            || privilege_bytes < (DWORD)FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges) + observation->privileges->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES)
            || observation->statistics.GroupCount != observation->groups->GroupCount
            || observation->statistics.PrivilegeCount != observation->privileges->PrivilegeCount
            || !IsValidSid(observation->user->User.Sid)) { error = ERROR_INVALID_DATA; goto done; }
    for (index = 0; index < observation->groups->GroupCount; ++index)
        if (!IsValidSid(observation->groups->Groups[index].Sid)) { error = ERROR_INVALID_DATA; goto done; }
    stage = "TOKEN_USER_SID";
    if (!ConvertSidToStringSidW(observation->user->User.Sid, &user_text)) { error = GetLastError(); goto done; }
    stage = "TOKEN_USER_HASH";
    if (!h3s_json_wide(user_text, user_json, sizeof(user_json))
            || !lab_sha256(observation->user->User.Sid, GetLengthSid(observation->user->User.Sid), digest)) {
        error = ERROR_INVALID_DATA; goto done;
    }
    lab_hex(digest, sizeof(digest), hex);
    (void)StringCchPrintfA(digest_json, ARRAYSIZE(digest_json), "\"%s\"", hex);
    stage = "TOKEN_GROUP_SID";
    for (index = 0; index < observation->groups->GroupCount; ++index) {
        LPWSTR sid_text = NULL;
        if (!ConvertSidToStringSidW(observation->groups->Groups[index].Sid, &sid_text)) { error = GetLastError(); goto done; }
        h3s_emit("{\"event\":\"h3s_scm_token_group\",\"phase\":\"processes\",\"pid\":%lu,\"token_source\":\"%s\","
            "\"index\":%lu,\"sid\":\"%S\",\"attributes\":%lu}\n", pid, source, index,
            sid_text, observation->groups->Groups[index].Attributes);
        LocalFree(sid_text);
    }
    stage = "TOKEN_PRIVILEGE_NAME";
    for (index = 0; index < observation->privileges->PrivilegeCount; ++index) {
        LUID_AND_ATTRIBUTES *privilege = &observation->privileges->Privileges[index];
        wchar_t name[128];
        DWORD count = ARRAYSIZE(name);
        if (!LookupPrivilegeNameW(NULL, &privilege->Luid, name, &count)) { error = GetLastError(); goto done; }
        h3s_emit("{\"event\":\"h3s_scm_token_privilege\",\"phase\":\"processes\",\"pid\":%lu,\"token_source\":\"%s\","
            "\"index\":%lu,\"luid\":\"%08lx:%08lx\",\"name\":\"%S\",\"attributes\":%lu}\n", pid, source, index,
            (DWORD)privilege->Luid.HighPart, privilege->Luid.LowPart, name, privilege->Attributes);
    }
    stage = "COMPLETE"; observation->valid = 1;
done:
    diagnostic_dword(kind_json, (DWORD)observation->statistics.TokenType, observation->valid);
    diagnostic_dword(level_json, (DWORD)observation->statistics.ImpersonationLevel,
        observation->valid && observation->statistics.TokenType == TokenImpersonation);
    diagnostic_dword(session_json, observation->session, observation->valid);
    diagnostic_dword(groups_json, observation->statistics.GroupCount, observation->valid);
    diagnostic_dword(privileges_json, observation->statistics.PrivilegeCount, observation->valid);
    scm_luid_json(auth_json, observation->statistics.AuthenticationId, observation->valid);
    scm_luid_json(token_json, observation->statistics.TokenId, observation->valid);
    scm_luid_json(modified_json, observation->statistics.ModifiedId, observation->valid);
    h3s_emit("{\"event\":\"h3s_scm_token\",\"phase\":\"processes\",\"pid\":%lu,\"token_source\":\"%s\","
        "\"stage\":\"%s\",\"error\":%lu,\"user_sid\":%s,\"user_sid_sha256\":%s,\"token_type\":%s,\"impersonation_level\":%s,"
        "\"session_id\":%s,\"authentication_id\":%s,\"token_id\":%s,\"modified_id\":%s,\"group_count\":%s,"
        "\"privilege_count\":%s,\"valid\":%s}\n", pid, source, stage, error,
        observation->valid ? user_json : "null", observation->valid ? digest_json : "null", kind_json, level_json,
        session_json, auth_json, token_json, modified_json, groups_json, privileges_json, h3s_bool(observation->valid));
    if (user_text != NULL) LocalFree(user_text);
}

static void release_scm_token(ScmTokenObservation *observation)
{
    if (observation->user != NULL) HeapFree(GetProcessHeap(), 0, observation->user);
    if (observation->groups != NULL) HeapFree(GetProcessHeap(), 0, observation->groups);
    if (observation->privileges != NULL) HeapFree(GetProcessHeap(), 0, observation->privileges);
}

/* Multiset comparison preserves SID/LUID values and attributes, never pointers. */
static int scm_groups_equal(const TOKEN_GROUPS *first, const TOKEN_GROUPS *second)
{
    DWORD index, other;
    if (first->GroupCount != second->GroupCount) return 0;
    for (index = 0; index < first->GroupCount; ++index) {
        DWORD first_matches = 0, second_matches = 0;
        for (other = 0; other < first->GroupCount; ++other) {
            if (first->Groups[index].Attributes == first->Groups[other].Attributes
                    && EqualSid(first->Groups[index].Sid, first->Groups[other].Sid)) ++first_matches;
            if (first->Groups[index].Attributes == second->Groups[other].Attributes
                    && EqualSid(first->Groups[index].Sid, second->Groups[other].Sid)) ++second_matches;
        }
        if (first_matches != second_matches) return 0;
    }
    return 1;
}

static int scm_privileges_equal(const TOKEN_PRIVILEGES *first, const TOKEN_PRIVILEGES *second)
{
    DWORD index, other;
    if (first->PrivilegeCount != second->PrivilegeCount) return 0;
    for (index = 0; index < first->PrivilegeCount; ++index) {
        DWORD first_matches = 0, second_matches = 0;
        for (other = 0; other < first->PrivilegeCount; ++other) {
            if (first->Privileges[index].Attributes == first->Privileges[other].Attributes
                    && same_luid(first->Privileges[index].Luid, first->Privileges[other].Luid)) ++first_matches;
            if (first->Privileges[index].Attributes == second->Privileges[other].Attributes
                    && same_luid(first->Privileges[index].Luid, second->Privileges[other].Luid)) ++second_matches;
        }
        if (first_matches != second_matches) return 0;
    }
    return 1;
}

static void observe_scm_access(HANDLE process, DWORD pid, const ScmDescriptorObservation *descriptor_observation)
{
    HANDLE source = NULL, duplicate = NULL;
    ScmTokenObservation source_observation, duplicate_observation;
    GENERIC_MAPPING mapping = {0x00020014u, 0x00020022u, 0x00020009u, 0x000f003fu};
    union { ULONGLONG alignment; BYTE bytes[8192]; } privilege_buffer;
    PRIVILEGE_SET *privileges = (PRIVILEGE_SET *)privilege_buffer.bytes;
    DWORD length = sizeof(privilege_buffer.bytes), granted = 0, immediate = 0, saved_error = GetLastError();
    DWORD open_error, duplicate_error = 0, source_close = 0, duplicate_close = 0, index;
    DWORD held_pid, process_identity_error = ERROR_SUCCESS;
    FILETIME creation, exit_time, kernel_time, user_time;
    BOOL api_success = FALSE, access_status = FALSE;
    int duplicate_attempted = 0, attempted = 0, compared = 0, identity = 0, groups = 0, privileges_match = 0, privilege_valid = 0;
    int source_close_attempted = 0, duplicate_close_attempted = 0, process_identity_observed = 0, valid;
    char duplicate_json[32], api_error_json[32], access_error_json[32], granted_json[32], count_json[32], control_json[32];
    char source_close_json[32], duplicate_close_json[32], length_json[32], digest_hex[65], digest_json[68] = "null";
    char held_pid_json[32], creation_json[32] = "null";
    ZeroMemory(&source_observation, sizeof(source_observation));
    ZeroMemory(&duplicate_observation, sizeof(duplicate_observation));
    ZeroMemory(&privilege_buffer, sizeof(privilege_buffer));
    held_pid = GetProcessId(process);
    if (held_pid == 0) process_identity_error = GetLastError();
    else if (!GetProcessTimes(process, &creation, &exit_time, &kernel_time, &user_time)) process_identity_error = GetLastError();
    else {
        process_identity_observed = 1;
        (void)StringCchPrintfA(creation_json, ARRAYSIZE(creation_json), "\"%08lx:%08lx\"", creation.dwHighDateTime, creation.dwLowDateTime);
    }
    diagnostic_dword(held_pid_json, held_pid, held_pid != 0);
    if (descriptor_observation->observed) {
        lab_hex(descriptor_observation->digest, sizeof(descriptor_observation->digest), digest_hex);
        (void)StringCchPrintfA(digest_json, ARRAYSIZE(digest_json), "\"%s\"", digest_hex);
    }
    if (!OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE, &source)) { open_error = GetLastError(); goto done; }
    open_error = ERROR_SUCCESS;
    observe_scm_token(source, pid, "source", &source_observation);
    duplicate_attempted = 1;
    if (!DuplicateTokenEx(source, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &duplicate)) {
        duplicate_error = GetLastError(); goto done;
    }
    observe_scm_token(duplicate, pid, "duplicate", &duplicate_observation);
    if (source_observation.valid && duplicate_observation.valid) {
        compared = 1;
        identity = EqualSid(source_observation.user->User.Sid, duplicate_observation.user->User.Sid)
            && same_luid(source_observation.statistics.AuthenticationId, duplicate_observation.statistics.AuthenticationId)
            && source_observation.session == duplicate_observation.session
            && source_observation.statistics.TokenType == TokenPrimary
            && duplicate_observation.statistics.TokenType == TokenImpersonation
            && duplicate_observation.statistics.ImpersonationLevel == SecurityImpersonation;
        groups = scm_groups_equal(source_observation.groups, duplicate_observation.groups);
        privileges_match = scm_privileges_equal(source_observation.privileges, duplicate_observation.privileges);
    }
    if (!process_identity_observed || held_pid != pid || !descriptor_observation->valid
            || !compared || !identity || !groups || !privileges_match) goto done;
    attempted = 1; SetLastError(ERROR_SUCCESS);
    api_success = AccessCheck(descriptor_observation->data, duplicate, SC_MANAGER_CONNECT,
        &mapping, privileges, &length, &granted, &access_status);
    immediate = GetLastError();
    if (api_success) {
        privilege_valid = length >= (DWORD)FIELD_OFFSET(PRIVILEGE_SET, Privilege)
            && length <= sizeof(privilege_buffer.bytes)
            && privileges->PrivilegeCount <=
                (length - (DWORD)FIELD_OFFSET(PRIVILEGE_SET, Privilege)) / sizeof(LUID_AND_ATTRIBUTES);
        if (privilege_valid) for (index = 0; index < privileges->PrivilegeCount; ++index)
            h3s_emit("{\"event\":\"h3s_scm_access_privilege\",\"phase\":\"processes\",\"pid\":%lu,"
                "\"index\":%lu,\"luid\":\"%08lx:%08lx\",\"attributes\":%lu}\n", pid, index,
                (DWORD)privileges->Privilege[index].Luid.HighPart, privileges->Privilege[index].Luid.LowPart,
                privileges->Privilege[index].Attributes);
    }
done:
    if (duplicate != NULL) {
        duplicate_close_attempted = 1;
        if (!CloseHandle(duplicate)) duplicate_close = GetLastError();
    }
    if (source != NULL) {
        source_close_attempted = 1;
        if (!CloseHandle(source)) source_close = GetLastError();
    }
    valid = process_identity_observed && held_pid == pid && descriptor_observation->valid
        && compared && identity && groups && privileges_match
        && attempted && api_success && privilege_valid && source_close_attempted && duplicate_close_attempted
        && source_close == ERROR_SUCCESS && duplicate_close == ERROR_SUCCESS;
    diagnostic_dword(duplicate_json, duplicate_error, duplicate_attempted);
    diagnostic_dword(api_error_json, api_success ? ERROR_SUCCESS : immediate, attempted);
    diagnostic_dword(access_error_json, access_status ? ERROR_SUCCESS : immediate, attempted && api_success);
    diagnostic_dword(granted_json, granted, attempted && api_success);
    diagnostic_dword(count_json, privileges->PrivilegeCount, attempted && api_success && privilege_valid);
    diagnostic_dword(control_json, privileges->Control, attempted && api_success && privilege_valid);
    diagnostic_dword(length_json, length, attempted);
    diagnostic_dword(source_close_json, source_close, source_close_attempted);
    diagnostic_dword(duplicate_close_json, duplicate_close, duplicate_close_attempted);
    h3s_emit("{\"event\":\"h3s_scm_access_check\",\"phase\":\"processes\",\"pid\":%lu,"
        "\"held_process_pid\":%s,\"process_creation_time\":%s,\"process_identity_error\":%lu,"
        "\"descriptor_phase\":\"before_processes\",\"sd_sha256\":%s,\"mask\":%lu,"
        "\"generic_read\":%lu,\"generic_write\":%lu,\"generic_execute\":%lu,\"generic_all\":%lu,"
        "\"source_open_error\":%lu,\"duplicate_error\":%s,\"source_query_valid\":%s,\"duplicate_query_valid\":%s,"
        "\"identity_match\":%s,\"groups_match\":%s,\"privileges_match\":%s,\"check_attempted\":%s,"
        "\"api_success\":%s,\"api_error\":%s,\"access_status\":%s,\"access_error\":%s,\"granted_access\":%s,"
        "\"privilege_count\":%s,\"privilege_control\":%s,\"privilege_buffer_bytes\":8192,\"privilege_set_bytes\":%s,"
        "\"privilege_set_valid\":%s,\"source_close_error\":%s,\"duplicate_close_error\":%s,"
        "\"diagnostic_only\":true,\"valid\":%s}\n", pid, held_pid_json, creation_json, process_identity_error,
        digest_json, (DWORD)SC_MANAGER_CONNECT,
        mapping.GenericRead, mapping.GenericWrite, mapping.GenericExecute, mapping.GenericAll, open_error, duplicate_json,
        h3s_bool(source_observation.valid), h3s_bool(duplicate_observation.valid), compared ? h3s_bool(identity) : "null",
        compared ? h3s_bool(groups) : "null", compared ? h3s_bool(privileges_match) : "null", h3s_bool(attempted),
        attempted ? h3s_bool(api_success) : "null", api_error_json, attempted && api_success ? h3s_bool(access_status) : "null",
        access_error_json, granted_json, count_json, control_json, length_json,
        attempted && api_success ? h3s_bool(privilege_valid) : "null", source_close_json, duplicate_close_json, h3s_bool(valid));
    release_scm_token(&source_observation); release_scm_token(&duplicate_observation);
    SetLastError(saved_error);
}

static void observe_scm_before_setup(void)
{
    ScmDescriptorObservation observation;
    DWORD saved_error = GetLastError();
    observe_scm_descriptor("before_setup", 0, &observation);
    if (observation.valid) {
        memcpy(host.scm_before, observation.digest, sizeof(host.scm_before)); host.scm_before_valid = 1;
    }
    if (observation.data != NULL) HeapFree(GetProcessHeap(), 0, observation.data);
    SetLastError(saved_error);
}

/* Authz consumes a QUERY-only source token. It is a separate diagnostic engine;
 * the original Win32 AccessCheck attempt and its evidence above are unchanged. */
static int authz_sid_in_buffer(const void *buffer, DWORD bytes, PSID sid)
{
    ULONG_PTR begin = (ULONG_PTR)buffer, address = (ULONG_PTR)sid;
    DWORD offset, sid_bytes;
    BYTE count;
    if (buffer == NULL || sid == NULL || address < begin || address - begin > bytes) return 0;
    offset = (DWORD)(address - begin);
    if (bytes - offset < 8u) return 0;
    count = ((const BYTE *)sid)[1];
    if (count > SID_MAX_SUB_AUTHORITIES) return 0;
    sid_bytes = 8u + 4u * count;
    return sid_bytes <= bytes - offset && IsValidSid(sid) && GetLengthSid(sid) == sid_bytes;
}

static int authz_groups_valid(const TOKEN_GROUPS *groups, DWORD bytes)
{
    DWORD index;
    if (groups == NULL || bytes < sizeof(DWORD) || groups->GroupCount > 1024u) return 0;
    if (groups->GroupCount == 0) return 1;
    if (bytes < (DWORD)FIELD_OFFSET(TOKEN_GROUPS, Groups) + groups->GroupCount * sizeof(SID_AND_ATTRIBUTES)) return 0;
    for (index = 0; index < groups->GroupCount; ++index)
        if (!authz_sid_in_buffer(groups, bytes, groups->Groups[index].Sid)) return 0;
    return 1;
}

static int authz_privileges_valid(const TOKEN_PRIVILEGES *privileges, DWORD bytes)
{
    return privileges != NULL && bytes >= sizeof(DWORD) && privileges->PrivilegeCount <= 128u
        && bytes >= (DWORD)FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges) + privileges->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES);
}

static void *authz_identity_data(HANDLE token, AUTHZ_CLIENT_CONTEXT_HANDLE context,
    TOKEN_INFORMATION_CLASS token_kind, AUTHZ_CONTEXT_INFORMATION_CLASS context_kind, DWORD *length, DWORD *error)
{
    DWORD needed = 0, actual = 0, immediate;
    void *data;
    BOOL queried;
    if (context != NULL) queried = AuthzGetInformationFromContext(context, context_kind, 0, &needed, NULL);
    else queried = GetTokenInformation(token, token_kind, NULL, 0, &needed);
    immediate = queried ? ERROR_SUCCESS : GetLastError();
    if (queried || immediate != ERROR_INSUFFICIENT_BUFFER) { *error = immediate != 0 ? immediate : ERROR_INVALID_DATA; return NULL; }
    if (needed == 0 || needed > H3S_REPORT_LIMIT) { *error = ERROR_INVALID_DATA; return NULL; }
    data = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, needed);
    if (data == NULL) { *error = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    if (context != NULL) queried = AuthzGetInformationFromContext(context, context_kind, needed, &actual, data);
    else queried = GetTokenInformation(token, token_kind, data, needed, &actual);
    immediate = queried ? ERROR_SUCCESS : GetLastError();
    if (!queried || actual == 0 || actual > needed) {
        *error = queried ? ERROR_INVALID_DATA : immediate;
        HeapFree(GetProcessHeap(), 0, data); return NULL;
    }
    *length = actual; *error = ERROR_SUCCESS;
    return data;
}

static int emit_authz_groups(DWORD pid, const char *origin, const char *set, const TOKEN_GROUPS *groups, DWORD *error)
{
    DWORD index;
    for (index = 0; index < groups->GroupCount; ++index) {
        LPWSTR text = NULL;
        if (!ConvertSidToStringSidW(groups->Groups[index].Sid, &text)) { *error = GetLastError(); return 0; }
        h3s_emit("{\"event\":\"h3s_authz_group\",\"method\":\"AUTHZ_QUERY_ONLY\",\"phase\":\"processes\",\"pid\":%lu,"
            "\"origin\":\"%s\",\"set\":\"%s\",\"index\":%lu,\"sid\":\"%S\",\"attributes\":%lu}\n",
            pid, origin, set, index, text, groups->Groups[index].Attributes);
        LocalFree(text);
    }
    return 1;
}

static void observe_authz_identity(HANDLE token, AUTHZ_CLIENT_CONTEXT_HANDLE context, DWORD pid,
    const char *origin, AuthzIdentityObservation *observation)
{
    DWORD error = ERROR_SUCCESS, length = 0, index;
    LPWSTR user_text = NULL;
    BYTE digest[32];
    char user_json[256] = "null", digest_json[68] = "null", hex[65], attributes_json[32], groups_json[32];
    char restricted_json[32], privileges_json[32], kind_json[32], session_json[32], auth_json[32], token_json[32], modified_json[32];
    const char *stage = "USER";
    ZeroMemory(observation, sizeof(*observation));
    observation->user = authz_identity_data(token, context, TokenUser, AuthzContextInfoUserSid, &observation->user_bytes, &error);
    if (observation->user == NULL) goto done;
    stage = "GROUPS";
    observation->groups = authz_identity_data(token, context, TokenGroups, AuthzContextInfoGroupsSids, &observation->group_bytes, &error);
    if (observation->groups == NULL) goto done;
    stage = "RESTRICTED";
    observation->restricted = authz_identity_data(token, context, TokenRestrictedSids, AuthzContextInfoRestrictedSids,
        &observation->restricted_bytes, &error);
    if (observation->restricted == NULL) goto done;
    stage = "PRIVILEGES";
    observation->privileges = authz_identity_data(token, context, TokenPrivileges, AuthzContextInfoPrivileges,
        &observation->privilege_bytes, &error);
    if (observation->privileges == NULL) goto done;
    if (context == NULL) {
        stage = "STATISTICS";
        if (!GetTokenInformation(token, TokenStatistics, &observation->statistics, sizeof(observation->statistics), &length)) {
            error = GetLastError(); goto done;
        }
        if (length != sizeof(observation->statistics)) { stage = "STATISTICS_LENGTH"; error = ERROR_INVALID_DATA; goto done; }
        stage = "SESSION";
        if (!GetTokenInformation(token, TokenSessionId, &observation->session, sizeof(observation->session), &length)) {
            error = GetLastError(); goto done;
        }
        if (length != sizeof(observation->session)) { stage = "SESSION_LENGTH"; error = ERROR_INVALID_DATA; goto done; }
    }
    stage = "LAYOUT";
    if (observation->user_bytes < sizeof(TOKEN_USER)
            || !authz_sid_in_buffer(observation->user, observation->user_bytes, observation->user->User.Sid)
            || !authz_groups_valid(observation->groups, observation->group_bytes)
            || !authz_groups_valid(observation->restricted, observation->restricted_bytes)
            || !authz_privileges_valid(observation->privileges, observation->privilege_bytes)
            || (context == NULL && (observation->statistics.GroupCount != observation->groups->GroupCount
                || observation->statistics.PrivilegeCount != observation->privileges->PrivilegeCount))) {
        error = ERROR_INVALID_DATA; goto done;
    }
    stage = "USER_TEXT";
    if (!ConvertSidToStringSidW(observation->user->User.Sid, &user_text)) { error = GetLastError(); goto done; }
    stage = "USER_HASH";
    if (!h3s_json_wide(user_text, user_json, sizeof(user_json))
            || !lab_sha256(observation->user->User.Sid, GetLengthSid(observation->user->User.Sid), digest)) {
        error = ERROR_INVALID_DATA; goto done;
    }
    lab_hex(digest, sizeof(digest), hex);
    (void)StringCchPrintfA(digest_json, ARRAYSIZE(digest_json), "\"%s\"", hex);
    stage = "GROUP_ROWS";
    if (!emit_authz_groups(pid, origin, "normal", observation->groups, &error)) goto done;
    stage = "RESTRICTED_ROWS";
    if (!emit_authz_groups(pid, origin, "restricted", observation->restricted, &error)) goto done;
    stage = "PRIVILEGE_ROWS";
    for (index = 0; index < observation->privileges->PrivilegeCount; ++index) {
        LUID_AND_ATTRIBUTES *privilege = &observation->privileges->Privileges[index];
        wchar_t name[128];
        DWORD count = ARRAYSIZE(name);
        if (!LookupPrivilegeNameW(NULL, &privilege->Luid, name, &count)) { error = GetLastError(); goto done; }
        h3s_emit("{\"event\":\"h3s_authz_privilege\",\"method\":\"AUTHZ_QUERY_ONLY\",\"phase\":\"processes\",\"pid\":%lu,"
            "\"origin\":\"%s\",\"index\":%lu,\"luid\":\"%08lx:%08lx\",\"name\":\"%S\",\"attributes\":%lu}\n",
            pid, origin, index, (DWORD)privilege->Luid.HighPart, privilege->Luid.LowPart, name, privilege->Attributes);
    }
    stage = "COMPLETE"; observation->valid = 1;
done:
    diagnostic_dword(attributes_json, observation->valid ? observation->user->User.Attributes : 0, observation->valid);
    diagnostic_dword(groups_json, observation->valid ? observation->groups->GroupCount : 0, observation->valid);
    diagnostic_dword(restricted_json, observation->valid ? observation->restricted->GroupCount : 0, observation->valid);
    diagnostic_dword(privileges_json, observation->valid ? observation->privileges->PrivilegeCount : 0, observation->valid);
    diagnostic_dword(kind_json, (DWORD)observation->statistics.TokenType, observation->valid && context == NULL);
    diagnostic_dword(session_json, observation->session, observation->valid && context == NULL);
    scm_luid_json(auth_json, observation->statistics.AuthenticationId, observation->valid && context == NULL);
    scm_luid_json(token_json, observation->statistics.TokenId, observation->valid && context == NULL);
    scm_luid_json(modified_json, observation->statistics.ModifiedId, observation->valid && context == NULL);
    h3s_emit("{\"event\":\"h3s_authz_identity\",\"method\":\"AUTHZ_QUERY_ONLY\",\"phase\":\"processes\",\"pid\":%lu,"
        "\"origin\":\"%s\",\"stage\":\"%s\",\"error\":%lu,\"user_sid\":%s,\"user_sid_sha256\":%s,\"user_attributes\":%s,"
        "\"group_count\":%s,\"restricted_count\":%s,\"privilege_count\":%s,\"token_type\":%s,\"session_id\":%s,"
        "\"authentication_id\":%s,\"token_id\":%s,\"modified_id\":%s,\"valid\":%s}\n", pid, origin, stage, error,
        observation->valid ? user_json : "null", observation->valid ? digest_json : "null", attributes_json,
        groups_json, restricted_json, privileges_json, kind_json, session_json, auth_json, token_json, modified_json, h3s_bool(observation->valid));
    if (user_text != NULL) LocalFree(user_text);
}

static void release_authz_identity(AuthzIdentityObservation *observation)
{
    if (observation->user != NULL) HeapFree(GetProcessHeap(), 0, observation->user);
    if (observation->groups != NULL) HeapFree(GetProcessHeap(), 0, observation->groups);
    if (observation->restricted != NULL) HeapFree(GetProcessHeap(), 0, observation->restricted);
    if (observation->privileges != NULL) HeapFree(GetProcessHeap(), 0, observation->privileges);
}

static int authz_descriptor_supported(DWORD pid, const ScmDescriptorObservation *observation)
{
    PACL dacl = NULL;
    BOOL present = FALSE, defaulted = FALSE;
    DWORD error = ERROR_SUCCESS, index, unsupported_ace = 0, unsupported_flags = 0, unsupported_mask = 0, unsupported_sid = 0;
    int count_observed = 0, scanned = 0, compatible = 0;
    char digest_json[68] = "null", hex[65], count_json[32], ace_json[32], flags_json[32], mask_json[32], sid_json[32];
    const char *reason = "DESCRIPTOR_UNAVAILABLE";
    if (observation->observed) {
        lab_hex(observation->digest, sizeof(observation->digest), hex);
        (void)StringCchPrintfA(digest_json, ARRAYSIZE(digest_json), "\"%s\"", hex);
    }
    if (!observation->valid) { error = ERROR_INVALID_SECURITY_DESCR; goto done; }
    if (!GetSecurityDescriptorDacl(observation->data, &present, &dacl, &defaulted)) {
        error = GetLastError(); reason = "DACL_QUERY_FAILED"; goto done;
    }
    if (!present || dacl == NULL) { error = ERROR_NOT_SUPPORTED; reason = "DACL_UNAVAILABLE"; goto done; }
    if (!IsValidAcl(dacl)) { error = ERROR_INVALID_ACL; reason = "INVALID_ACL"; goto done; }
    count_observed = 1;
    for (index = 0; index < dacl->AceCount; ++index) {
        ACE_HEADER *header = NULL;
        ACCESS_ALLOWED_ACE *ace;
        PSID sid;
        LPWSTR sid_text = NULL;
        if (!GetAce(dacl, index, (void **)&header)) { error = GetLastError(); reason = "ACE_QUERY_FAILED"; goto done; }
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE && header->AceType != ACCESS_DENIED_ACE_TYPE) {
            ++unsupported_ace; continue;
        }
        if (header->AceSize < 16u) { error = ERROR_INVALID_ACL; reason = "INVALID_ACE"; goto done; }
        ace = (ACCESS_ALLOWED_ACE *)header; sid = (BYTE *)ace + 8u;
        if (!authz_sid_in_buffer(ace, header->AceSize, sid) || header->AceSize != 8u + GetLengthSid(sid)) {
            error = ERROR_INVALID_ACL; reason = "INVALID_ACE"; goto done;
        }
        if (header->AceFlags != 0) ++unsupported_flags;
        if ((ace->Mask & ~(DWORD)SC_MANAGER_ALL_ACCESS) != 0) ++unsupported_mask;
        if (!ConvertSidToStringSidW(sid, &sid_text)) { error = GetLastError(); reason = "ACE_SID_TEXT_FAILED"; goto done; }
        if (wcscmp(sid_text, L"S-1-5-10") == 0 || wcscmp(sid_text, L"S-1-3-4") == 0) ++unsupported_sid;
        LocalFree(sid_text);
    }
    scanned = 1;
    compatible = unsupported_ace == 0 && unsupported_flags == 0 && unsupported_mask == 0 && unsupported_sid == 0;
    reason = compatible ? "SIMPLE_DACL_SUPPORTED" : "UNSUPPORTED_ACE_SEMANTICS";
    error = compatible ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED;
done:
    diagnostic_dword(count_json, count_observed ? (DWORD)dacl->AceCount : 0, count_observed);
    diagnostic_dword(ace_json, unsupported_ace, scanned);
    diagnostic_dword(flags_json, unsupported_flags, scanned);
    diagnostic_dword(mask_json, unsupported_mask, scanned);
    diagnostic_dword(sid_json, unsupported_sid, scanned);
    h3s_emit("{\"event\":\"h3s_authz_descriptor\",\"method\":\"AUTHZ_QUERY_ONLY\",\"phase\":\"processes\",\"pid\":%lu,"
        "\"sd_sha256\":%s,\"compatible\":%s,\"reason\":\"%s\",\"ace_count\":%s,\"unsupported_ace_count\":%s,"
        "\"unsupported_flags_count\":%s,\"unsupported_mask_count\":%s,\"unsupported_sid_count\":%s,"
        "\"validation_error\":%lu,\"diagnostic_only\":true}\n", pid, digest_json, h3s_bool(compatible), reason,
        count_json, ace_json, flags_json, mask_json, sid_json, error);
    return compatible;
}

static void observe_authz_access(HANDLE process, DWORD pid, const ScmDescriptorObservation *descriptor_observation)
{
    HANDLE token = NULL;
    AUTHZ_RESOURCE_MANAGER_HANDLE manager = NULL;
    AUTHZ_CLIENT_CONTEXT_HANDLE context = NULL;
    AuthzIdentityObservation source_observation, context_observation;
    AUTHZ_ACCESS_REQUEST request;
    AUTHZ_ACCESS_REPLY reply;
    LUID identifier = {0, 0};
    FILETIME creation, exit_time, kernel_time, user_time;
    DWORD saved_error = GetLastError(), held_pid, identity_error = ERROR_SUCCESS, open_error;
    DWORD manager_error = ERROR_SUCCESS, context_error = ERROR_SUCCESS, api_error = ERROR_SUCCESS;
    DWORD granted = 0, reply_error = 0, sacl_storage = 0;
    DWORD context_free_error = 0, manager_free_error = 0, token_close_error = 0;
    BOOL api_success = FALSE, context_free_success = FALSE, manager_free_success = FALSE, token_close_success = FALSE;
    int process_observed = 0, descriptor_compatible, manager_attempted = 0, context_attempted = 0, source_actor_match = 0;
    int compared = 0, user_match = 0, groups_match = 0, restricted_match = 0, privileges_match = 0, check_attempted = 0;
    int context_free_attempted = 0, manager_free_attempted = 0, token_close_attempted = 0, complete;
    char held_pid_json[32], creation_json[32] = "null", digest_json[68] = "null", hex[65];
    char manager_error_json[32], context_error_json[32], api_error_json[32], reply_error_json[32], granted_json[32];
    char context_free_json[32], manager_free_json[32], token_close_json[32];
    const char *outcome = "UNKNOWN";
    ZeroMemory(&source_observation, sizeof(source_observation));
    ZeroMemory(&context_observation, sizeof(context_observation));
    ZeroMemory(&request, sizeof(request)); ZeroMemory(&reply, sizeof(reply));
    request.DesiredAccess = SC_MANAGER_CONNECT;
    reply.ResultListLength = 1; reply.GrantedAccessMask = &granted; reply.SaclEvaluationResults = &sacl_storage; reply.Error = &reply_error;
    held_pid = GetProcessId(process);
    if (held_pid == 0) identity_error = GetLastError();
    else if (!GetProcessTimes(process, &creation, &exit_time, &kernel_time, &user_time)) identity_error = GetLastError();
    else {
        process_observed = 1;
        (void)StringCchPrintfA(creation_json, ARRAYSIZE(creation_json), "\"%08lx:%08lx\"", creation.dwHighDateTime, creation.dwLowDateTime);
    }
    diagnostic_dword(held_pid_json, held_pid, held_pid != 0);
    if (descriptor_observation->observed) {
        lab_hex(descriptor_observation->digest, sizeof(descriptor_observation->digest), hex);
        (void)StringCchPrintfA(digest_json, ARRAYSIZE(digest_json), "\"%s\"", hex);
    }
    descriptor_compatible = authz_descriptor_supported(pid, descriptor_observation);
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) { open_error = GetLastError(); goto done; }
    open_error = ERROR_SUCCESS;
    observe_authz_identity(token, NULL, pid, "source_token", &source_observation);
    if (source_observation.valid) source_actor_match = host.authz_actor_observed && host.authz_actor_pid == pid
        && source_observation.statistics.TokenType == TokenPrimary
        && EqualSid(source_observation.user->User.Sid, host.ledger.user_sid)
        && source_observation.session == host.authz_actor_session
        && same_luid(source_observation.statistics.AuthenticationId, host.authz_actor_authentication_id);
    if (!process_observed || held_pid != pid || !source_actor_match) goto done;
    manager_attempted = 1;
    if (!AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT, NULL, NULL, NULL, NULL, &manager)) {
        manager_error = GetLastError(); goto done;
    }
    context_attempted = 1;
    if (!AuthzInitializeContextFromToken(0, token, manager, NULL, identifier, NULL, &context)) {
        context_error = GetLastError(); goto done;
    }
    observe_authz_identity(NULL, context, pid, "authz_context", &context_observation);
    if (source_observation.valid && context_observation.valid) {
        compared = 1;
        user_match = EqualSid(source_observation.user->User.Sid, context_observation.user->User.Sid)
            && source_observation.user->User.Attributes == context_observation.user->User.Attributes;
        groups_match = scm_groups_equal(source_observation.groups, context_observation.groups);
        restricted_match = scm_groups_equal(source_observation.restricted, context_observation.restricted);
        privileges_match = scm_privileges_equal(source_observation.privileges, context_observation.privileges);
    }
    if (!descriptor_compatible || !compared || !user_match || !groups_match || !restricted_match || !privileges_match) goto done;
    check_attempted = 1;
    api_success = AuthzAccessCheck(0, context, &request, NULL, descriptor_observation->data, NULL, 0, &reply, NULL);
    api_error = api_success ? ERROR_SUCCESS : GetLastError();
    if (api_success && reply_error == ERROR_SUCCESS && granted == SC_MANAGER_CONNECT) outcome = "ALLOWED";
    else if (api_success && reply_error == ERROR_ACCESS_DENIED && granted == 0) outcome = "DENIED";
done:
    if (context != NULL) {
        context_free_attempted = 1; context_free_success = AuthzFreeContext(context);
        context_free_error = context_free_success ? ERROR_SUCCESS : GetLastError();
    }
    if (manager != NULL) {
        manager_free_attempted = 1; manager_free_success = AuthzFreeResourceManager(manager);
        manager_free_error = manager_free_success ? ERROR_SUCCESS : GetLastError();
    }
    if (token != NULL) {
        token_close_attempted = 1; token_close_success = CloseHandle(token);
        token_close_error = token_close_success ? ERROR_SUCCESS : GetLastError();
    }
    complete = process_observed && held_pid == pid && descriptor_compatible && source_actor_match && compared
        && user_match && groups_match && restricted_match && privileges_match && check_attempted && api_success
        && strcmp(outcome, "UNKNOWN") != 0 && context_free_success && manager_free_success && token_close_success;
    diagnostic_dword(manager_error_json, manager_error, manager_attempted);
    diagnostic_dword(context_error_json, context_error, context_attempted);
    diagnostic_dword(api_error_json, api_error, check_attempted);
    diagnostic_dword(reply_error_json, reply_error, check_attempted && api_success);
    diagnostic_dword(granted_json, granted, check_attempted && api_success);
    diagnostic_dword(context_free_json, context_free_error, context_free_attempted);
    diagnostic_dword(manager_free_json, manager_free_error, manager_free_attempted);
    diagnostic_dword(token_close_json, token_close_error, token_close_attempted);
    h3s_emit("{\"event\":\"h3s_authz_check\",\"method\":\"AUTHZ_QUERY_ONLY\",\"phase\":\"processes\",\"pid\":%lu,"
        "\"held_process_pid\":%s,\"process_creation_time\":%s,\"process_identity_error\":%lu,\"sd_sha256\":%s,"
        "\"descriptor_compatible\":%s,\"source_open_access\":%lu,\"source_open_error\":%lu,\"source_query_valid\":%s,\"source_actor_match\":%s,"
        "\"resource_manager_flags\":%lu,\"resource_manager_error\":%s,\"context_flags\":0,\"context_error\":%s,\"context_query_valid\":%s,"
        "\"user_match\":%s,\"groups_match\":%s,\"restricted_match\":%s,\"privileges_match\":%s,\"request_flags\":0,\"desired_access\":%lu,"
        "\"reply_length\":1,\"cache_requested\":false,\"audit_requested\":false,\"callbacks_configured\":false,\"check_attempted\":%s,"
        "\"api_success\":%s,\"api_error\":%s,\"reply_error\":%s,\"granted_access\":%s,\"outcome\":\"%s\","
        "\"sacl_evaluation\":\"NOT_REQUESTED\",\"sacl_evaluation_result\":null,\"context_free_success\":%s,\"context_free_error\":%s,"
        "\"resource_manager_free_success\":%s,\"resource_manager_free_error\":%s,\"source_close_success\":%s,\"source_close_error\":%s,"
        "\"diagnostic_only\":true,\"valid\":%s}\n", pid, held_pid_json, creation_json, identity_error, digest_json,
        h3s_bool(descriptor_compatible), (DWORD)TOKEN_QUERY, open_error, h3s_bool(source_observation.valid),
        source_observation.valid ? h3s_bool(source_actor_match) : "null", (DWORD)AUTHZ_RM_FLAG_NO_AUDIT, manager_error_json,
        context_error_json, h3s_bool(context_observation.valid), compared ? h3s_bool(user_match) : "null",
        compared ? h3s_bool(groups_match) : "null", compared ? h3s_bool(restricted_match) : "null", compared ? h3s_bool(privileges_match) : "null",
        (DWORD)SC_MANAGER_CONNECT, h3s_bool(check_attempted), check_attempted ? h3s_bool(api_success) : "null", api_error_json,
        reply_error_json, granted_json, outcome, context_free_attempted ? h3s_bool(context_free_success) : "null", context_free_json,
        manager_free_attempted ? h3s_bool(manager_free_success) : "null", manager_free_json,
        token_close_attempted ? h3s_bool(token_close_success) : "null", token_close_json, h3s_bool(complete));
    release_authz_identity(&source_observation); release_authz_identity(&context_observation);
    SetLastError(saved_error);
}

static void observe_scm_before_processes(HANDLE process, DWORD pid)
{
    ScmDescriptorObservation observation;
    DWORD saved_error = GetLastError();
    observe_scm_descriptor("before_processes", pid, &observation);
    observe_scm_access(process, pid, &observation);
    observe_authz_access(process, pid, &observation);
    if (observation.data != NULL) HeapFree(GetProcessHeap(), 0, observation.data);
    SetLastError(saved_error);
}

static PSECURITY_DESCRIPTOR descriptor(int directory, DWORD service_mask, DWORD user_mask, int service_object)
{
    LPWSTR owner = NULL, service = NULL, user = NULL;
    wchar_t sddl[2048], ace[512];
    PSECURITY_DESCRIPTOR result = NULL;
    const wchar_t *flags = directory ? L"OICI" : L"";
    DWORD owner_mask = service_object ? SERVICE_ALL_ACCESS : FILE_ALL_ACCESS;
    if (!ConvertSidToStringSidW(host.ledger.controller_sid, &owner)
            || FAILED(StringCchPrintfW(sddl, ARRAYSIZE(sddl), L"O:%sD:P(A;%s;0x%08lx;;;SY)(A;%s;0x%08lx;;;%s)",
                owner, flags, owner_mask, flags, owner_mask, owner))) goto done;
    if (service_mask) {
        if (!ConvertSidToStringSidW(host.ledger.service_sid, &service)
                || FAILED(StringCchPrintfW(ace, ARRAYSIZE(ace), L"(A;%s;0x%08lx;;;%s)", flags, service_mask, service))
                || FAILED(StringCchCatW(sddl, ARRAYSIZE(sddl), ace))) goto done;
    }
    if (user_mask) {
        if (!ConvertSidToStringSidW(host.ledger.user_sid, &user)
                || FAILED(StringCchPrintfW(ace, ARRAYSIZE(ace), L"(A;%s;0x%08lx;;;%s)", flags, user_mask, user))
                || FAILED(StringCchCatW(sddl, ARRAYSIZE(sddl), ace))) goto done;
    }
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &result, NULL)) result = NULL;
done:
    if (owner != NULL) LocalFree(owner);
    if (service != NULL) LocalFree(service);
    if (user != NULL) LocalFree(user);
    return result;
}

static int expected_sd(PSECURITY_DESCRIPTOR sd, int directory, DWORD service_mask, DWORD user_mask, int service_object)
{
    PSID owner = NULL;
    PACL dacl = NULL;
    BOOL present, defaulted;
    SECURITY_DESCRIPTOR_CONTROL control;
    BYTE system[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system), revision, index, seen = 0;
    DWORD expected_count = 2u + (service_mask ? 1u : 0u) + (user_mask ? 1u : 0u);
    BYTE flags = directory ? OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE : 0;
    DWORD full = service_object ? SERVICE_ALL_ACCESS : FILE_ALL_ACCESS;
    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, system, &system_size)
            || !GetSecurityDescriptorOwner(sd, &owner, &defaulted) || owner == NULL || !EqualSid(owner, host.ledger.controller_sid)
            || !GetSecurityDescriptorControl(sd, &control, &revision) || !(control & SE_DACL_PROTECTED)
            || !GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || dacl == NULL || dacl->AceCount != expected_count) return 0;
    for (index = 0; index < dacl->AceCount; ++index) {
        ACCESS_ALLOWED_ACE *ace;
        PSID sid;
        DWORD marker, mask;
        if (!GetAce(dacl, index, (void **)&ace) || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != flags) return 0;
        sid = &ace->SidStart;
        if (EqualSid(sid, system)) { marker = 1; mask = full; }
        else if (EqualSid(sid, host.ledger.controller_sid)) { marker = 2; mask = full; }
        else if (service_mask && EqualSid(sid, host.ledger.service_sid)) { marker = 4; mask = service_mask; }
        else if (user_mask && EqualSid(sid, host.ledger.user_sid)) { marker = 8; mask = user_mask; }
        else return 0;
        if ((seen & marker) || ace->Mask != mask) return 0;
        seen |= marker;
    }
    return seen == (3u | (service_mask ? 4u : 0u) | (user_mask ? 8u : 0u));
}

static int set_file_sd(const wchar_t *path, int directory, DWORD service_mask, DWORD user_mask)
{
    PSECURITY_DESCRIPTOR sd = descriptor(directory, service_mask, user_mask, 0);
    PACL dacl = NULL;
    BOOL present, defaulted;
    DWORD status = ERROR_INVALID_SECURITY_DESCR;
    if (sd != NULL && GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present)
        status = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
            | PROTECTED_DACL_SECURITY_INFORMATION, host.ledger.controller_sid, NULL, dacl, NULL);
    if (sd != NULL) LocalFree(sd);
    if (status != ERROR_SUCCESS) SetLastError(status);
    return status == ERROR_SUCCESS;
}

static int make_directory(const wchar_t *path, DWORD service_mask, DWORD user_mask)
{
    PSECURITY_DESCRIPTOR sd = descriptor(1, service_mask, user_mask, 0);
    SECURITY_ATTRIBUTES sa;
    DWORD error;
    int ok;
    ZeroMemory(&sa, sizeof(sa)); sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = sd;
    if (sd == NULL) return 0;
    ok = CreateDirectoryW(path, &sa) != 0; error = GetLastError(); LocalFree(sd);
    if (!ok) SetLastError(error);
    return ok;
}

static int save_ledger(void)
{
    wchar_t temporary[H3S_PATH_CHARS];
    PSECURITY_DESCRIPTOR sd;
    DWORD error = ERROR_INVALID_DATA;
    int ok = 0;
    sd = descriptor(0, host.ledger.service_sid_known ? FILE_GENERIC_READ : 0, 0, 0);
    if (sd == NULL || !h3s_join(temporary, host.ledger.root, L"ownership.new")) goto done;
    if (!h3s_write_new(temporary, &host.ledger, sizeof(host.ledger), sd)) { error = GetLastError(); goto done; }
    if (!MoveFileExW(temporary, host.ledger_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { error = GetLastError(); goto done; }
    host.ledger_written = 1; ok = 1;
done:
    if (sd != NULL) LocalFree(sd);
    if (!ok) SetLastError(error);
    return ok;
}

static int snapshot_file(const wchar_t *path, const char *object, const char *phase,
        int directory, DWORD service_mask, DWORD user_mask, FileObservation *out)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info;
    PSECURITY_DESCRIPTOR sd = NULL;
    char content[65], security[65];
    int ok = 0;
    ZeroMemory(out, sizeof(*out));
    if (!h3s_ordinary(path, 0)) goto done;
    file = CreateFileW(path, FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, &info)
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            || !!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != !!directory || (!directory && info.nNumberOfLinks != 1)
            || GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) != ERROR_SUCCESS
            || !expected_sd(sd, directory, service_mask, user_mask, 0)
            || !lab_sha256(sd, GetSecurityDescriptorLength(sd), out->security)) goto done;
    out->volume = info.dwVolumeSerialNumber; out->high = info.nFileIndexHigh; out->low = info.nFileIndexLow;
    out->directory = (DWORD)directory;
    CloseHandle(file); file = INVALID_HANDLE_VALUE;
    if (!directory && !h3s_hash_file(path, out->digest, &out->bytes)) goto done;
    lab_hex(out->digest, 32, content); lab_hex(out->security, 32, security);
    h3s_emit("{\"event\":\"h3s_file\",\"phase\":\"%s\",\"object\":\"%s\",\"directory\":%s,"
        "\"sha256\":\"%s\",\"file_id\":\"%08lx:%08lx:%08lx\",\"security_sha256\":\"%s\","
        "\"bytes\":%llu,\"expected_acl\":true}\n", phase, object, h3s_bool(directory), content,
        out->volume, out->high, out->low, security, out->bytes);
    ok = 1;
done:
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (sd != NULL) LocalFree(sd);
    return ok;
}

static int profile_present(PSID sid, int *present)
{
    LPWSTR text = NULL;
    wchar_t key[320];
    HKEY opened = NULL;
    LSTATUS status = ERROR_INVALID_DATA;
    if (!ConvertSidToStringSidW(sid, &text)
            || FAILED(StringCchPrintfW(key, ARRAYSIZE(key), L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s", text))) goto done;
    status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ | KEY_WOW64_64KEY, &opened);
    if (status == ERROR_FILE_NOT_FOUND) { *present = 0; status = ERROR_SUCCESS; }
    else if (status == ERROR_SUCCESS) *present = 1;
done:
    if (opened != NULL) RegCloseKey(opened);
    if (text != NULL) LocalFree(text);
    if (status != ERROR_SUCCESS) SetLastError((DWORD)status);
    return status == ERROR_SUCCESS;
}

static int observe_profile(HANDLE process, PSID sid, const char *role)
{
    HANDLE token = NULL;
    wchar_t directory[H3S_PATH_CHARS];
    DWORD count = ARRAYSIZE(directory);
    BYTE digest[32];
    char hex[65];
    int present = 0, valid = 0, path_observed;
    DWORD path_error;
    ZeroMemory(digest, sizeof(digest));
    if (!profile_present(sid, &present) || !OpenProcessToken(process, TOKEN_QUERY, &token)) goto done;
    path_observed = GetUserProfileDirectoryW(token, directory, &count) != 0;
    path_error = path_observed ? ERROR_SUCCESS : GetLastError();
    if (present && !path_observed) goto done;
    if (path_observed && !lab_sha256((BYTE *)directory, (ULONG)(wcslen(directory) * sizeof(wchar_t)), digest)) goto done;
    lab_hex(digest, 32, hex);
    h3s_emit("{\"event\":\"h3s_profile\",\"role\":\"%s\",\"phase\":\"observed\",\"registry_present\":%s,"
        "\"path_observed\":%s,\"path_error\":%lu,\"path_sha256_utf16le\":\"%s\"}\n",
        role, h3s_bool(present), h3s_bool(path_observed), path_error, hex);
    valid = 1;
done:
    if (token != NULL) CloseHandle(token);
    return valid;
}

static int lookup_sid(const wchar_t *name, BYTE sid[SECURITY_MAX_SID_SIZE])
{
    wchar_t domain[256];
    DWORD bytes = SECURITY_MAX_SID_SIZE, characters = ARRAYSIZE(domain);
    SID_NAME_USE use;
    return LookupAccountNameW(NULL, name, sid, &bytes, domain, &characters, &use)
        && IsValidSid(sid) && bytes <= SECURITY_MAX_SID_SIZE;
}

static int make_account(void)
{
    USER_INFO_1 account;
    USER_INFO_23 *readback = NULL;
    LOCALGROUP_MEMBERS_INFO_0 member;
    BYTE random[32], users_sid[SECURITY_MAX_SID_SIZE];
    char hex[65];
    wchar_t users_name[256], domain[256];
    DWORD index, parameter = 0, bytes = sizeof(users_sid), name_count = ARRAYSIZE(users_name), domain_count = ARRAYSIZE(domain);
    SID_NAME_USE use;
    NET_API_STATUS status;
    int present = 0, ok = 0;
    LPWSTR sid_text = NULL;
    BYTE sid_digest[32];
    char sid_hex[65];
    if (!lab_random(random, sizeof(random))) return 0;
    lab_hex(random, sizeof(random), hex); SecureZeroMemory(random, sizeof(random));
    if (FAILED(StringCchCopyW(host.password, ARRAYSIZE(host.password), L"Aa9!"))) return 0;
    for (index = 0; index < 64; ++index) host.password[index + 4] = (wchar_t)hex[index];
    host.password[68] = L'\0'; SecureZeroMemory(hex, sizeof(hex));
    ZeroMemory(&account, sizeof(account));
    account.usri1_name = host.ledger.user; account.usri1_password = host.password;
    account.usri1_priv = USER_PRIV_USER; account.usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD;
    account.usri1_comment = host.comment;
    status = NetUserAdd(NULL, 1, (BYTE *)&account, &parameter);
    if (status != NERR_Success) { h3s_error("controller", "NET_USER_ADD", status); SetLastError(status); return 0; }
    host.ledger.account_created = 1;
    if (!save_ledger()) return 0;
    status = NetUserGetInfo(NULL, host.ledger.user, 23, (BYTE **)&readback);
    if (status != NERR_Success) { SetLastError(status); goto done; }
    if (readback->usri23_comment == NULL || wcscmp(readback->usri23_comment, host.comment) != 0
            || !CopySid(sizeof(host.ledger.user_sid), host.ledger.user_sid, readback->usri23_user_sid)) goto done;
    host.ledger.user_sid_known = 1;
    if (!CreateWellKnownSid(WinBuiltinUsersSid, NULL, users_sid, &bytes)
            || !LookupAccountSidW(NULL, users_sid, users_name, &name_count, domain, &domain_count, &use)) goto done;
    member.lgrmi0_sid = host.ledger.user_sid;
    status = NetLocalGroupAddMembers(NULL, users_name, 0, (BYTE *)&member, 1);
    if (status != NERR_Success && status != ERROR_MEMBER_IN_ALIAS) { SetLastError(status); goto done; }
    if (!profile_present(host.ledger.user_sid, &present) || present) { SetLastError(ERROR_ALREADY_EXISTS); goto done; }
    host.ledger.user_profile_absent_before = 1;
    if (!save_ledger()) goto done;
    if (!ConvertSidToStringSidW(host.ledger.user_sid, &sid_text)
            || !lab_sha256(host.ledger.user_sid, GetLengthSid(host.ledger.user_sid), sid_digest)) goto done;
    lab_hex(sid_digest, 32, sid_hex);
    h3s_emit("{\"event\":\"h3s_account\",\"name\":\"%S\",\"created\":true,\"comment_nonce_match\":true,"
        "\"profile_absent_before\":true,\"users_membership\":true,\"user_sid\":\"%S\",\"user_sid_sha256\":\"%s\"}\n",
        host.ledger.user, sid_text, sid_hex);
    ok = 1;
done:
    if (readback != NULL) NetApiBufferFree(readback);
    if (sid_text != NULL) LocalFree(sid_text);
    return ok;
}

static int service_command(void)
{
    const wchar_t *args[] = {L"--service", host.ledger_path};
    return h3s_command(host.command, ARRAYSIZE(host.command), host.service_image, args, ARRAYSIZE(args));
}

static int create_service(void)
{
    SERVICE_SID_INFO sid_info;
    SERVICE_REQUIRED_PRIVILEGES_INFOW required;
    SERVICE_FAILURE_ACTIONSW failures;
    SERVICE_FAILURE_ACTIONS_FLAG flag;
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    BOOL present_dacl, defaulted;
    DWORD security_status;
    wchar_t privileges[] = L"SeChangeNotifyPrivilege\0";
    wchar_t display[100];
    int present = 0, ok = 0;
    if (!service_command() || FAILED(StringCchPrintfW(display, ARRAYSIZE(display), L"H3 R7B1-b owned %S", host.ledger.nonce))) return 0;
    host.scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (host.scm == NULL) return 0;
    host.service = CreateServiceW(host.scm, host.ledger.service, display, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, host.command,
        NULL, NULL, NULL, host.account, NULL);
    if (host.service == NULL) return 0;
    host.ledger.service_created = 1;
    if (!save_ledger() || !lookup_sid(host.account, host.ledger.service_sid)) return 0;
    host.ledger.service_sid_known = 1;
    if (!profile_present(host.ledger.service_sid, &present) || present) { SetLastError(ERROR_ALREADY_EXISTS); return 0; }
    host.ledger.service_profile_absent_before = 1;
    if (!save_ledger()) return 0;
    sid_info.dwServiceSidType = SERVICE_SID_TYPE_UNRESTRICTED;
    required.pmszRequiredPrivileges = privileges;
    ZeroMemory(&failures, sizeof(failures)); ZeroMemory(&flag, sizeof(flag));
    if (!ChangeServiceConfig2W(host.service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid_info)
            || !ChangeServiceConfig2W(host.service, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &required)
            || !ChangeServiceConfig2W(host.service, SERVICE_CONFIG_FAILURE_ACTIONS, &failures)
            || !ChangeServiceConfig2W(host.service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag)) return 0;
    sd = descriptor(0, 0, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL, 1);
    if (sd == NULL || !GetSecurityDescriptorDacl(sd, &present_dacl, &dacl, &defaulted) || !present_dacl) goto done;
    security_status = SetNamedSecurityInfoW(host.ledger.service, SE_SERVICE,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        host.ledger.controller_sid, NULL, dacl, NULL);
    if (security_status != ERROR_SUCCESS) { SetLastError(security_status); goto done; }
    ok = 1;
done:
    if (sd != NULL) LocalFree(sd);
    return ok;
}

static int service_configuration(const char *phase, int establish)
{
    BYTE config_buffer[8192], privileges_buffer[1024], sid_buffer[128], failures_buffer[1024], security_buffer[4096];
    QUERY_SERVICE_CONFIGW *configuration = (QUERY_SERVICE_CONFIGW *)config_buffer;
    SERVICE_REQUIRED_PRIVILEGES_INFOW *privileges = (SERVICE_REQUIRED_PRIVILEGES_INFOW *)privileges_buffer;
    SERVICE_SID_INFO *sid = (SERVICE_SID_INFO *)sid_buffer;
    SERVICE_FAILURE_ACTIONSW *failures = (SERVICE_FAILURE_ACTIONSW *)failures_buffer;
    DWORD needed;
    BYTE security[32], image[32];
    char security_hex[65], image_hex[65], sid_hex[65], start_hex[65];
    BYTE sid_digest[32], start_digest[32];
    LPWSTR sid_text = NULL;
    int valid;
    if (!QueryServiceConfigW(host.service, configuration, sizeof(config_buffer), &needed)
            || !QueryServiceConfig2W(host.service, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, privileges_buffer, sizeof(privileges_buffer), &needed)
            || !QueryServiceConfig2W(host.service, SERVICE_CONFIG_SERVICE_SID_INFO, sid_buffer, sizeof(sid_buffer), &needed)
            || !QueryServiceConfig2W(host.service, SERVICE_CONFIG_FAILURE_ACTIONS, failures_buffer, sizeof(failures_buffer), &needed)
            || !QueryServiceObjectSecurity(host.service, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                (PSECURITY_DESCRIPTOR)security_buffer, sizeof(security_buffer), &needed)) return 0;
    valid = configuration->dwServiceType == SERVICE_WIN32_OWN_PROCESS && configuration->dwStartType == SERVICE_DEMAND_START
        && configuration->dwErrorControl == SERVICE_ERROR_NORMAL && _wcsicmp(configuration->lpServiceStartName, host.account) == 0
        && wcscmp(configuration->lpBinaryPathName, host.command) == 0 && sid->dwServiceSidType == SERVICE_SID_TYPE_UNRESTRICTED
        && privileges->pmszRequiredPrivileges != NULL && wcscmp(privileges->pmszRequiredPrivileges, L"SeChangeNotifyPrivilege") == 0
        && privileges->pmszRequiredPrivileges[wcslen(L"SeChangeNotifyPrivilege") + 1] == L'\0'
        && failures->cActions == 0 && (failures->lpCommand == NULL || failures->lpCommand[0] == L'\0')
        && expected_sd((PSECURITY_DESCRIPTOR)security_buffer, 0, 0, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL, 1);
    if (!valid || !lab_sha256(security_buffer, GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)security_buffer), security)
            || !lab_sha256((BYTE *)configuration->lpBinaryPathName, (ULONG)(wcslen(configuration->lpBinaryPathName) * sizeof(wchar_t)), image)) return 0;
    if (establish) { memcpy(host.service_security, security, 32); memcpy(host.service_config, image, 32); }
    else valid = memcmp(host.service_security, security, 32) == 0 && memcmp(host.service_config, image, 32) == 0;
    lab_hex(security, 32, security_hex); lab_hex(image, 32, image_hex);
    if (!ConvertSidToStringSidW(host.ledger.service_sid, &sid_text)) return 0;
    if (!lab_sha256(host.ledger.service_sid, GetLengthSid(host.ledger.service_sid), sid_digest)
            || !lab_sha256((BYTE *)configuration->lpServiceStartName,
                (ULONG)(wcslen(configuration->lpServiceStartName) * sizeof(wchar_t)), start_digest)) { LocalFree(sid_text); return 0; }
    lab_hex(sid_digest, 32, sid_hex); lab_hex(start_digest, 32, start_hex);
    h3s_emit("{\"event\":\"h3s_service_config\",\"phase\":\"%s\",\"name\":\"%S\",\"account\":\"NT SERVICE\\\\%S\","
        "\"service_type\":%lu,\"start_type\":%lu,\"sid_type\":%lu,\"required_privileges\":\"SeChangeNotifyPrivilege\","
        "\"recovery_action_count\":%lu,\"binary_path_sha256_utf16le\":\"%s\",\"security_sha256\":\"%s\","
        "\"service_sid\":\"%S\",\"service_sid_sha256\":\"%s\",\"start_name_sha256_utf16le\":\"%s\",\"valid\":%s}\n",
        phase, host.ledger.service, host.ledger.service, configuration->dwServiceType, configuration->dwStartType,
        sid->dwServiceSidType, failures->cActions, image_hex, security_hex, sid_text, sid_hex, start_hex, h3s_bool(valid));
    LocalFree(sid_text);
    return valid;
}

static int private_ui(void)
{
    LPWSTR owner = NULL, user = NULL;
    wchar_t name[80], sddl[1024];
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    DWORD error = ERROR_INVALID_DATA;
    int ok = 0;
    host.original_station = GetProcessWindowStation();
    host.original_desktop = GetThreadDesktop(GetCurrentThreadId());
    if (host.original_station == NULL || host.original_desktop == NULL
            || !ConvertSidToStringSidW(host.ledger.controller_sid, &owner) || !ConvertSidToStringSidW(host.ledger.user_sid, &user)
            || FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"H3b_%S", host.ledger.nonce))
            || FAILED(StringCchPrintfW(sddl, ARRAYSIZE(sddl), L"O:%sD:P(A;;GA;;;SY)(A;;GA;;;%s)(A;;GA;;;%s)", owner, owner, user))
            || !ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) goto done;
    ZeroMemory(&sa, sizeof(sa)); sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = sd;
    host.station = CreateWindowStationW(name, CWF_CREATE_ONLY, WINSTA_ALL_ACCESS, &sa);
    if (host.station == NULL) { error = GetLastError(); goto done; }
    if (!SetProcessWindowStation(host.station)) { error = GetLastError(); goto done; }
    host.ui_restored = 0;
    host.desktop = CreateDesktopW(L"Lab", NULL, NULL, 0, DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU | DESKTOP_ENUMERATE
        | DESKTOP_HOOKCONTROL | DESKTOP_JOURNALPLAYBACK | DESKTOP_JOURNALRECORD | DESKTOP_READOBJECTS
        | DESKTOP_SWITCHDESKTOP | DESKTOP_WRITEOBJECTS | READ_CONTROL | WRITE_DAC | WRITE_OWNER | DELETE, &sa);
    if (host.desktop == NULL) { error = GetLastError(); goto done; }
    if (!SetProcessWindowStation(host.original_station) || !SetThreadDesktop(host.original_desktop)) { error = GetLastError(); goto done; }
    host.ui_restored = GetProcessWindowStation() == host.original_station && GetThreadDesktop(GetCurrentThreadId()) == host.original_desktop;
    if (!host.ui_restored || FAILED(StringCchPrintfW(host.desktop_name, ARRAYSIZE(host.desktop_name), L"%s\\Lab", name))) goto done;
    h3s_emit("{\"event\":\"h3s_private_ui\",\"station_created_only\":true,\"explicit_acl\":true,\"controller_restored\":true}\n");
    ok = 1;
done:
    if (!host.ui_restored && host.original_station != NULL && host.original_desktop != NULL) {
        int restored_station = SetProcessWindowStation(host.original_station) != 0;
        int restored_desktop = restored_station && SetThreadDesktop(host.original_desktop) != 0;
        host.ui_restored = restored_desktop && restored_station
            && GetProcessWindowStation() == host.original_station && GetThreadDesktop(GetCurrentThreadId()) == host.original_desktop;
    }
    if (owner != NULL) LocalFree(owner);
    if (user != NULL) LocalFree(user);
    if (sd != NULL) LocalFree(sd);
    if (!ok) { h3s_error("controller", "PRIVATE_UI", error); SetLastError(error); }
    return ok;
}

static int copy_receipt(const wchar_t *source, const wchar_t *name, DWORD limit,
        const char *phase, DWORD pid, int report)
{
    wchar_t target[H3S_PATH_CHARS];
    DWORD length;
    BYTE *data = NULL, digest[32];
    char hex[65], expected_phase[64], expected_pid[64], expected_count[64];
    char *summary;
    int valid = 1, ok = 0;
    unsigned int count = strcmp(phase, "artifacts") == 0 ? 35u : strcmp(phase, "pin") == 0 ? 5u : 45u;
    data = h3s_read(source, limit, &length);
    if (data == NULL || !h3s_join(target, host.ledger.evidence, name) || !lab_sha256(data, length, digest)) goto done;
    if (report) {
        summary = strstr((char *)data, "\"event\":\"probe_summary\"");
        if (FAILED(StringCchPrintfA(expected_phase, ARRAYSIZE(expected_phase), "\"phase\":\"%s\"", phase))
                || FAILED(StringCchPrintfA(expected_pid, ARRAYSIZE(expected_pid), "\"pid\":%lu", pid))
                || FAILED(StringCchPrintfA(expected_count, ARRAYSIZE(expected_count), "\"fixed_rights_passed\":%u", count))) goto done;
        valid = length != 0 && memchr(data, 0, length) == NULL && summary != NULL
            && strstr(summary, "\"status\":\"PASS\"") != NULL && strstr(summary, "\"actor\":\"standard\"") != NULL
            && strstr(summary, expected_phase) != NULL && strstr(summary, expected_pid) != NULL && strstr(summary, expected_count) != NULL;
    }
    if (!h3s_write_new(target, data, length, NULL)) goto done;
    lab_hex(digest, 32, hex);
    h3s_emit("{\"event\":\"%s\",\"actor\":\"standard\",\"phase\":\"%s\",\"pid\":%lu,"
        "\"source_report\":\"%S\",\"bytes\":%lu,\"sha256\":\"%s\",\"copied\":true,\"valid\":%s}\n",
        report ? "h3s_report" : "h3s_log", phase, pid, name, length, hex, h3s_bool(valid));
    if (report) ++host.reports;
    ok = valid;
done:
    if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
    return ok;
}

static int check_control(const char *phase, DWORD pid)
{
    wchar_t name[80], path[H3S_PATH_CHARS];
    BYTE *data = NULL, digest[32];
    DWORD length;
    char hex[65];
    int valid = 0;
    if (FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"%S.bin", phase)) || !h3s_join(path, host.ledger.control, name)) return 0;
    data = h3s_read(path, H3S_CONTROL_BYTES, &length);
    if (data == NULL || length != H3S_CONTROL_BYTES || memcmp(data, h3s_control, H3S_CONTROL_BYTES) != 0
            || !lab_sha256(data, length, digest)) goto done;
    lab_hex(digest, 32, hex);
    h3s_emit("{\"event\":\"h3s_control\",\"actor\":\"standard\",\"phase\":\"%s\",\"pid\":%lu,"
        "\"source_report\":\"nonadmin-%s.ndjson\",\"bytes\":%u,\"sha256\":\"%s\",\"match\":true}\n",
        phase, pid, phase, H3S_CONTROL_BYTES, hex);
    ++host.controls; valid = 1;
done:
    if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
    return valid;
}

static int create_probe_job(const char *phase)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits, actual;
    DWORD create_error = ERROR_SUCCESS, set_error = ERROR_SUCCESS, query_error = ERROR_SUCCESS, handle_error = ERROR_SUCCESS;
    DWORD handle_flags = 0, error = ERROR_INVALID_DATA;
    char set_status[32], query_status[32], handle_status[32], flags_json[32], handle_json[32];
    int created = 0, queried = 0, valid = 0;
    ZeroMemory(&limits, sizeof(limits)); ZeroMemory(&actual, sizeof(actual));
    host.job = CreateJobObjectW(NULL, NULL);
    if (host.job == NULL) { create_error = GetLastError(); error = create_error; goto emit; }
    created = 1; ++host.job_sequence;
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(host.job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        set_error = GetLastError(); error = set_error; goto emit;
    }
    queried = 1;
    if (!QueryInformationJobObject(host.job, JobObjectExtendedLimitInformation, &actual, sizeof(actual), NULL))
        query_error = GetLastError();
    if (!GetHandleInformation(host.job, &handle_flags)) handle_error = GetLastError();
    valid = query_error == ERROR_SUCCESS && handle_error == ERROR_SUCCESS
        && actual.BasicLimitInformation.LimitFlags == JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE && handle_flags == 0;
    if (query_error != ERROR_SUCCESS) error = query_error;
    else if (handle_error != ERROR_SUCCESS) error = handle_error;
emit:
    diagnostic_dword(set_status, set_error, created);
    diagnostic_dword(query_status, query_error, queried);
    diagnostic_dword(handle_status, handle_error, queried);
    diagnostic_dword(flags_json, actual.BasicLimitInformation.LimitFlags, queried && query_error == ERROR_SUCCESS);
    diagnostic_dword(handle_json, handle_flags, queried && handle_error == ERROR_SUCCESS);
    h3s_emit("{\"event\":\"h3s_probe_job_created\",\"actor\":\"standard\",\"phase\":\"%s\",\"job_sequence\":%lu,"
        "\"name_is_null\":true,\"create_error\":%lu,\"limit_set_error\":%s,\"limit_query_error\":%s,\"limit_flags\":%s,"
        "\"handle_query_error\":%s,\"handle_flags\":%s,\"valid\":%s}\n",
        phase, host.job_sequence, create_error, set_status, query_status, flags_json, handle_status, handle_json, h3s_bool(valid));
    if (!valid) SetLastError(error);
    return valid;
}

static int observe_probe_job(const char *phase, const char *stage, DWORD session, int assigned)
{
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
    BOOL any = FALSE, owned = FALSE;
    DWORD any_error = ERROR_SUCCESS, owned_error = ERROR_SUCCESS, accounting_error = ERROR_SUCCESS, error = ERROR_INVALID_DATA;
    char total_json[32], active_json[32], terminated_json[32];
    int valid;
    ZeroMemory(&accounting, sizeof(accounting));
    if (!IsProcessInJob(host.probe_process.hProcess, NULL, &any)) any_error = GetLastError();
    if (!IsProcessInJob(host.probe_process.hProcess, host.job, &owned)) owned_error = GetLastError();
    if (!QueryInformationJobObject(host.job, JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), NULL))
        accounting_error = GetLastError();
    valid = any_error == ERROR_SUCCESS && owned_error == ERROR_SUCCESS && accounting_error == ERROR_SUCCESS
        && (assigned ? any && owned : !owned)
        && accounting.TotalProcesses == (assigned ? 1u : 0u) && accounting.ActiveProcesses == (assigned ? 1u : 0u)
        && accounting.TotalTerminatedProcesses == 0;
    if (any_error != ERROR_SUCCESS) error = any_error;
    else if (owned_error != ERROR_SUCCESS) error = owned_error;
    else if (accounting_error != ERROR_SUCCESS) error = accounting_error;
    diagnostic_dword(total_json, accounting.TotalProcesses, accounting_error == ERROR_SUCCESS);
    diagnostic_dword(active_json, accounting.ActiveProcesses, accounting_error == ERROR_SUCCESS);
    diagnostic_dword(terminated_json, accounting.TotalTerminatedProcesses, accounting_error == ERROR_SUCCESS);
    h3s_emit("{\"event\":\"h3s_probe_job_membership\",\"actor\":\"standard\",\"phase\":\"%s\",\"stage\":\"%s\","
        "\"pid\":%lu,\"session_id\":%lu,\"job_sequence\":%lu,\"any_job_error\":%lu,\"in_any_job\":%s,"
        "\"owned_job_error\":%lu,\"in_owned_job\":%s,\"accounting_error\":%lu,\"total_processes\":%s,"
        "\"active_processes\":%s,\"total_terminated_processes\":%s,\"valid\":%s}\n",
        phase, stage, host.probe_process.dwProcessId, session, host.job_sequence, any_error,
        any_error == ERROR_SUCCESS ? h3s_bool(any) : "null", owned_error,
        owned_error == ERROR_SUCCESS ? h3s_bool(owned) : "null", accounting_error,
        total_json, active_json, terminated_json, h3s_bool(valid));
    if (!valid) SetLastError(error);
    return valid;
}

static int retire_probe_job(const char *context, ProbeExitObservation *exit)
{
    PROCESS_INFORMATION *process = &host.probe_process;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
    ULONGLONG deadline = GetTickCount64() + 2000;
    DWORD wait = WAIT_OBJECT_0, wait_error = ERROR_SUCCESS, terminate_error = ERROR_SUCCESS;
    DWORD accounting_error = ERROR_SUCCESS, thread_error = ERROR_SUCCESS, process_error = ERROR_SUCCESS;
    DWORD job_error = ERROR_SUCCESS, journal_error = ERROR_SUCCESS, error = ERROR_INVALID_STATE;
    char wait_status[32], terminate_status[32], accounting_status[32], active_json[32];
    char thread_status[32], process_status[32], job_status[32], journal_status[32];
    int child_created = process->hProcess != NULL || process->dwProcessId != 0;
    int child_gone = !child_created || host.probe_child_exited, wait_queried = 0, terminate_attempted = 0;
    int accounting_queried = 0, thread_closed = 0, process_closed = 0, job_closed = 0, journal_cleared = 0, valid = 0;
    ZeroMemory(&accounting, sizeof(accounting));
    if (process->hProcess != NULL) {
        wait_queried = 1;
        wait = WaitForSingleObject(process->hProcess, 0);
        if (wait != WAIT_OBJECT_0) {
            terminate_attempted = 1;
            if (!TerminateProcess(process->hProcess, 94)) terminate_error = GetLastError();
            wait = WaitForSingleObject(process->hProcess, 2000);
        }
        if (wait == WAIT_OBJECT_0) {
            child_gone = 1; host.probe_child_exited = 1;
            if (!exit->attempted) {
                exit->attempted = 1;
                if (GetExitCodeProcess(process->hProcess, &exit->code)) exit->observed = 1;
                else exit->error = GetLastError();
            }
        } else wait_error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
    }
    if (host.job != NULL) {
        accounting_queried = 1;
        for (;;) {
            if (!QueryInformationJobObject(host.job, JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), NULL)) {
                accounting_error = GetLastError(); break;
            }
            if (accounting.ActiveProcesses == 0 || !child_gone || GetTickCount64() >= deadline) break;
            Sleep(10);
        }
    }
    if (!child_gone) { error = wait_error; goto emit; }
    if (!accounting_queried) goto emit;
    if (accounting_error != ERROR_SUCCESS) { error = accounting_error; goto emit; }
    if (accounting.ActiveProcesses != 0) { error = ERROR_BUSY; goto emit; }
    if (process->hThread != NULL) {
        thread_closed = 1;
        if (!CloseHandle(process->hThread)) { thread_error = GetLastError(); error = thread_error; goto emit; }
        process->hThread = NULL;
    }
    if (process->hProcess != NULL) {
        process_closed = 1;
        if (!CloseHandle(process->hProcess)) { process_error = GetLastError(); error = process_error; goto emit; }
        process->hProcess = NULL;
    }
    job_closed = 1;
    if (!CloseHandle(host.job)) { job_error = GetLastError(); error = job_error; goto emit; }
    host.job = NULL;
    host.ledger.standard_launch_in_progress = 0;
    journal_cleared = 1;
    if (!save_ledger()) {
        journal_error = GetLastError(); error = journal_error; host.ledger.standard_launch_in_progress = 1; goto emit;
    }
    valid = 1;
emit:
    diagnostic_dword(wait_status, wait_error, wait_queried);
    diagnostic_dword(terminate_status, terminate_error, terminate_attempted);
    diagnostic_dword(accounting_status, accounting_error, accounting_queried);
    diagnostic_dword(active_json, accounting.ActiveProcesses, accounting_queried && accounting_error == ERROR_SUCCESS);
    diagnostic_dword(thread_status, thread_error, thread_closed);
    diagnostic_dword(process_status, process_error, process_closed);
    diagnostic_dword(job_status, job_error, job_closed);
    diagnostic_dword(journal_status, journal_error, journal_cleared);
    h3s_emit("{\"event\":\"h3s_probe_job_retired\",\"actor\":\"standard\",\"phase\":\"%s\",\"context\":\"%s\","
        "\"pid\":%lu,\"job_sequence\":%lu,\"child_created\":%s,\"child_exit_confirmed\":%s,\"child_wait_error\":%s,"
        "\"terminate_attempted\":%s,\"terminate_error\":%s,\"accounting_error\":%s,\"active_processes\":%s,"
        "\"thread_close_error\":%s,\"process_close_error\":%s,\"job_close_error\":%s,\"journal_clear_error\":%s,\"valid\":%s}\n",
        host.probe_phase, context, process->dwProcessId, host.job_sequence, h3s_bool(child_created),
        child_created ? h3s_bool(child_gone) : "null", wait_status, h3s_bool(terminate_attempted), terminate_status,
        accounting_status, active_json, thread_status, process_status, job_status, journal_status, h3s_bool(valid));
    if (!valid) { host.child_cleanup_failed = 1; SetLastError(error); }
    return valid;
}

static int probe_phase(const char *phase)
{
    PROCESS_INFORMATION *process = &host.probe_process;
    ProbeExitObservation exit;
    STARTUPINFOW startup;
    const wchar_t *arguments[10];
    wchar_t phase_w[32], report_name[80], report[H3S_PATH_CHARS], command[H3S_COMMAND_CHARS], pids[4][32];
    DWORD index, wait, session = 0, error = ERROR_INVALID_DATA;
    char exit_json[32], exit_error_json[32];
    const char *stage = "PROBE_ARGUMENTS";
    int ok = 0, resumed = 0, saved = 0, report_valid, control_valid;
    if (host.job != NULL || process->hProcess != NULL || process->hThread != NULL) {
        h3s_error("controller", "PROBE_JOB_UNRETIRED", ERROR_INVALID_STATE);
        SetLastError(ERROR_INVALID_STATE); return 0;
    }
    ZeroMemory(process, sizeof(*process)); ZeroMemory(&exit, sizeof(exit)); ZeroMemory(&startup, sizeof(startup));
    host.probe_phase = phase; host.probe_child_exited = 0; host.authz_actor_observed = 0;
    startup.cb = sizeof(startup); startup.lpDesktop = host.desktop_name;
    if (!remaining(1) || FAILED(StringCchPrintfW(phase_w, ARRAYSIZE(phase_w), L"%S", phase))
            || FAILED(StringCchPrintfW(report_name, ARRAYSIZE(report_name), L"nonadmin-%S.ndjson", phase))
            || !h3s_join(report, host.ledger.control, report_name)) goto done;
    for (index = 0; index < 4; ++index)
        if (FAILED(StringCchPrintfW(pids[index], ARRAYSIZE(pids[index]), L"%lu", host.targets[index].pid))) goto done;
    arguments[0] = L"--probe"; arguments[1] = phase_w; arguments[2] = host.ledger.root;
    arguments[3] = host.ledger.control; arguments[4] = host.ledger.service; arguments[5] = report;
    for (index = 0; index < 4; ++index) arguments[index + 6] = pids[index];
    if (!h3s_command(command, ARRAYSIZE(command), host.probe, arguments, ARRAYSIZE(arguments))) goto done;
    stage = "PROBE_JOB_CREATE";
    if (!create_probe_job(phase)) { error = GetLastError(); goto done; }
    stage = "PROBE_LAUNCH_JOURNAL";
    host.ledger.standard_launch_in_progress = 1;
    if (!save_ledger()) { error = GetLastError(); goto done; }
    stage = "PROBE_CREATE_WITH_LOGON";
    if (!CreateProcessWithLogonW(host.ledger.user, L".", host.password, 0, host.probe, command,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            host.environment, host.launch, &startup, process)) { error = GetLastError(); goto done; }
    if (strcmp(phase, "processes") == 0) SecureZeroMemory(host.password, sizeof(host.password));
    stage = "PROBE_TOKEN";
    if (!observe_token(process->hProcess, "standard", phase, 1, &session)) goto done;
    stage = "PROBE_JOB_MEMBERSHIP_BEFORE";
    if (!observe_probe_job(phase, "before_assign", session, 0)) { error = GetLastError(); goto done; }
    stage = "PROBE_ASSIGN_JOB";
    if (!AssignProcessToJobObject(host.job, process->hProcess)) { error = GetLastError(); goto done; }
    stage = "PROBE_JOB_MEMBERSHIP_AFTER";
    if (!observe_probe_job(phase, "after_assign", session, 1)) { error = GetLastError(); goto done; }
    if (strcmp(phase, "processes") == 0) observe_scm_before_processes(process->hProcess, process->dwProcessId);
    stage = "PROBE_PROFILE";
    if (!observe_profile(process->hProcess, host.ledger.user_sid, "standard")) goto done;
    stage = "PROBE_RESUME";
    if (ResumeThread(process->hThread) != 1) { error = GetLastError(); goto done; }
    resumed = 1;
    stage = "PROBE_WAIT";
    wait = WaitForSingleObject(process->hProcess, remaining(10000));
    if (wait != WAIT_OBJECT_0) { error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError(); goto done; }
    exit.attempted = 1;
    if (!GetExitCodeProcess(process->hProcess, &exit.code)) { exit.error = GetLastError(); error = exit.error; goto done; }
    exit.observed = 1;
    saved = 1;
    report_valid = copy_receipt(report, report_name, H3S_REPORT_LIMIT, phase, process->dwProcessId, 1);
    control_valid = check_control(phase, process->dwProcessId);
    stage = "PROBE_RECEIPT"; error = ERROR_INVALID_DATA;
    if (exit.code != 0 || !report_valid || !control_valid) goto done;
    host.probes_passed |= strcmp(phase, "artifacts") == 0 ? 1u : strcmp(phase, "pin") == 0 ? 2u : 4u;
    ok = 1;
done:
    if (!ok) h3s_error("controller", stage, error);
    if (host.job != NULL || process->hProcess != NULL || process->hThread != NULL) {
        if (!retire_probe_job("probe_exit", &exit)) {
            DWORD retirement_error = GetLastError();
            h3s_error("controller", "PROBE_JOB_RETIRE", retirement_error);
            if (ok) error = retirement_error;
            ok = 0;
        }
    }
    if (resumed && !saved && host.probe_child_exited)
        (void)copy_receipt(report, report_name, H3S_REPORT_LIMIT, phase, process->dwProcessId, 1);
    diagnostic_dword(exit_json, exit.code, exit.observed);
    diagnostic_dword(exit_error_json, exit.error, exit.attempted);
    h3s_emit("{\"event\":\"h3s_probe_exit\",\"actor\":\"standard\",\"phase\":\"%s\",\"pid\":%lu,\"exit_code\":%s,"
        "\"exit_code_observed\":%s,\"exit_code_query_error\":%s,\"valid\":%s}\n",
        phase, process->dwProcessId, exit_json, h3s_bool(exit.observed), exit_error_json, h3s_bool(ok));
    if (!ok) SetLastError(error);
    return ok;
}

static int ancestry(void)
{
    wchar_t path[H3S_PATH_CHARS];
    BYTE digest[32];
    char hex[65];
    wchar_t *slash;
    if (FAILED(StringCchCopyW(path, ARRAYSIZE(path), host.ledger.root))) return 0;
    while (wcslen(path) > 3) {
        slash = wcsrchr(path, L'\\');
        if (slash == NULL) return 0;
        if (slash == path + 2) path[3] = L'\0'; else *slash = L'\0';
        if (++host.ancestors > H3S_MAX_ANCESTORS || !h3s_ordinary(path, 0)
                || !(GetFileAttributesW(path) & FILE_ATTRIBUTE_DIRECTORY)
                || !lab_sha256((BYTE *)path, (ULONG)(wcslen(path) * sizeof(wchar_t)), digest)) return 0;
        lab_hex(digest, 32, hex);
        h3s_emit("{\"event\":\"h3s_ancestor\",\"depth\":%lu,\"path_sha256_utf16le\":\"%s\",\"ordinary_directory\":true}\n", host.ancestors, hex);
    }
    return host.ancestors != 0;
}

static int process_snapshot(ProcessObservation *process, const char *object, const char *phase, int establish)
{
    wchar_t image[H3S_PATH_CHARS];
    DWORD count = ARRAYSIZE(image);
    FILETIME creation, exit_time, kernel, user;
    BYTE digest[32], security[32];
    ULONGLONG bytes;
    PSECURITY_DESCRIPTOR sd = NULL;
    char image_hex[65], security_hex[65];
    int valid = 0;
    if (process->process == NULL || WaitForSingleObject(process->process, 0) != WAIT_TIMEOUT
            || GetProcessId(process->process) != process->pid
            || !QueryFullProcessImageNameW(process->process, 0, image, &count) || _wcsicmp(image, process->image) != 0
            || !h3s_ordinary(image, 0) || !h3s_hash_file(image, digest, &bytes)
            || !GetProcessTimes(process->process, &creation, &exit_time, &kernel, &user)
            || GetSecurityInfo(process->process, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) != ERROR_SUCCESS
            || !lab_sha256(sd, GetSecurityDescriptorLength(sd), security)) goto done;
    if (establish) { memcpy(process->image_hash, digest, 32); memcpy(process->security_hash, security, 32); process->creation = creation; valid = 1; }
    else valid = CompareFileTime(&creation, &process->creation) == 0 && memcmp(digest, process->image_hash, 32) == 0
        && memcmp(security, process->security_hash, 32) == 0;
    lab_hex(digest, 32, image_hex); lab_hex(security, 32, security_hex);
    h3s_emit("{\"event\":\"h3s_process\",\"phase\":\"%s\",\"object\":\"%s\",\"pid\":%lu,"
        "\"image_sha256\":\"%s\",\"creation_time\":\"%08lx:%08lx\",\"security_sha256\":\"%s\","
        "\"alive\":true,\"identity_match\":%s,\"suspended\":%s}\n", phase, object, process->pid,
        image_hex, creation.dwHighDateTime, creation.dwLowDateTime, security_hex, h3s_bool(valid), h3s_bool(process->suspended));
done:
    if (sd != NULL) LocalFree(sd);
    return valid;
}

static int bind_child(ProcessObservation *child, const H3sFrame *reply, const wchar_t *image, const char *role)
{
    int valid = 0;
    if (!reply->pid || !reply->tid || !reply->process_handle || !reply->thread_handle
            || FAILED(StringCchCopyW(child->image, ARRAYSIZE(child->image), image))) return 0;
    if (!DuplicateHandle(host.targets[1].process, (HANDLE)(ULONG_PTR)reply->process_handle, GetCurrentProcess(),
            &child->process, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL, FALSE, 0)) return 0;
    if (!DuplicateHandle(host.targets[1].process, (HANDLE)(ULONG_PTR)reply->thread_handle, GetCurrentProcess(),
            &child->thread, THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0)) return 0;
    child->pid = GetProcessId(child->process);
    child->suspended = 1;
    valid = child->pid == reply->pid && GetThreadId(child->thread) == reply->tid
        && GetProcessIdOfThread(child->thread) == child->pid && WaitForSingleObject(child->process, 0) == WAIT_TIMEOUT
        && observe_token(child->process, role, "bound", 2, NULL) && process_snapshot(child, role, "bound", 1);
    h3s_emit("{\"event\":\"h3s_child_binding\",\"role\":\"%s\",\"wrapper_pid\":%lu,\"pid\":%lu,\"tid\":%lu,"
        "\"original_handles_duplicated\":true,\"valid\":%s}\n", role, host.targets[1].pid, child->pid, reply->tid, h3s_bool(valid));
    return valid;
}

static int exchange(DWORD request_type, DWORD response_type, H3sFrame *reply, DWORD wait)
{
    H3sFrame request;
    h3s_frame(&request, request_type, &host.ledger);
    if (!h3s_pipe_transfer(host.pipe, &request, 1, remaining(5000))
            || !h3s_pipe_transfer(host.pipe, reply, 0, remaining(wait))) return 0;
    if (!h3s_frame_valid(reply, &host.ledger) || reply->type != response_type || reply->status != 0) {
        SetLastError(ERROR_INVALID_DATA); return 0;
    }
    return 1;
}

static void diagnostic_dword(char out[32], DWORD value, int observed)
{
    if (observed) (void)StringCchPrintfA(out, 32, "%lu", value);
    else (void)StringCchCopyA(out, 32, "null");
}

static void observe_pipe_security(void)
{
    PSECURITY_DESCRIPTOR owner_sd = NULL, label_sd = NULL;
    PSID owner = NULL;
    PACL dacl = NULL, sacl = NULL;
    LPWSTR owner_text = NULL, owner_sddl = NULL, label_sddl = NULL;
    SECURITY_DESCRIPTOR_CONTROL control;
    BOOL present = FALSE, defaulted;
    DWORD owner_query, label_query, owner_decode = ERROR_SUCCESS, label_decode = ERROR_SUCCESS;
    DWORD owner_sid_error = ERROR_SUCCESS, owner_sddl_error = ERROR_SUCCESS, label_sddl_error = ERROR_SUCCESS;
    DWORD owner_json_error = ERROR_SUCCESS, owner_sddl_json_error = ERROR_SUCCESS, label_sddl_json_error = ERROR_SUCCESS;
    DWORD revision, index, label_rid = 0, label_policy = 0, label_count = 0, saved_error = GetLastError();
    BYTE digest[32];
    char owner_json[256] = "null", owner_sddl_json[1024] = "null", label_sddl_json[1024] = "null";
    char owner_hash[65] = "", label_hash[65] = "", owner_hash_json[68] = "null", label_hash_json[68] = "null";
    char owner_sid_status[32], owner_decode_status[32], label_decode_status[32];
    char owner_sddl_status[32], label_sddl_status[32], owner_json_status[32], owner_sddl_json_status[32], label_sddl_json_status[32];
    char rid_json[32], policy_json[32];
    const char *dacl_present = "null", *dacl_protected = "null", *label_present = "null";
    const char *owner_hash_ok = "null", *label_hash_ok = "null";
    int owner_sddl_observed = 0, label_sddl_observed = 0, owner_observed = 0;
    owner_query = GetSecurityInfo(host.pipe, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, NULL, &dacl, NULL, &owner_sd);
    label_query = GetSecurityInfo(host.pipe, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
        NULL, NULL, NULL, &sacl, &label_sd);
    if (owner_query == ERROR_SUCCESS) {
        if (!GetSecurityDescriptorDacl(owner_sd, &present, &dacl, &defaulted)) owner_decode = GetLastError();
        else dacl_present = h3s_bool(present);
        if (!GetSecurityDescriptorControl(owner_sd, &control, &revision)) {
            DWORD error = GetLastError(); if (owner_decode == ERROR_SUCCESS) owner_decode = error;
        } else dacl_protected = h3s_bool((control & SE_DACL_PROTECTED) != 0);
        if (owner == NULL || !IsValidSid(owner)) owner_sid_error = ERROR_INVALID_SID;
        else if (!ConvertSidToStringSidW(owner, &owner_text)) owner_sid_error = GetLastError();
        else {
            owner_observed = 1;
            if (!h3s_json_wide(owner_text, owner_json, ARRAYSIZE(owner_json))) {
                owner_json_error = ERROR_INSUFFICIENT_BUFFER; (void)StringCchCopyA(owner_json, ARRAYSIZE(owner_json), "null");
            }
        }
        if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(owner_sd, SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner_sddl, NULL)) owner_sddl_error = GetLastError();
        else {
            owner_sddl_observed = 1;
            if (!h3s_json_wide(owner_sddl, owner_sddl_json, ARRAYSIZE(owner_sddl_json))) {
                owner_sddl_json_error = ERROR_INSUFFICIENT_BUFFER; (void)StringCchCopyA(owner_sddl_json, ARRAYSIZE(owner_sddl_json), "null");
            }
        }
        owner_hash_ok = h3s_bool(lab_sha256(owner_sd, GetSecurityDescriptorLength(owner_sd), digest));
        if (strcmp(owner_hash_ok, "true") == 0) {
            lab_hex(digest, 32, owner_hash);
            (void)StringCchPrintfA(owner_hash_json, ARRAYSIZE(owner_hash_json), "\"%s\"", owner_hash);
        }
    }
    if (label_query == ERROR_SUCCESS) {
        if (!GetSecurityDescriptorSacl(label_sd, &present, &sacl, &defaulted)) label_decode = GetLastError();
        else {
            label_present = "false";
            if (present && sacl != NULL) for (index = 0; index < sacl->AceCount; ++index) {
                SYSTEM_MANDATORY_LABEL_ACE *ace;
                PSID sid;
                if (!GetAce(sacl, index, (void **)&ace)) { label_decode = GetLastError(); break; }
                if (ace->Header.AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE) continue;
                sid = &ace->SidStart;
                if (!IsValidSid(sid) || *GetSidSubAuthorityCount(sid) == 0) { label_decode = ERROR_INVALID_SID; break; }
                ++label_count;
                label_rid = *GetSidSubAuthority(sid, (DWORD)*GetSidSubAuthorityCount(sid) - 1);
                label_policy = ace->Mask; label_present = "true";
            }
            if (label_count > 1) label_decode = ERROR_INVALID_SECURITY_DESCR;
        }
        if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(label_sd, SDDL_REVISION_1,
                LABEL_SECURITY_INFORMATION, &label_sddl, NULL)) label_sddl_error = GetLastError();
        else {
            label_sddl_observed = 1;
            if (!h3s_json_wide(label_sddl, label_sddl_json, ARRAYSIZE(label_sddl_json))) {
                label_sddl_json_error = ERROR_INSUFFICIENT_BUFFER; (void)StringCchCopyA(label_sddl_json, ARRAYSIZE(label_sddl_json), "null");
            }
        }
        label_hash_ok = h3s_bool(lab_sha256(label_sd, GetSecurityDescriptorLength(label_sd), digest));
        if (strcmp(label_hash_ok, "true") == 0) {
            lab_hex(digest, 32, label_hash);
            (void)StringCchPrintfA(label_hash_json, ARRAYSIZE(label_hash_json), "\"%s\"", label_hash);
        }
    }
    diagnostic_dword(owner_decode_status, owner_decode, owner_query == ERROR_SUCCESS);
    diagnostic_dword(label_decode_status, label_decode, label_query == ERROR_SUCCESS);
    diagnostic_dword(owner_sid_status, owner_sid_error, owner_query == ERROR_SUCCESS);
    diagnostic_dword(owner_sddl_status, owner_sddl_error, owner_query == ERROR_SUCCESS);
    diagnostic_dword(label_sddl_status, label_sddl_error, label_query == ERROR_SUCCESS);
    diagnostic_dword(owner_json_status, owner_json_error, owner_observed);
    diagnostic_dword(owner_sddl_json_status, owner_sddl_json_error, owner_sddl_observed);
    diagnostic_dword(label_sddl_json_status, label_sddl_json_error, label_sddl_observed);
    diagnostic_dword(rid_json, label_rid, label_query == ERROR_SUCCESS && label_decode == ERROR_SUCCESS && label_count == 1);
    diagnostic_dword(policy_json, label_policy, label_query == ERROR_SUCCESS && label_decode == ERROR_SUCCESS && label_count == 1);
    h3s_emit("{\"event\":\"h3s_pipe_security\",\"role\":\"controller\",\"pid\":%lu,\"client_access\":%lu,"
        "\"owner_dacl_query_error\":%lu,\"label_query_error\":%lu,\"owner_dacl_decode_error\":%s,\"label_decode_error\":%s,"
        "\"owner_sid_error\":%s,\"owner_sid_json_error\":%s,\"owner_sid\":%s,"
        "\"owner_dacl_sddl_error\":%s,\"owner_dacl_sddl_json_error\":%s,\"owner_dacl_sddl\":%s,"
        "\"label_sddl_error\":%s,\"label_sddl_json_error\":%s,\"label_sddl\":%s,"
        "\"owner_dacl_hash_ok\":%s,\"owner_dacl_sha256\":%s,\"label_hash_ok\":%s,\"label_sha256\":%s,"
        "\"dacl_present\":%s,\"dacl_protected\":%s,\"label_present\":%s,\"label_rid\":%s,\"label_policy\":%s,\"diagnostic_only\":true}\n",
        GetCurrentProcessId(), (DWORD)H3S_PIPE_CLIENT_ACCESS, owner_query, label_query, owner_decode_status, label_decode_status,
        owner_sid_status, owner_json_status, owner_json, owner_sddl_status, owner_sddl_json_status, owner_sddl_json,
        label_sddl_status, label_sddl_json_status, label_sddl_json, owner_hash_ok, owner_hash_json, label_hash_ok, label_hash_json,
        dacl_present, dacl_protected, label_present, rid_json, policy_json);
    if (owner_text != NULL) LocalFree(owner_text);
    if (owner_sddl != NULL) LocalFree(owner_sddl);
    if (label_sddl != NULL) LocalFree(label_sddl);
    if (owner_sd != NULL) LocalFree(owner_sd);
    if (label_sd != NULL) LocalFree(label_sd);
    SetLastError(saved_error);
}

static int start_and_bind_service(void)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    OVERLAPPED operation;
    SERVICE_STATUS_PROCESS status;
    H3sFrame hello;
    DWORD error = ERROR_INVALID_DATA, transferred = 0, bytes, client_pid, wait;
    ULONGLONG deadline;
    BOOL connected;
    int ok = 0, pending = 0;
    const char *stage = "PIPE_DESCRIPTOR";
    /* Precise read/write bits avoid granting FILE_CREATE_PIPE_INSTANCE. */
    sd = descriptor(0, H3S_PIPE_CLIENT_ACCESS, 0, 0);
    ZeroMemory(&sa, sizeof(sa)); sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = sd;
    ZeroMemory(&operation, sizeof(operation));
    if (sd == NULL) goto done;
    stage = "PIPE_CREATE";
    host.pipe = CreateNamedPipeW(host.ledger.pipe, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
        sizeof(H3sFrame) * 2u, sizeof(H3sFrame) * 2u, 0, &sa);
    if (host.pipe == INVALID_HANDLE_VALUE) { error = GetLastError(); goto done; }
    observe_pipe_security();
    operation.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (operation.hEvent == NULL) { error = GetLastError(); goto done; }
    stage = "PIPE_CONNECT";
    connected = ConnectNamedPipe(host.pipe, &operation);
    error = connected ? ERROR_SUCCESS : GetLastError();
    if (!connected && error != ERROR_IO_PENDING && error != ERROR_PIPE_CONNECTED) goto done;
    pending = !connected && error == ERROR_IO_PENDING;
    stage = "SCM_START";
    host.ledger.service_start_attempted = 1;
    if (!save_ledger()) { error = GetLastError(); goto done; }
    if (!StartServiceW(host.service, 0, NULL)) { error = GetLastError(); goto done; }
    if (pending) {
        stage = "PIPE_CONNECT_WAIT";
        wait = WaitForSingleObject(operation.hEvent, remaining(12000));
        if (wait != WAIT_OBJECT_0) { error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError(); goto done; }
        if (!GetOverlappedResult(host.pipe, &operation, &transferred, FALSE)) { error = GetLastError(); goto done; }
        pending = 0;
    }
    stage = "SCM_RUNNING"; deadline = GetTickCount64() + remaining(5000);
    ZeroMemory(&status, sizeof(status));
    do {
        if (!QueryServiceStatusEx(host.service, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof(status), &bytes)) { error = GetLastError(); goto done; }
        if (status.dwCurrentState == SERVICE_RUNNING) break;
        if (status.dwCurrentState == SERVICE_STOPPED) { error = status.dwWin32ExitCode; goto done; }
        Sleep(10);
    } while (GetTickCount64() < deadline);
    if (status.dwCurrentState != SERVICE_RUNNING) { error = ERROR_TIMEOUT; goto done; }
    stage = "PIPE_CLIENT_PID";
    if (!GetNamedPipeClientProcessId(host.pipe, &client_pid)) { error = GetLastError(); goto done; }
    if (!client_pid || client_pid != status.dwProcessId) { error = ERROR_INVALID_DATA; goto done; }
    host.targets[1].pid = client_pid;
    if (FAILED(StringCchCopyW(host.targets[1].image, ARRAYSIZE(host.targets[1].image), host.service_image))) goto done;
    stage = "SCM_PROCESS_OPEN";
    host.targets[1].process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE | SYNCHRONIZE | READ_CONTROL | PROCESS_TERMINATE, FALSE, client_pid);
    if (host.targets[1].process == NULL) { error = GetLastError(); goto done; }
    stage = "SCM_PROCESS_BIND";
    if (!observe_token(host.targets[1].process, "service", "bound", 2, NULL)
            || !process_snapshot(&host.targets[1], "service", "bound", 1)
            || !observe_profile(host.targets[1].process, host.ledger.service_sid, "service")) goto done;
    stage = "PIPE_HELLO";
    if (!h3s_pipe_transfer(host.pipe, &hello, 0, remaining(5000))) { error = GetLastError(); goto done; }
    if (!h3s_frame_valid(&hello, &host.ledger) || hello.type != H3S_HELLO || hello.pid != client_pid || hello.status) goto done;
    h3s_emit("{\"event\":\"h3s_service_binding\",\"service_pid\":%lu,\"pipe_client_pid\":%lu,"
        "\"scm_state\":%lu,\"first_pipe_instance\":true,\"remote_clients_rejected\":true,\"valid\":true}\n",
        status.dwProcessId, client_pid, status.dwCurrentState);
    ok = 1;
done:
    if (pending && host.pipe != INVALID_HANDLE_VALUE) {
        (void)CancelIoEx(host.pipe, &operation); (void)GetOverlappedResult(host.pipe, &operation, &transferred, TRUE);
    }
    if (operation.hEvent != NULL) CloseHandle(operation.hEvent);
    if (sd != NULL) LocalFree(sd);
    if (!ok) { h3s_error("controller", stage, error); SetLastError(error); }
    return ok;
}

static int wait_ready(void)
{
    wchar_t path[H3S_PATH_CHARS];
    ULONGLONG deadline = GetTickCount64() + remaining(5000);
    if (!h3s_join(path, host.run, L"broker.stdout.log")) return 0;
    while (GetTickCount64() < deadline && WaitForSingleObject(host.targets[2].process, 0) == WAIT_TIMEOUT) {
        DWORD length;
        BYTE *data = h3s_read(path, H3S_LOG_LIMIT, &length);
        if (data != NULL) {
            int ready = memchr(data, 0, length) == NULL && strstr((char *)data, "\"event\":\"ready\"") != NULL;
            HeapFree(GetProcessHeap(), 0, data);
            if (ready) return 1;
        }
        Sleep(10);
    }
    SetLastError(ERROR_TIMEOUT); return 0;
}

static int valid_public_pin(void)
{
    DWORD length;
    BYTE *data = h3s_read(host.pin, LAB_PUBLIC_BYTES, &length);
    BCRYPT_ECCKEY_BLOB header;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    int valid = 0;
    if (data == NULL || length != LAB_PUBLIC_BYTES) goto done;
    memcpy(&header, data, sizeof(header));
    if (header.dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || header.cbKey != 32
            || BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) < 0
            || BCryptImportKeyPair(algorithm, NULL, BCRYPT_ECCPUBLIC_BLOB, &key, data, length, 0) < 0) goto done;
    valid = 1;
done:
    if (key != NULL) BCryptDestroyKey(key);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
    return valid;
}

static int unrelated_pin(void)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BYTE public_key[LAB_PUBLIC_BYTES], actual_hash[32], unrelated_hash[32];
    DWORD written = 0;
    ULONGLONG bytes;
    wchar_t path[H3S_PATH_CHARS];
    PSECURITY_DESCRIPTOR sd = NULL;
    char actual_hex[65], unrelated_hex[65];
    int valid = 0;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) < 0
            || BCryptGenerateKeyPair(algorithm, &key, 256, 0) < 0 || BCryptFinalizeKeyPair(key, 0) < 0
            || BCryptExportKey(key, NULL, BCRYPT_ECCPUBLIC_BLOB, public_key, sizeof(public_key), &written, 0) < 0
            || written != LAB_PUBLIC_BYTES || !h3s_hash_file(host.pin, actual_hash, &bytes)
            || bytes != LAB_PUBLIC_BYTES || !lab_sha256(public_key, sizeof(public_key), unrelated_hash)
            || memcmp(actual_hash, unrelated_hash, 32) == 0 || !h3s_join(path, host.data, L"wrong-pin.bin")) goto done;
    sd = descriptor(0, public_access, public_access, 0);
    if (sd == NULL || !h3s_write_new(path, public_key, sizeof(public_key), sd)) goto done;
    lab_hex(actual_hash, 32, actual_hex); lab_hex(unrelated_hash, 32, unrelated_hex);
    h3s_emit("{\"event\":\"h3s_wrong_pin\",\"bytes\":%u,\"actual_pin_sha256\":\"%s\",\"wrong_pin_sha256\":\"%s\","
        "\"valid_p256_public_blob\":true,\"unrelated\":true}\n", LAB_PUBLIC_BYTES, actual_hex, unrelated_hex);
    valid = 1;
done:
    if (sd != NULL) LocalFree(sd);
    if (key != NULL) BCryptDestroyKey(key);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    SecureZeroMemory(public_key, sizeof(public_key));
    return valid;
}

static unsigned int count_text(const char *text, const char *needle)
{
    unsigned int count = 0;
    size_t length = strlen(needle);
    while ((text = strstr(text, needle)) != NULL) { ++count; text += length; }
    return count;
}

static int verify_b0(DWORD positive_exit, DWORD negative_exit)
{
    const wchar_t *names[] = {L"broker.stdout.log", L"broker.stderr.log", L"verifier.stdout.log", L"verifier.stderr.log", L"wrongpin.stdout.log", L"wrongpin.stderr.log"};
    size_t index;
    unsigned int server_applications = 0;
    int valid = positive_exit == 0 && negative_exit == 10;
    for (index = 0; index < ARRAYSIZE(names); ++index) {
        wchar_t path[H3S_PATH_CHARS];
        DWORD length;
        BYTE *data;
        const char *text;
        int row_valid;
        if (!h3s_join(path, host.run, names[index])) return 0;
        data = h3s_read(path, H3S_LOG_LIMIT, &length);
        if (data == NULL) return 0;
        text = (char *)data;
        row_valid = memchr(data, 0, length) == NULL;
        if (index % 2) row_valid = row_valid && length == 0;
        else if (index == 0) {
            char expected[96];
            server_applications = count_text(text, "\"event\":\"application\"");
            row_valid = row_valid && server_applications == 1 && count_text(text, "\"event\":\"challenge\"") == 2
                && strstr(text, "\"event\":\"application\",\"bytes\":32,\"cumulative_bytes\":32") != NULL;
            if (FAILED(StringCchPrintfA(expected, ARRAYSIZE(expected), "\"event\":\"ready\",\"pid\":%lu,", host.targets[2].pid))) row_valid = 0;
            else row_valid = row_valid && strstr(text, expected) != NULL;
        } else if (index == 2) row_valid = row_valid && count_text(text, "\"event\":\"result\"") == 1
            && strstr(text, "\"reason\":\"FRESH_NATIVE_PROOF_AND_CANARY_ACK\"") != NULL
            && strstr(text, "\"proof_verified\":true") != NULL && strstr(text, "\"application_bytes_attempted\":32") != NULL
            && strstr(text, "\"application_bytes_acknowledged\":32") != NULL;
        else row_valid = row_valid && count_text(text, "\"event\":\"result\"") == 1
            && strstr(text, "\"reason\":\"SIGNATURE_INVALID\"") != NULL && strstr(text, "\"challenge_count\":1") != NULL
            && strstr(text, "\"proof_verified\":false") != NULL && strstr(text, "\"application_bytes_attempted\":0") != NULL
            && strstr(text, "\"application_bytes_acknowledged\":0") != NULL;
        HeapFree(GetProcessHeap(), 0, data);
        valid = valid && row_valid;
    }
    h3s_emit("{\"event\":\"h3s_b0\",\"broker_pid\":%lu,\"verifier_pid\":%lu,\"wrongpin_pid\":%lu,"
        "\"positive_exit\":%lu,\"negative_exit\":%lu,\"server_application_records\":%u,\"valid\":%s}\n",
        host.targets[2].pid, host.targets[3].pid, host.wrongpin.pid, positive_exit, negative_exit, server_applications, h3s_bool(valid));
    return valid;
}

static int owned_service_configuration(SC_HANDLE service)
{
    BYTE data[8192];
    QUERY_SERVICE_CONFIGW *configuration = (QUERY_SERVICE_CONFIGW *)data;
    wchar_t display[100];
    DWORD bytes;
    if (!service_command() || FAILED(StringCchPrintfW(display, ARRAYSIZE(display), L"H3 R7B1-b owned %S", host.ledger.nonce))
            || !QueryServiceConfigW(service, configuration, sizeof(data), &bytes)) return 0;
    return configuration->dwServiceType == SERVICE_WIN32_OWN_PROCESS && configuration->dwStartType == SERVICE_DEMAND_START
        && wcscmp(configuration->lpBinaryPathName, host.command) == 0 && wcscmp(configuration->lpDisplayName, display) == 0
        && _wcsicmp(configuration->lpServiceStartName, host.account) == 0;
}

static int stop_delete_service(int *children_stopped)
{
    SERVICE_STATUS_PROCESS status;
    SERVICE_STATUS stopped;
    SC_HANDLE check;
    DWORD bytes, error;
    int absent = 0;
    if (host.scm == NULL) host.scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (host.scm == NULL) return 0;
    if (host.service == NULL) {
        host.service = OpenServiceW(host.scm, host.ledger.service, SERVICE_ALL_ACCESS);
        if (host.service == NULL) return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    }
    if (!owned_service_configuration(host.service)
            || !QueryServiceStatusEx(host.service, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof(status), &bytes)) return 0;
    if (status.dwCurrentState != SERVICE_STOPPED) {
        if (!ControlService(host.service, SERVICE_CONTROL_STOP, &stopped)) {
            error = GetLastError();
            if (error != ERROR_SERVICE_NOT_ACTIVE && error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) return 0;
        }
        do {
            if (!QueryServiceStatusEx(host.service, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof(status), &bytes)) return 0;
            if (status.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(20);
        } while (GetTickCount64() < host.cleanup_deadline);
        if (status.dwCurrentState != SERVICE_STOPPED) { *children_stopped = 0; return 0; }
    }
    if (host.targets[1].process != NULL && WaitForSingleObject(host.targets[1].process, 2000) != WAIT_OBJECT_0) {
        *children_stopped = 0; return 0;
    }
    if (!DeleteService(host.service)) {
        error = GetLastError(); if (error != ERROR_SERVICE_MARKED_FOR_DELETE) return 0;
    }
    CloseServiceHandle(host.service); host.service = NULL;
    do {
        check = OpenServiceW(host.scm, host.ledger.service, SERVICE_QUERY_STATUS);
        if (check == NULL) {
            error = GetLastError();
            if (error == ERROR_SERVICE_DOES_NOT_EXIST) { absent = 1; break; }
            if (error != ERROR_SERVICE_MARKED_FOR_DELETE) return 0;
        } else CloseServiceHandle(check);
        Sleep(20);
    } while (GetTickCount64() < host.cleanup_deadline);
    return absent;
}

static void profile_metadata(PSID sid, const char *role, const char *phase)
{
    LPWSTR text = NULL;
    wchar_t key_path[320];
    HKEY key = NULL;
    DWORD saved_error = GetLastError(), sid_error = ERROR_SUCCESS, sid_json_error = ERROR_SUCCESS;
    DWORD hku_open = ERROR_SUCCESS, hku_close = ERROR_SUCCESS, list_open = ERROR_SUCCESS, list_close = ERROR_SUCCESS;
    DWORD state_error = ERROR_SUCCESS, reference_error = ERROR_SUCCESS, state = 0, references = 0, bytes;
    int sid_observed = 0, hku_attempted = 0, list_attempted = 0, hku_closed = 0, list_closed = 0, values_queried = 0;
    char sid_json[256] = "null", sid_json_status[32], hku_open_status[32], hku_close_status[32];
    char list_open_status[32], list_close_status[32], state_status[32], reference_status[32], state_json[32], reference_json[32];
    const char *hku_present = "null", *list_present = "null";
    if (!ConvertSidToStringSidW(sid, &text)) { sid_error = GetLastError(); goto emit; }
    sid_observed = 1;
    if (!h3s_json_wide(text, sid_json, ARRAYSIZE(sid_json))) {
        sid_json_error = ERROR_INSUFFICIENT_BUFFER; (void)StringCchCopyA(sid_json, ARRAYSIZE(sid_json), "null");
    }
    hku_attempted = 1;
    hku_open = (DWORD)RegOpenKeyExW(HKEY_USERS, text, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
    if (hku_open == ERROR_SUCCESS) {
        hku_present = "true";
        hku_close = (DWORD)RegCloseKey(key); key = NULL; hku_closed = 1;
    } else if (hku_open == ERROR_FILE_NOT_FOUND) hku_present = "false";
    if (FAILED(StringCchPrintfW(key_path, ARRAYSIZE(key_path),
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s", text))) goto emit;
    list_attempted = 1;
    list_open = (DWORD)RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
    if (list_open == ERROR_SUCCESS) {
        list_present = "true"; values_queried = 1;
        bytes = sizeof(state);
        state_error = (DWORD)RegGetValueW(key, NULL, L"State", RRF_RT_REG_DWORD, NULL, &state, &bytes);
        bytes = sizeof(references);
        reference_error = (DWORD)RegGetValueW(key, NULL, L"RefCount", RRF_RT_REG_DWORD, NULL, &references, &bytes);
        list_close = (DWORD)RegCloseKey(key); key = NULL; list_closed = 1;
    } else if (list_open == ERROR_FILE_NOT_FOUND) list_present = "false";
emit:
    diagnostic_dword(sid_json_status, sid_json_error, sid_observed);
    diagnostic_dword(hku_open_status, hku_open, hku_attempted);
    diagnostic_dword(hku_close_status, hku_close, hku_closed);
    diagnostic_dword(list_open_status, list_open, list_attempted);
    diagnostic_dword(list_close_status, list_close, list_closed);
    diagnostic_dword(state_status, state_error, values_queried);
    diagnostic_dword(reference_status, reference_error, values_queried);
    diagnostic_dword(state_json, state, values_queried && state_error == ERROR_SUCCESS);
    diagnostic_dword(reference_json, references, values_queried && reference_error == ERROR_SUCCESS);
    h3s_emit("{\"event\":\"h3s_profile_metadata\",\"role\":\"%s\",\"phase\":\"%s\",\"sid\":%s,"
        "\"sid_error\":%lu,\"sid_json_error\":%s,\"hku_open_error\":%s,\"hku_close_error\":%s,\"hku_present\":%s,"
        "\"profile_list_open_error\":%s,\"profile_list_close_error\":%s,\"profile_list_present\":%s,"
        "\"state_query_error\":%s,\"state\":%s,\"refcount_query_error\":%s,\"refcount\":%s,"
        "\"read_only\":true,\"diagnostic_only\":true}\n", role, phase, sid_json, sid_error, sid_json_status,
        hku_open_status, hku_close_status, hku_present, list_open_status, list_close_status, list_present,
        state_status, state_json, reference_status, reference_json);
    if (text != NULL) LocalFree(text);
    SetLastError(saved_error);
}

static int delete_profile(PSID sid, int absent_before, const char *role)
{
    LPWSTR text = NULL;
    int present = 0, after = 0, removed = 0, valid = 0;
    DWORD error = ERROR_SUCCESS;
    profile_metadata(sid, role, "before_delete");
    if (!profile_present(sid, &present)) {
        DWORD profile_error = GetLastError();
        profile_metadata(sid, role, "after_delete"); SetLastError(profile_error); return 0;
    }
    if (!present) valid = 1;
    else if (absent_before && ConvertSidToStringSidW(sid, &text)) {
        do {
            if (DeleteProfileW(text, NULL, NULL)) { removed = 1; error = ERROR_SUCCESS; break; }
            error = GetLastError();
            if (error != ERROR_SHARING_VIOLATION && error != ERROR_BUSY) break;
            Sleep(50);
        } while (GetTickCount64() < host.cleanup_deadline);
        valid = removed && profile_present(sid, &after) && !after;
    }
    profile_metadata(sid, role, "after_delete");
    if (text != NULL) LocalFree(text);
    h3s_emit("{\"event\":\"h3s_profile_cleanup\",\"role\":\"%s\",\"present_before_cleanup\":%s,"
        "\"absent_before_use\":%s,\"deleted\":%s,\"absent_after\":%s,\"win32_error\":%lu,\"valid\":%s}\n",
        role, h3s_bool(present), h3s_bool(absent_before), h3s_bool(removed), h3s_bool(valid), error, h3s_bool(valid));
    return valid;
}

static int delete_account(void)
{
    USER_INFO_23 *account = NULL;
    NET_API_STATUS status = NetUserGetInfo(NULL, host.ledger.user, 23, (BYTE **)&account);
    int own;
    if (status == NERR_UserNotFound) return 1;
    if (status != NERR_Success) return 0;
    own = account->usri23_comment != NULL && wcscmp(account->usri23_comment, host.comment) == 0
        && (!host.ledger.user_sid_known || EqualSid(account->usri23_user_sid, host.ledger.user_sid));
    NetApiBufferFree(account); account = NULL;
    if (!own) return 0;
    status = NetUserDel(NULL, host.ledger.user);
    if (status != NERR_Success) return 0;
    status = NetUserGetInfo(NULL, host.ledger.user, 23, (BYTE **)&account);
    if (account != NULL) NetApiBufferFree(account);
    return status == NERR_UserNotFound;
}

static int preserve_logs(void)
{
    const wchar_t *names[] = {L"broker.stdout.log", L"broker.stderr.log", L"verifier.stdout.log", L"verifier.stderr.log",
        L"wrongpin.stdout.log", L"wrongpin.stderr.log", L"service.ndjson"};
    size_t index;
    int valid = 1;
    for (index = 0; index < ARRAYSIZE(names); ++index) {
        wchar_t source[H3S_PATH_CHARS], target[H3S_PATH_CHARS];
        DWORD attributes;
        if (!h3s_join(source, host.run, names[index]) || !h3s_join(target, host.ledger.evidence, names[index])) { valid = 0; continue; }
        attributes = GetFileAttributesW(source);
        if (attributes == INVALID_FILE_ATTRIBUTES) continue;
        if (GetFileAttributesW(target) != INVALID_FILE_ATTRIBUTES) continue;
        if (!copy_receipt(source, names[index], H3S_LOG_LIMIT, "b0", 0, 0)) valid = 0;
    }
    return valid;
}

static int confirmed_service_exit(void)
{
    wchar_t path[H3S_PATH_CHARS], image[H3S_PATH_CHARS];
    BYTE *data = NULL, digest[32];
    DWORD length, pid = 0, high = 0, low = 0, error, count = ARRAYSIZE(image);
    ULONGLONG bytes;
    FILETIME creation, expected, exited, kernel, user;
    HANDLE process = NULL;
    char *identity, *receipt, expected_cleanup[128];
    int valid = 0;
    if (!host.ledger.service_start_attempted) return 1;
    if (!h3s_join(path, host.run, L"service.ndjson")) return 0;
    data = h3s_read(path, H3S_LOG_LIMIT, &length);
    if (data == NULL || memchr(data, 0, length) != NULL) goto done;
    identity = strstr((char *)data, "{\"event\":\"h3s_service_identity\"");
    receipt = strstr((char *)data, "{\"event\":\"h3s_service_cleanup\"");
    if (identity == NULL || receipt == NULL || count_text((char *)data, "\"event\":\"h3s_service_identity\"") != 1
            || count_text((char *)data, "\"event\":\"h3s_service_cleanup\"") != 1
            || sscanf_s(identity, "{\"event\":\"h3s_service_identity\",\"pid\":%lu,\"creation_time\":\"%8lx:%8lx\"", &pid, &high, &low) != 3
            || !pid || FAILED(StringCchPrintfA(expected_cleanup, ARRAYSIZE(expected_cleanup),
                "{\"event\":\"h3s_service_cleanup\",\"pid\":%lu,\"children_stopped\":true", pid))
            || strncmp(receipt, expected_cleanup, strlen(expected_cleanup)) != 0) goto done;
    expected.dwHighDateTime = high; expected.dwLowDateTime = low;
    if (host.targets[1].process != NULL) {
        valid = pid == host.targets[1].pid && CompareFileTime(&expected, &host.targets[1].creation) == 0
            && WaitForSingleObject(host.targets[1].process, 0) == WAIT_OBJECT_0;
        goto done;
    }
    process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (process == NULL) { error = GetLastError(); valid = error == ERROR_INVALID_PARAMETER; goto done; }
    if (!GetProcessTimes(process, &creation, &exited, &kernel, &user)) goto done;
    /* A reused PID proves the recorded process has exited; never operate on its successor. */
    if (CompareFileTime(&creation, &expected) != 0) { valid = 1; goto done; }
    if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) { valid = 1; goto done; }
    if (!QueryFullProcessImageNameW(process, 0, image, &count) || _wcsicmp(image, host.service_image) != 0
            || !h3s_hash_file(image, digest, &bytes) || memcmp(digest, host.ledger.host_sha256, 32) != 0
            || !observe_token(process, "service", "cleanup", 2, NULL)) goto done;
    valid = WaitForSingleObject(process, 2000) == WAIT_OBJECT_0;
done:
    if (process != NULL) CloseHandle(process);
    if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
    h3s_emit("{\"event\":\"h3s_service_exit\",\"pid\":%lu,\"creation_time\":\"%08lx:%08lx\","
        "\"wrapper_exit_confirmed\":%s,\"child_cleanup_receipt\":%s}\n", pid, high, low, h3s_bool(valid), h3s_bool(valid));
    return valid;
}

static int private_ui_absent(void)
{
    wchar_t name[80];
    HWINSTA station;
    DWORD error;
    ULONGLONG deadline = GetTickCount64() + 2000;
    if (!host.ledger_written) return 1;
    if (FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"H3b_%S", host.ledger.nonce))) return 0;
    do {
        station = OpenWindowStationW(name, FALSE, READ_CONTROL);
        if (station == NULL) { error = GetLastError(); return error == ERROR_FILE_NOT_FOUND; }
        if (!CloseWindowStation(station)) return 0;
        Sleep(20);
    } while (GetTickCount64() < deadline);
    return 0;
}

static int cleanup(int recovery)
{
    DWORD index;
    unsigned int entries = 0;
    ProbeExitObservation probe_exit;
    int children = !host.child_cleanup_failed, service_absent = 1, profiles = 1, account_absent = 1;
    int ui_closed = host.ui_restored, fixture_removed = !host.root_created, controls_removed = !host.control_created, logs_saved;
    host.cleanup_deadline = GetTickCount64() + H3S_CLEANUP_MS;
    SecureZeroMemory(host.password, sizeof(host.password));
    if (host.job != NULL && !TerminateJobObject(host.job, 0)) {
        DWORD error = GetLastError();
        h3s_error("controller", "CLEANUP_PROBE_JOB_TERMINATE", error);
        host.child_cleanup_failed = 1; children = 0;
    }
    if (host.job != NULL || host.probe_process.hProcess != NULL || host.probe_process.hThread != NULL) {
        ZeroMemory(&probe_exit, sizeof(probe_exit));
        if (!retire_probe_job("cleanup", &probe_exit)) children = 0;
    }
    if (host.ledger_written) service_absent = stop_delete_service(&children);
    if (service_absent && !confirmed_service_exit()) children = 0;
    for (index = 1; index < 4; ++index) {
        ProcessObservation *process = &host.targets[index];
        if (process->process != NULL) {
            if (WaitForSingleObject(process->process, 2000) != WAIT_OBJECT_0) children = 0;
            CloseHandle(process->process); process->process = NULL;
        }
        if (process->thread != NULL) { CloseHandle(process->thread); process->thread = NULL; }
    }
    if (host.wrongpin.process != NULL) {
        if (WaitForSingleObject(host.wrongpin.process, 2000) != WAIT_OBJECT_0) children = 0;
        CloseHandle(host.wrongpin.process); host.wrongpin.process = NULL;
    }
    if (host.wrongpin.thread != NULL) { CloseHandle(host.wrongpin.thread); host.wrongpin.thread = NULL; }
    if (host.pipe != INVALID_HANDLE_VALUE) { CloseHandle(host.pipe); host.pipe = INVALID_HANDLE_VALUE; }
    if (host.service != NULL) { CloseServiceHandle(host.service); host.service = NULL; }
    if (host.scm != NULL) { CloseServiceHandle(host.scm); host.scm = NULL; }
    if (children && service_absent) {
        if (host.ledger.service_sid_known) profiles = delete_profile(host.ledger.service_sid, host.ledger.service_profile_absent_before, "service") && profiles;
        if (host.ledger.user_sid_known) profiles = delete_profile(host.ledger.user_sid, host.ledger.user_profile_absent_before, "standard") && profiles;
        if (host.ledger_written) account_absent = delete_account();
    } else { profiles = 0; account_absent = 0; }
    if (host.desktop != NULL) { if (!CloseDesktop(host.desktop)) ui_closed = 0; else host.desktop = NULL; }
    if (host.station != NULL) { if (!CloseWindowStation(host.station)) ui_closed = 0; else host.station = NULL; }
    if (ui_closed && !private_ui_absent()) ui_closed = 0;
    logs_saved = host.root_created ? preserve_logs() : 1;
    if (children && service_absent && profiles && account_absent && ui_closed && logs_saved) {
        if (host.control_created) controls_removed = h3s_remove_tree(host.ledger.control, 0, &entries);
        if (host.root_created && controls_removed) fixture_removed = h3s_remove_tree(host.ledger.root, 0, &entries);
    }
    h3s_emit("{\"event\":\"h3s_cleanup\",\"recovery\":%s,\"children_stopped\":%s,\"service_absent\":%s,"
        "\"profiles_absent\":%s,\"profile_absence_scope\":\"SID_REGISTRATION_AND_DELETE_API\","
        "\"account_absent\":%s,\"private_ui_closed\":%s,\"logs_preserved\":%s,"
        "\"controls_removed\":%s,\"fixture_removed\":%s,\"cleanup_complete\":%s}\n",
        h3s_bool(recovery), h3s_bool(children), h3s_bool(service_absent), h3s_bool(profiles), h3s_bool(account_absent),
        h3s_bool(ui_closed), h3s_bool(logs_saved), h3s_bool(controls_removed), h3s_bool(fixture_removed),
        h3s_bool(children && service_absent && profiles && account_absent && ui_closed && logs_saved && controls_removed && fixture_removed));
    return children && service_absent && profiles && account_absent && ui_closed && logs_saved && controls_removed && fixture_removed;
}

static int installation_root(const wchar_t *root, char nonce[33])
{
    wchar_t program_files[H3S_PATH_CHARS], canonical[H3S_PATH_CHARS], expected[H3S_PATH_CHARS];
    const wchar_t *prefix = L"ContinuityOS_H3_ServiceLab_";
    const wchar_t *base;
    DWORD bytes = sizeof(program_files);
    size_t index, prefix_length = wcslen(prefix);
    LSTATUS status = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
        L"ProgramFilesDir", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, program_files, &bytes);
    if (status != ERROR_SUCCESS) { SetLastError((DWORD)status); return 0; }
    if (!h3s_absolute(program_files, canonical) || !h3s_ordinary(canonical, 0)) return 0;
    base = wcsrchr(root, L'\\');
    if (base == NULL || wcsncmp(base + 1, prefix, prefix_length) != 0 || wcslen(base + 1) != prefix_length + 32
            || !h3s_join(expected, canonical, base + 1) || _wcsicmp(expected, root) != 0) return 0;
    for (index = 0; index < 32; ++index) {
        wchar_t value = base[1 + prefix_length + index];
        if (!((value >= L'0' && value <= L'9') || (value >= L'a' && value <= L'f'))) return 0;
        nonce[index] = (char)value;
    }
    nonce[32] = '\0';
    return 1;
}

static int derived_paths(void)
{
    return h3s_join(host.ledger_path, host.ledger.root, L"ownership.bin")
        && h3s_join(host.bin, host.ledger.root, L"bin") && h3s_join(host.data, host.ledger.root, L"data")
        && h3s_join(host.run, host.ledger.root, L"run") && h3s_join(host.launch, host.ledger.root, L"launch")
        && h3s_join(host.probe, host.ledger.root, L"probe\\probe.exe")
        && h3s_join(host.service_image, host.ledger.root, L"bin\\service.exe")
        && h3s_join(host.broker_image, host.ledger.root, L"bin\\broker.exe")
        && h3s_join(host.verifier_image, host.ledger.root, L"bin\\verifier.exe") && h3s_join(host.pin, host.ledger.root, L"data\\pin.bin")
        && SUCCEEDED(StringCchPrintfW(host.account, ARRAYSIZE(host.account), L"NT SERVICE\\%s", host.ledger.service))
        && SUCCEEDED(StringCchPrintfW(host.comment, ARRAYSIZE(host.comment), L"H3_R7B1B:%S", host.ledger.nonce));
}

static int stage_copy(const wchar_t *source, const wchar_t *target, const BYTE expected[32], const char *object)
{
    BYTE digest[32];
    ULONGLONG bytes;
    char hex[65];
    if (!CopyFileW(source, target, TRUE) || !set_file_sd(target, 0, public_access, public_access)
            || !h3s_hash_file(target, digest, &bytes) || memcmp(expected, digest, 32) != 0) return 0;
    lab_hex(digest, 32, hex);
    h3s_emit("{\"event\":\"h3s_image_copy\",\"object\":\"%s\",\"sha256\":\"%s\",\"bytes\":%llu,\"source_match\":true}\n", object, hex, bytes);
    return 1;
}

static int setup(int argc, wchar_t **argv)
{
    wchar_t server[H3S_PATH_CHARS], client[H3S_PATH_CHARS], executable[H3S_PATH_CHARS], probe_dir[H3S_PATH_CHARS];
    wchar_t runner[H3S_PATH_CHARS], runner_canonical[H3S_PATH_CHARS];
    BYTE digest[32];
    char root_hex[65];
    ULONGLONG bytes;
    DWORD length;
    const char *stage = "SETUP_PATHS";
    if (argc != 6 || !h3s_absolute(argv[2], host.ledger.root) || !installation_root(host.ledger.root, host.ledger.nonce)
            || !h3s_ordinary(host.ledger.root, 1) || !h3s_absolute(argv[3], host.ledger.evidence)
            || !h3s_ordinary(host.ledger.evidence, 0) || !(GetFileAttributesW(host.ledger.evidence) & FILE_ATTRIBUTE_DIRECTORY)
            || !h3s_absolute(argv[4], server) || !h3s_absolute(argv[5], client)
            || !h3s_ordinary(server, 0) || !h3s_ordinary(client, 0)) goto fail;
    length = GetEnvironmentVariableW(L"RUNNER_TEMP", runner, ARRAYSIZE(runner));
    if (!length || length >= ARRAYSIZE(runner) || !h3s_absolute(runner, runner_canonical)
            || !h3s_under(host.ledger.evidence, runner_canonical)
            || !h3s_join(host.ledger.control, host.ledger.evidence, L"control") || !h3s_ordinary(host.ledger.control, 1)) goto fail;
    stage = "SETUP_CONTROLLER_TOKEN";
    if (!observe_token(GetCurrentProcess(), "controller", "host", 0, NULL)) goto fail;
    observe_scm_before_setup();
    host.ledger.magic = H3S_LEDGER_MAGIC; host.ledger.version = H3S_LEDGER_VERSION; host.ledger.bytes = sizeof(host.ledger);
    if (FAILED(StringCchPrintfW(host.ledger.service, ARRAYSIZE(host.ledger.service), L"cos_h3b_%S", host.ledger.nonce))
            || FAILED(StringCchPrintfW(host.ledger.user, ARRAYSIZE(host.ledger.user), L"h3b_%.16S", host.ledger.nonce))
            || FAILED(StringCchPrintfW(host.ledger.pipe, ARRAYSIZE(host.ledger.pipe), L"\\\\.\\pipe\\cos_h3b_%S", host.ledger.nonce))
            || FAILED(StringCchPrintfW(host.ledger.endpoint, ARRAYSIZE(host.ledger.endpoint), L"cos_h3_lab_service_%S", host.ledger.nonce))
            || !derived_paths() || !h3s_valid_ledger(&host.ledger)) goto fail;
    stage = "SETUP_SOURCE_IMAGES";
    length = GetModuleFileNameW(NULL, executable, ARRAYSIZE(executable));
    if (!length || length >= ARRAYSIZE(executable) || !h3s_ordinary(executable, 0)
            || !h3s_hash_file(executable, host.ledger.host_sha256, &bytes)
            || !h3s_hash_file(server, host.ledger.broker_sha256, &bytes)
            || !h3s_hash_file(client, host.ledger.verifier_sha256, &bytes)) goto fail;
    stage = "SETUP_NAMES_ABSENT";
    if (!absent_owned_names(host.ledger.nonce, "before")) goto fail;
    host.ledger.names_absent_before = 1;
    h3s_emit("{\"event\":\"h3s_names_absent\",\"service_name\":\"%S\",\"user_name\":\"%S\",\"service_absent\":true,\"account_absent\":true}\n",
        host.ledger.service, host.ledger.user);
    stage = "SETUP_ROOT";
    if (!make_directory(host.ledger.root, 0, 0)) goto fail;
    host.root_created = 1;
    if (!save_ledger()) goto fail;
    stage = "SETUP_ACCOUNT";
    if (!make_account()) goto fail;
    /* SCM accepts the quoted fixed image path while it is staged below. */
    stage = "SETUP_SERVICE";
    if (!create_service()) goto fail;
    stage = "SETUP_LAYOUT";
    if (!set_file_sd(host.ledger.root, 1, public_access, public_access)
            || !make_directory(host.bin, public_access, public_access) || !make_directory(host.data, service_write, public_access)
            || !make_directory(host.run, service_write, public_access) || !make_directory(host.launch, public_access, public_access)
            || !h3s_join(probe_dir, host.ledger.root, L"probe") || !make_directory(probe_dir, public_access, public_access)
            || !make_directory(host.ledger.control, 0, FILE_ALL_ACCESS)) goto fail;
    host.control_created = 1;
    if (!stage_copy(executable, host.service_image, host.ledger.host_sha256, "service_image")
            || !stage_copy(server, host.broker_image, host.ledger.broker_sha256, "broker_image")
            || !stage_copy(client, host.verifier_image, host.ledger.verifier_sha256, "verifier_image")
            || !stage_copy(executable, host.probe, host.ledger.host_sha256, "probe_image")
            || !h3s_environment(host.environment, ARRAYSIZE(host.environment), host.ledger.control)
            || !service_configuration("before", 1)) goto fail;
    stage = "SETUP_UI";
    if (!private_ui()) goto fail;
    host.targets[0].pid = GetCurrentProcessId();
    host.targets[0].process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL, FALSE, host.targets[0].pid);
    if (host.targets[0].process == NULL || FAILED(StringCchCopyW(host.targets[0].image, ARRAYSIZE(host.targets[0].image), executable))
            || !lab_sha256((BYTE *)host.ledger.root, (ULONG)(wcslen(host.ledger.root) * sizeof(wchar_t)), digest)) goto fail;
    lab_hex(digest, 32, root_hex);
    h3s_emit("{\"event\":\"h3s_layout\",\"nonce\":\"%s\",\"service_name\":\"%S\",\"user_name\":\"%S\","
        "\"root_sha256_utf16le\":\"%s\",\"program_files_installation\":true,\"protected_ledger\":true,\"explicit_environment_keys\":4}\n",
        host.ledger.nonce, host.ledger.service, host.ledger.user, root_hex);
    return ancestry();
fail:
    h3s_error("controller", stage, GetLastError());
    return 0;
}

static DWORD WINAPI watchdog(void *unused)
{
    (void)unused;
    if (WaitForSingleObject(host.finish, H3S_ACTIVE_MS + H3S_CLEANUP_MS) == WAIT_TIMEOUT) {
        SecureZeroMemory(host.password, sizeof(host.password));
        /* Noninheritable KILL_ON_JOB_CLOSE handles close on exit; the launch journal covers an unassigned child. */
        h3s_emit("{\"event\":\"h3s_summary\",\"status\":\"R7B1B_STANDARD_USER_SERVICE_CUSTODY_FAIL\","
            "\"reason\":\"HARD_DEADLINE\",\"cleanup_complete\":false,\"production_c0\":\"HOLD\","
            "\"t11\":\"HOLD\",\"t12\":\"HOLD\",\"t40\":\"HOLD\",\"full_r7b1\":\"HOLD\",\"l37\":\"PARKED\"}\n");
        ExitProcess(95);
    }
    return 0;
}

static int run_lab(int argc, wchar_t **argv)
{
    FileObservation before[8], after[8];
    const wchar_t *paths[8];
    const char *objects[] = {"service_image", "broker_image", "verifier_image", "fixture_root", "bin_dir", "data_dir", "run_dir", "pin"};
    const char *process_objects[] = {"controller", "service", "broker", "verifier"};
    H3sFrame reply;
    DWORD index, positive_exit = 99, negative_exit = 99;
    char ancestor_actual[32];
    int ok = 0, files_stable = 0, processes_stable = 0, b0_verified = 0, cleaned;
    const char *stage = "SETUP";
    host.finish = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (host.finish == NULL) return 1;
    host.watchdog = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (host.watchdog == NULL) { CloseHandle(host.finish); return 1; }
    if (!setup(argc, argv)) goto done;
    paths[0] = host.service_image; paths[1] = host.broker_image; paths[2] = host.verifier_image;
    paths[3] = host.ledger.root; paths[4] = host.bin; paths[5] = host.data; paths[6] = host.run; paths[7] = host.pin;
    stage = "ARTIFACTS_BEFORE";
    for (index = 0; index < 7; ++index)
        if (!snapshot_file(paths[index], objects[index], "before", index >= 3,
                index == 5 || index == 6 ? service_write : public_access, public_access, &before[index])) goto done;
    stage = "ARTIFACTS_PROBE";
    if (!probe_phase("artifacts")) goto done;
    stage = "SCM_BIND";
    if (!start_and_bind_service()) goto done;
    stage = "BROKER_BIND";
    if (!exchange(H3S_START_BROKER, H3S_BROKER, &reply, 5000)
            || !bind_child(&host.targets[2], &reply, host.broker_image, "broker")
            || !exchange(H3S_RESUME_BROKER, H3S_DONE, &reply, 5000) || !wait_ready() || !valid_public_pin()
            || !set_file_sd(host.pin, 0, public_access, public_access)) goto done;
    host.targets[2].suspended = 0;
    stage = "PIN_PROBE";
    if (!snapshot_file(host.pin, "pin", "before", 0, public_access, public_access, &before[7]) || !probe_phase("pin")) goto done;
    stage = "VERIFIER_BIND";
    if (!exchange(H3S_CREATE_VERIFIER, H3S_VERIFIER, &reply, 5000)
            || !bind_child(&host.targets[3], &reply, host.verifier_image, "verifier")) goto done;
    stage = "PROCESSES_BEFORE";
    for (index = 0; index < 4; ++index)
        if (!process_snapshot(&host.targets[index], process_objects[index], "before", index == 0)) goto done;
    stage = "PROCESSES_PROBE";
    if (!probe_phase("processes")) goto done;
    stage = "PROCESSES_AFTER";
    for (index = 0; index < 4; ++index)
        if (!process_snapshot(&host.targets[index], process_objects[index], "after", 0)) goto done;
    processes_stable = 1;
    stage = "FILES_AFTER";
    for (index = 0; index < 8; ++index) {
        if (!snapshot_file(paths[index], objects[index], "after", index >= 3 && index < 7,
                index == 5 || index == 6 ? service_write : public_access, public_access, &after[index])
                || memcmp(&before[index], &after[index], sizeof(before[index])) != 0) goto done;
    }
    files_stable = 1;
    if (!service_configuration("after", 0)) goto done;
    stage = "B0_POSITIVE";
    if (!exchange(H3S_RESUME_VERIFIER, H3S_DONE, &reply, 15000)) goto done;
    positive_exit = reply.exit_code;
    host.targets[3].suspended = 0;
    if (positive_exit != 0 || !GetExitCodeProcess(host.targets[3].process, &index) || index != positive_exit) goto done;
    stage = "B0_WRONG_PIN";
    if (!unrelated_pin() || !exchange(H3S_WRONG_PIN, H3S_WRONG_PIN, &reply, 5000)
            || !bind_child(&host.wrongpin, &reply, host.verifier_image, "wrongpin")
            || !exchange(H3S_RUN_WRONG_PIN, H3S_DONE, &reply, 15000)) goto done;
    negative_exit = reply.exit_code;
    host.wrongpin.suspended = 0;
    if (!GetExitCodeProcess(host.wrongpin.process, &index) || index != negative_exit || !verify_b0(positive_exit, negative_exit)) goto done;
    b0_verified = 1;
    ok = host.reports == 3 && host.controls == 3 && remaining(1) != 0;
done:
    if (!ok) h3s_error("controller", stage, GetLastError());
    cleaned = cleanup(0);
    if (cleaned && host.ledger_written && !absent_owned_names(host.ledger.nonce, "after")) cleaned = 0;
    ok = ok && cleaned;
    if (host.probes_passed & 1u) (void)StringCchPrintfA(ancestor_actual, ARRAYSIZE(ancestor_actual), "%lu", host.ancestors * 5u);
    else (void)StringCchCopyA(ancestor_actual, ARRAYSIZE(ancestor_actual), "null");
    h3s_emit("{\"event\":\"h3s_summary\",\"status\":\"%s\",\"reports\":%lu,\"controls\":%lu,"
        "\"fixed_denials_expected\":85,\"fixed_denials\":%s,\"ancestor_count\":%lu,\"ancestor_denials_expected\":%lu,\"ancestor_denials\":%s,\"files_stable\":%s,"
        "\"processes_stable\":%s,\"b0_verified\":%s,\"cleanup_complete\":%s,\"production_c0\":\"HOLD\","
        "\"t11\":\"HOLD\",\"t12\":\"HOLD\",\"t40\":\"HOLD\",\"full_r7b1\":\"HOLD\",\"l37\":\"PARKED\"}\n",
        ok ? "R7B1B_STANDARD_USER_SERVICE_CUSTODY_PASS" : "R7B1B_STANDARD_USER_SERVICE_CUSTODY_FAIL",
        host.reports, host.controls, host.probes_passed == 7u ? "85" : "null", host.ancestors, host.ancestors * 5u, ancestor_actual, h3s_bool(files_stable),
        h3s_bool(processes_stable), h3s_bool(b0_verified), h3s_bool(cleaned));
    SetEvent(host.finish); WaitForSingleObject(host.watchdog, 1000);
    CloseHandle(host.watchdog); CloseHandle(host.finish);
    if (host.targets[0].process != NULL) CloseHandle(host.targets[0].process);
    return ok ? 0 : 1;
}

static int recovery_descriptor(const wchar_t *path, int directory, int ledger)
{
    HANDLE file;
    PSECURITY_DESCRIPTOR sd = NULL;
    BY_HANDLE_FILE_INFORMATION information;
    int valid = 0;
    file = CreateFileW(path, FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileInformationByHandle(file, &information)
            || (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            || !!(information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != !!directory
            || (!directory && information.nNumberOfLinks != 1)
            || GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                NULL, NULL, NULL, NULL, &sd) != ERROR_SUCCESS) goto done;
    if (ledger) valid = expected_sd(sd, 0, host.ledger.service_sid_known ? FILE_GENERIC_READ : 0, 0, 0);
    else valid = expected_sd(sd, 1, 0, 0, 0)
        || (host.ledger.user_sid_known && host.ledger.service_sid_known && expected_sd(sd, 1, public_access, public_access, 0));
done:
    if (sd != NULL) LocalFree(sd);
    CloseHandle(file);
    return valid;
}

static int recovery_account_binding(void)
{
    USER_INFO_23 *account = NULL;
    NET_API_STATUS status = NetUserGetInfo(NULL, host.ledger.user, 23, (BYTE **)&account);
    int valid = 0;
    if (status == NERR_UserNotFound) return 1;
    if (status != NERR_Success) return 0;
    if (account->usri23_comment == NULL || wcscmp(account->usri23_comment, host.comment) != 0
            || !IsValidSid(account->usri23_user_sid)) goto done;
    if (host.ledger.user_sid_known) valid = EqualSid(account->usri23_user_sid, host.ledger.user_sid);
    else {
        valid = CopySid(sizeof(host.ledger.user_sid), host.ledger.user_sid, account->usri23_user_sid) != 0;
        if (valid) host.ledger.user_sid_known = 1;
    }
done:
    NetApiBufferFree(account);
    return valid;
}

static int absent_owned_names(const char *nonce, const char *phase)
{
    wchar_t user[21], service[H3S_NAME_CHARS];
    USER_INFO_23 *account = NULL;
    SC_HANDLE manager = NULL, object = NULL;
    NET_API_STATUS status;
    DWORD error = ERROR_SUCCESS, manager_error = ERROR_SUCCESS;
    char service_error[32];
    int valid, attempted = 0;
    if (FAILED(StringCchPrintfW(user, ARRAYSIZE(user), L"h3b_%.16S", nonce))
            || FAILED(StringCchPrintfW(service, ARRAYSIZE(service), L"cos_h3b_%S", nonce))) return 0;
    status = NetUserGetInfo(NULL, user, 23, (BYTE **)&account);
    if (account != NULL) NetApiBufferFree(account);
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (manager == NULL) manager_error = GetLastError();
    else {
        attempted = 1;
        object = OpenServiceW(manager, service, SERVICE_QUERY_STATUS);
        error = object == NULL ? GetLastError() : ERROR_SUCCESS;
    }
    valid = status == NERR_UserNotFound && attempted && object == NULL && error == ERROR_SERVICE_DOES_NOT_EXIST;
    if (attempted) (void)StringCchPrintfA(service_error, ARRAYSIZE(service_error), "%lu", error);
    else (void)StringCchCopyA(service_error, ARRAYSIZE(service_error), "null");
    h3s_emit("{\"event\":\"h3s_absence\",\"phase\":\"%s\",\"nonce\":\"%s\",\"user_name\":\"%S\",\"service_name\":\"%S\","
        "\"account_status\":%lu,\"service_error\":%s,\"manager_error\":%lu,\"service_query_attempted\":%s,"
        "\"account_absent\":%s,\"service_absent\":%s,\"valid\":%s}\n", phase, nonce, user, service,
        status, service_error, manager_error, h3s_bool(attempted), h3s_bool(status == NERR_UserNotFound),
        h3s_bool(attempted && object == NULL && error == ERROR_SERVICE_DOES_NOT_EXIST), h3s_bool(valid));
    if (object != NULL) CloseServiceHandle(object);
    if (manager != NULL) CloseServiceHandle(manager);
    return valid;
}

static DWORD WINAPI recovery_watchdog(void *unused)
{
    (void)unused;
    if (WaitForSingleObject(host.finish, 28000) == WAIT_TIMEOUT) {
        h3s_emit("{\"event\":\"h3s_recovery\",\"status\":\"INCOMPLETE\",\"reason\":\"RECOVERY_DEADLINE\",\"cleanup_complete\":false}\n");
        ExitProcess(96);
    }
    return 0;
}

static int recover_owned(int argc, wchar_t **argv)
{
    wchar_t input[H3S_PATH_CHARS], root[H3S_PATH_CHARS], expected[H3S_PATH_CHARS], executable[H3S_PATH_CHARS];
    wchar_t runner[H3S_PATH_CHARS], runner_full[H3S_PATH_CHARS], *slash;
    char nonce[33] = "";
    BYTE current_sid[SECURITY_MAX_SID_SIZE], digest[32];
    PSID sid = NULL;
    DWORD length, attributes, error;
    ULONGLONG bytes;
    int valid = 0, cleaned = 0, already_absent = 0;
    const char *status = "OWNERSHIP_UNKNOWN";
    if (argc != 4 || !h3s_absolute(argv[2], input) || FAILED(StringCchCopyW(root, ARRAYSIZE(root), input))) goto done;
    slash = wcsrchr(root, L'\\');
    if (slash == NULL || wcscmp(slash + 1, L"ownership.bin") != 0) goto done;
    *slash = L'\0';
    if (!installation_root(root, nonce) || wcslen(argv[3]) != 32) goto done;
    for (length = 0; length < 32; ++length) if ((wchar_t)nonce[length] != argv[3][length]) goto done;
    attributes = GetFileAttributesW(root); error = GetLastError();
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        if ((error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) && absent_owned_names(nonce, "recovery")) {
            status = "ALREADY_ABSENT"; cleaned = 1; already_absent = 1;
        }
        goto done;
    }
    if (!h3s_ordinary(root, 0) || !h3s_ordinary(input, 0) || !h3s_read_ledger(input, &host.ledger)
            || _wcsicmp(host.ledger.root, root) != 0 || strcmp(host.ledger.nonce, nonce) != 0 || !host.ledger.names_absent_before
            || !lab_current_sid(current_sid, sizeof(current_sid), &sid) || !EqualSid(sid, host.ledger.controller_sid)
            || !derived_paths() || _wcsicmp(host.ledger_path, input) != 0
            || !recovery_descriptor(root, 1, 0) || !recovery_descriptor(input, 0, 1)) goto done;
    length = GetEnvironmentVariableW(L"RUNNER_TEMP", runner, ARRAYSIZE(runner));
    if (!length || length >= ARRAYSIZE(runner) || !h3s_absolute(runner, runner_full)
            || !h3s_under(host.ledger.evidence, runner_full) || !h3s_ordinary(host.ledger.evidence, 0)
            || !h3s_join(expected, host.ledger.evidence, L"control") || _wcsicmp(expected, host.ledger.control) != 0) goto done;
    length = GetModuleFileNameW(NULL, executable, ARRAYSIZE(executable));
    if (!length || length >= ARRAYSIZE(executable) || !h3s_hash_file(executable, digest, &bytes)
            || memcmp(digest, host.ledger.host_sha256, 32) != 0 || !recovery_account_binding()) goto done;
    if (host.ledger.service_start_attempted && (!h3s_ordinary(host.service_image, 0)
            || !h3s_hash_file(host.service_image, digest, &bytes) || memcmp(digest, host.ledger.host_sha256, 32) != 0)) goto done;
    if (!host.ledger.service_sid_known && lookup_sid(host.account, host.ledger.service_sid)) host.ledger.service_sid_known = 1;
    host.root_created = 1; host.ledger_written = 1;
    if (host.ledger.standard_launch_in_progress) host.child_cleanup_failed = 1;
    attributes = GetFileAttributesW(host.ledger.control); error = GetLastError();
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || !h3s_ordinary(host.ledger.control, 0)) goto done;
        host.control_created = 1;
    } else if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) goto done;
    valid = 1;
    host.finish = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (host.finish == NULL) goto done;
    host.watchdog = CreateThread(NULL, 0, recovery_watchdog, NULL, 0, NULL);
    if (host.watchdog == NULL) { CloseHandle(host.finish); host.finish = NULL; goto done; }
    cleaned = cleanup(1);
    if (cleaned && !absent_owned_names(nonce, "recovery")) cleaned = 0;
    SetEvent(host.finish); WaitForSingleObject(host.watchdog, 1000);
    CloseHandle(host.watchdog); CloseHandle(host.finish);
    status = cleaned ? "OWNED_CLEANUP_COMPLETE" : "INCOMPLETE";
done:
    if (valid && !cleaned && strcmp(status, "OWNERSHIP_UNKNOWN") == 0) status = "INCOMPLETE";
    h3s_emit("{\"event\":\"h3s_recovery\",\"status\":\"%s\",\"nonce\":\"%s\",\"cleanup_complete\":%s,\"promotes_primary_result\":false,"
        "\"root_absent\":%s,\"service_absent\":%s,\"account_absent\":%s,\"profiles_independently_rechecked\":%s}\n",
        status, nonce, h3s_bool(cleaned), cleaned ? "true" : "null", cleaned ? "true" : "null", cleaned ? "true" : "null",
        h3s_bool(cleaned && !already_absent && host.ledger.user_sid_known && host.ledger.service_sid_known));
    return cleaned ? 0 : 1;
}

int h3s_host_main(int argc, wchar_t **argv)
{
    ZeroMemory(&host, sizeof(host)); host.pipe = INVALID_HANDLE_VALUE; host.ui_restored = 1; host.start = GetTickCount64();
    if (argc >= 2 && wcscmp(argv[1], L"--lab") == 0) return run_lab(argc, argv);
    if (argc >= 2 && wcscmp(argv[1], L"--cleanup-owned") == 0) return recover_owned(argc, argv);
    h3s_error("controller", "ARGUMENTS", ERROR_INVALID_PARAMETER);
    return 2;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc >= 2 && wcscmp(argv[1], L"--probe") == 0) return h3s_probe_main(argc, argv);
    if (argc >= 2 && wcscmp(argv[1], L"--service") == 0) return h3s_service_main(argc, argv);
    if (argc >= 2 && wcscmp(argv[1], L"--observe-logon-session") == 0) return h3s_observe_logon_main(argc, argv);
    return h3s_host_main(argc, argv);
}
