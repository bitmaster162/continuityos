/* Disposable R7B1-a custody primitives. No owner-machine or production authority. */
#include "h3_custody.h"
#include <aclapi.h>
#include <sddl.h>
#include <userenv.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>
#include <strsafe.h>

#define HOST_REPORT_LIMIT (64u * 1024u)
#define HOST_LOG_LIMIT (1024u * 1024u)
#define HOST_ACTIVE_BUDGET_MS 50000u
#define HOST_TOTAL_BUDGET_MS 60000u
#define HOST_CHILD_BUDGET_MS 10000u

typedef struct HostToken {
    BYTE user[SECURITY_MAX_SID_SIZE];
    BYTE package[SECURITY_MAX_SID_SIZE];
    DWORD integrity;
    DWORD capabilities;
    DWORD appcontainer;
    DWORD primary;
    DWORD elevated;
    DWORD debug_enabled;
    char user_sha256[65];
    char package_sha256[65];
} HostToken;

typedef struct HostFile {
    BYTE content[32];
    BYTE security[32];
    ULONGLONG bytes;
    DWORD volume;
    DWORD index_high;
    DWORD index_low;
    DWORD directory;
} HostFile;

typedef struct HostProcess {
    PROCESS_INFORMATION pi;
    wchar_t image[CUSTODY_PATH_CHARS];
    BYTE image_digest[32];
    BYTE security_digest[32];
    FILETIME creation;
    int started;
} HostProcess;

typedef struct HostState {
    ULONGLONG start;
    HANDLE job;
    HANDLE finished;
    HANDLE watchdog;
    HostToken parent;
    PSID package;
    wchar_t profile[64];
    PWSTR profile_folder;
    wchar_t root[CUSTODY_PATH_CHARS];
    wchar_t evidence[CUSTODY_PATH_CHARS];
    wchar_t launch[CUSTODY_PATH_CHARS];
    wchar_t trusted[CUSTODY_PATH_CHARS];
    wchar_t control[CUSTODY_PATH_CHARS];
    wchar_t probe[CUSTODY_PATH_CHARS];
    wchar_t pin[CUSTODY_PATH_CHARS];
    wchar_t verifier[CUSTODY_PATH_CHARS];
    wchar_t endpoint[LAB_MAX_ENDPOINT_CHARS];
    wchar_t local_appdata[CUSTODY_PATH_CHARS];
    wchar_t environment[CUSTODY_PATH_CHARS * 3u];
    wchar_t trusted_environment[CUSTODY_PATH_CHARS * 3u];
    PSECURITY_DESCRIPTOR protected_dir;
    PSECURITY_DESCRIPTOR protected_file;
    PSECURITY_DESCRIPTOR control_dir;
    HostProcess broker;
    HostProcess verifier_process;
    int profile_created;
    int root_created;
    int child_cleanup_failed;
    unsigned int reports;
    unsigned int controls;
} HostState;

static HostState state;

static const char *json_bool(int value) { return value ? "true" : "false"; }

static void emit_error(const char *reason, DWORD error)
{
    printf("{\"event\":\"custody_error\",\"reason\":\"%s\",\"win32_error\":%lu}\n", reason, error);
    fflush(stdout);
}

static DWORD remaining(DWORD requested)
{
    ULONGLONG elapsed = GetTickCount64() - state.start;
    ULONGLONG available;
    if (elapsed >= HOST_ACTIVE_BUDGET_MS) return 0;
    available = HOST_ACTIVE_BUDGET_MS - elapsed;
    return available < requested ? (DWORD)available : requested;
}

static DWORD WINAPI watchdog(void *unused)
{
    (void)unused;
    if (WaitForSingleObject(state.finished, HOST_TOTAL_BUDGET_MS) == WAIT_TIMEOUT) {
        /* The job owns only this run's children. A deadline can never become PASS. */
        if (state.job != NULL) (void)TerminateJobObject(state.job, 95);
        fputs("{\"event\":\"custody_summary\",\"status\":\"R7B1A_APPCONTAINER_CUSTODY_FAIL\","
              "\"reason\":\"HARD_DEADLINE\",\"cleanup_complete\":false,"
              "\"production_c0\":\"HOLD\",\"t11\":\"HOLD\",\"t12\":\"HOLD\","
              "\"t40\":\"HOLD\",\"l37\":\"PARKED\"}\n", stdout);
        fflush(stdout);
        ExitProcess(95);
    }
    return 0;
}

static int join_path(wchar_t *out, const wchar_t *base, const wchar_t *name)
{
    return SUCCEEDED(StringCchPrintfW(out, CUSTODY_PATH_CHARS, L"%s\\%s", base, name));
}

static int absolute_path(const wchar_t *input, wchar_t *out)
{
    DWORD length = GetFullPathNameW(input, CUSTODY_PATH_CHARS, out, NULL);
    size_t index;
    if (length < 4 || length >= CUSTODY_PATH_CHARS || out[1] != L':' || out[2] != L'\\') return 0;
    for (index = 0; index < length; ++index) {
        if (out[index] == L'"' || out[index] == L'\r' || out[index] == L'\n') return 0;
    }
    while (length > 3 && out[length - 1] == L'\\') out[--length] = L'\0';
    return 1;
}

static int path_under(const wchar_t *child, const wchar_t *parent)
{
    size_t count = wcslen(parent);
    return _wcsnicmp(child, parent, count) == 0 && child[count] == L'\\' && child[count + 1] != L'\0';
}

static int ordinary_path(const wchar_t *path, int missing_leaf)
{
    wchar_t component[CUSTODY_PATH_CHARS];
    size_t index, length = wcslen(path);
    DWORD attributes;
    if (FAILED(StringCchCopyW(component, ARRAYSIZE(component), path))) return 0;
    component[3] = L'\0';
    attributes = GetFileAttributesW(component);
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)
            || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
    if (FAILED(StringCchCopyW(component, ARRAYSIZE(component), path))) return 0;
    for (index = 3; index <= length; ++index) {
        wchar_t saved;
        if (index != length && component[index] != L'\\') continue;
        saved = component[index]; component[index] = L'\0';
        attributes = GetFileAttributesW(component);
        component[index] = saved;
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            DWORD error = GetLastError();
            return missing_leaf && index == length && error == ERROR_FILE_NOT_FOUND;
        }
        if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) return 0;
        if (index != length && !(attributes & FILE_ATTRIBUTE_DIRECTORY)) return 0;
        if (missing_leaf && index == length) return 0;
    }
    return 1;
}

static void *token_information(HANDLE token, TOKEN_INFORMATION_CLASS kind)
{
    DWORD size = 0;
    void *buffer;
    (void)GetTokenInformation(token, kind, NULL, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > HOST_REPORT_LIMIT) return NULL;
    buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (buffer != NULL && !GetTokenInformation(token, kind, buffer, size, &size)) {
        HeapFree(GetProcessHeap(), 0, buffer); buffer = NULL;
    }
    return buffer;
}

static int read_token(HANDLE process, HostToken *out)
{
    HANDLE token = NULL;
    TOKEN_USER *user = NULL;
    TOKEN_MANDATORY_LABEL *label = NULL;
    TOKEN_APPCONTAINER_INFORMATION *package = NULL;
    TOKEN_GROUPS *capabilities = NULL;
    TOKEN_PRIVILEGES *privileges = NULL;
    TOKEN_TYPE kind;
    TOKEN_ELEVATION elevation;
    DWORD size, index;
    LUID debug;
    BYTE digest[32];
    int ok = 0;
    ZeroMemory(out, sizeof(*out));
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) goto done;
    user = (TOKEN_USER *)token_information(token, TokenUser);
    label = (TOKEN_MANDATORY_LABEL *)token_information(token, TokenIntegrityLevel);
    package = (TOKEN_APPCONTAINER_INFORMATION *)token_information(token, TokenAppContainerSid);
    capabilities = (TOKEN_GROUPS *)token_information(token, TokenCapabilities);
    privileges = (TOKEN_PRIVILEGES *)token_information(token, TokenPrivileges);
    if (user == NULL || label == NULL || package == NULL || capabilities == NULL || privileges == NULL
            || !IsValidSid(user->User.Sid) || GetLengthSid(user->User.Sid) > sizeof(out->user)
            || !IsValidSid(label->Label.Sid) || *GetSidSubAuthorityCount(label->Label.Sid) == 0
            || !CopySid(sizeof(out->user), out->user, user->User.Sid)
            || !GetTokenInformation(token, TokenType, &kind, sizeof(kind), &size)
            || !GetTokenInformation(token, TokenIsAppContainer, &out->appcontainer, sizeof(DWORD), &size)
            || !GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)
            || !LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &debug)) goto done;
    out->primary = kind == TokenPrimary;
    out->elevated = elevation.TokenIsElevated;
    out->integrity = *GetSidSubAuthority(label->Label.Sid, (DWORD)*GetSidSubAuthorityCount(label->Label.Sid) - 1);
    out->capabilities = capabilities->GroupCount;
    for (index = 0; index < privileges->PrivilegeCount; ++index) {
        if (privileges->Privileges[index].Luid.LowPart == debug.LowPart
                && privileges->Privileges[index].Luid.HighPart == debug.HighPart
                && (privileges->Privileges[index].Attributes & SE_PRIVILEGE_ENABLED)) out->debug_enabled = 1;
    }
    if (!lab_sha256(out->user, GetLengthSid(out->user), digest)) goto done;
    lab_hex(digest, sizeof(digest), out->user_sha256);
    if (package->TokenAppContainer != NULL) {
        if (!IsValidSid(package->TokenAppContainer) || GetLengthSid(package->TokenAppContainer) > sizeof(out->package)
                || !CopySid(sizeof(out->package), out->package, package->TokenAppContainer)
                || !lab_sha256(out->package, GetLengthSid(out->package), digest)) goto done;
        lab_hex(digest, sizeof(digest), out->package_sha256);
    } else if (out->appcontainer) goto done;
    ok = 1;
done:
    if (user != NULL) HeapFree(GetProcessHeap(), 0, user);
    if (label != NULL) HeapFree(GetProcessHeap(), 0, label);
    if (package != NULL) HeapFree(GetProcessHeap(), 0, package);
    if (capabilities != NULL) HeapFree(GetProcessHeap(), 0, capabilities);
    if (privileges != NULL) HeapFree(GetProcessHeap(), 0, privileges);
    if (token != NULL) CloseHandle(token);
    return ok;
}

static int check_token(HANDLE process, const char *actor, const char *phase, int sandbox, int target)
{
    HostToken token;
    int user_match, package_match, valid;
    if (!read_token(process, &token)) return 0;
    user_match = EqualSid(token.user, state.parent.user);
    package_match = sandbox ? token.appcontainer && EqualSid(token.package, state.package) : token.appcontainer == 0;
    valid = token.primary && user_match && package_match
        && (sandbox ? token.capabilities == 0 && token.integrity == SECURITY_MANDATORY_LOW_RID && !token.debug_enabled
                    : token.integrity == state.parent.integrity && token.capabilities == state.parent.capabilities);
    printf("{\"event\":\"%s\",\"actor\":\"%s\",\"phase\":\"%s\",\"pid\":%lu,"
           "\"primary\":%s,\"appcontainer\":%lu,\"appcontainer_sid_match\":%s,\"capabilities\":%lu,"
           "\"integrity_rid\":%lu,\"parent_integrity_rid\":%lu,\"user_sid_match\":%s,"
           "\"user_sid_sha256\":\"%s\",\"package_sid_sha256\":\"%s\",\"elevated\":%lu,"
           "\"debug_enabled\":%lu,\"valid\":%s}\n",
           target ? "custody_target_token" : "custody_token", actor, phase, GetProcessId(process),
           json_bool(token.primary), token.appcontainer, json_bool(package_match), token.capabilities,
           token.integrity, state.parent.integrity, json_bool(user_match), token.user_sha256,
           token.package_sha256, token.elevated, token.debug_enabled, json_bool(valid));
    fflush(stdout);
    return valid;
}

static PSECURITY_DESCRIPTOR make_descriptor(int directory, int writable)
{
    LPWSTR user = NULL, package = NULL;
    wchar_t sddl[2048];
    PSECURITY_DESCRIPTOR descriptor = NULL;
    const wchar_t *inherit = directory ? L"OICI" : L"";
    if (!ConvertSidToStringSidW(state.parent.user, &user)
            || !ConvertSidToStringSidW(state.package, &package)) goto done;
    if (FAILED(StringCchPrintfW(sddl, ARRAYSIZE(sddl),
            L"O:%sD:P(A;%s;FA;;;SY)(A;%s;FA;;;%s)(A;%s;%s;;;%s)S:(ML;%s;NW;;;S-1-16-%lu)",
            user, inherit, inherit, user, inherit, writable ? L"FA" : L"GRGX", package,
            inherit, writable ? SECURITY_MANDATORY_LOW_RID : state.parent.integrity))) goto done;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, NULL)) descriptor = NULL;
done:
    if (user != NULL) LocalFree(user);
    if (package != NULL) LocalFree(package);
    return descriptor;
}

static int create_directory(const wchar_t *path, PSECURITY_DESCRIPTOR descriptor)
{
    SECURITY_ATTRIBUTES attributes;
    ZeroMemory(&attributes, sizeof(attributes));
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    return CreateDirectoryW(path, &attributes) != 0;
}

static int apply_file_descriptor(const wchar_t *path)
{
    PACL dacl = NULL, sacl = NULL;
    BOOL present, defaulted;
    if (!GetSecurityDescriptorDacl(state.protected_file, &present, &dacl, &defaulted) || !present
            || !GetSecurityDescriptorSacl(state.protected_file, &present, &sacl, &defaulted) || !present) return 0;
    return SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
        state.parent.user, NULL, dacl, sacl) == ERROR_SUCCESS;
}

static int expected_descriptor(PSECURITY_DESCRIPTOR descriptor, int directory)
{
    PACL dacl = NULL, sacl = NULL;
    PSID owner = NULL;
    BOOL present, defaulted;
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision, index, seen = 0;
    BYTE system[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system);
    BYTE expected_flags = directory ? OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE : 0;
    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, system, &system_size)
            || !GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) || !EqualSid(owner, state.parent.user)
            || !GetSecurityDescriptorControl(descriptor, &control, &revision) || !(control & SE_DACL_PROTECTED)
            || !GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present || dacl == NULL || dacl->AceCount != 3
            || !GetSecurityDescriptorSacl(descriptor, &present, &sacl, &defaulted) || !present || sacl == NULL || sacl->AceCount != 1) return 0;
    for (index = 0; index < dacl->AceCount; ++index) {
        ACCESS_ALLOWED_ACE *ace;
        PSID sid;
        DWORD marker, mask;
        if (!GetAce(dacl, index, (void **)&ace) || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE
                || ace->Header.AceFlags != expected_flags) return 0;
        sid = (PSID)&ace->SidStart;
        if (EqualSid(sid, system)) { marker = 1; mask = FILE_ALL_ACCESS; }
        else if (EqualSid(sid, state.parent.user)) { marker = 2; mask = FILE_ALL_ACCESS; }
        else if (EqualSid(sid, state.package)) { marker = 4; mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE; }
        else return 0;
        if (seen & marker) return 0;
        /* Generic ACEs may remain generic until access checking. */
        if (ace->Mask != mask && !(marker == 4 && ace->Mask == (GENERIC_READ | GENERIC_EXECUTE))) return 0;
        seen |= marker;
    }
    {
        SYSTEM_MANDATORY_LABEL_ACE *label;
        PSID sid;
        if (!GetAce(sacl, 0, (void **)&label) || label->Header.AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE
                || label->Header.AceFlags != expected_flags || label->Mask != SYSTEM_MANDATORY_LABEL_NO_WRITE_UP) return 0;
        sid = (PSID)&label->SidStart;
        if (!IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 1 || *GetSidSubAuthority(sid, 0) != state.parent.integrity) return 0;
    }
    return seen == 7;
}

static DWORD protected_working_directory(void)
{
    HANDLE directory = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    DWORD status = ERROR_INVALID_DATA;
    if (!ordinary_path(state.launch, 0)) goto done;
    directory = CreateFileW(state.launch, FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (directory == INVALID_HANDLE_VALUE) { status = GetLastError(); goto done; }
    if (!GetFileInformationByHandle(directory, &info)) { status = GetLastError(); goto done; }
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) goto done;
    status = GetSecurityInfo(directory, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
        NULL, NULL, NULL, NULL, &descriptor);
    if (status != ERROR_SUCCESS) goto done;
    status = expected_descriptor(descriptor, 1) ? ERROR_SUCCESS : ERROR_INVALID_SECURITY_DESCR;
done:
    if (descriptor != NULL) LocalFree(descriptor);
    if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
    return status;
}

static int snapshot_file(const wchar_t *path, const char *object, const char *phase, int directory, HostFile *out)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    char content_hex[65], security_hex[65];
    int ok = 0;
    ZeroMemory(out, sizeof(*out));
    file = CreateFileW(path, FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, &info)
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            || !!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != !!directory
            || (!directory && info.nNumberOfLinks != 1)
            || GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                NULL, NULL, NULL, NULL, &descriptor) != ERROR_SUCCESS
            || !expected_descriptor(descriptor, directory)
            || !lab_sha256((BYTE *)descriptor, GetSecurityDescriptorLength(descriptor), out->security)) goto done;
    out->directory = (DWORD)directory;
    out->volume = info.dwVolumeSerialNumber;
    out->index_high = info.nFileIndexHigh;
    out->index_low = info.nFileIndexLow;
    CloseHandle(file); file = INVALID_HANDLE_VALUE;
    if (!directory && !custody_hash_file(path, out->content, &out->bytes)) goto done;
    lab_hex(out->content, sizeof(out->content), content_hex);
    lab_hex(out->security, sizeof(out->security), security_hex);
    printf("{\"event\":\"custody_file\",\"phase\":\"%s\",\"object\":\"%s\",\"directory\":%s,"
           "\"sha256\":\"%s\",\"file_id\":\"%08lx:%08lx:%08lx\",\"security_sha256\":\"%s\","
           "\"bytes\":%llu,\"expected_acl\":true,\"dacl_protected\":true,\"label_rid\":%lu}\n",
           phase, object, json_bool(directory), content_hex, out->volume, out->index_high, out->index_low,
           security_hex, out->bytes, state.parent.integrity);
    fflush(stdout);
    ok = 1;
done:
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (descriptor != NULL) LocalFree(descriptor);
    return ok;
}

static int profile_environment(void)
{
    wchar_t local[CUSTODY_PATH_CHARS], profile[CUSTODY_PATH_CHARS];
    DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, ARRAYSIZE(local));
    DWORD attributes;
    if (length == 0) return 0;
    /* Forward one validated user-profile path, never the inherited environment.
     * Windows supplies the package-specific redirection when creating the AC. */
    if (length >= ARRAYSIZE(local) || state.profile_folder == NULL
            || !absolute_path(local, state.local_appdata)
            || !absolute_path(state.profile_folder, profile)
            || !ordinary_path(state.local_appdata, 0) || !ordinary_path(profile, 0)
            || !path_under(profile, state.local_appdata)) {
        SetLastError(ERROR_BAD_ENVIRONMENT); return 0;
    }
    attributes = GetFileAttributesW(state.local_appdata);
    if (attributes == INVALID_FILE_ATTRIBUTES) return 0;
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) { SetLastError(ERROR_BAD_ENVIRONMENT); return 0; }
    attributes = GetFileAttributesW(profile);
    if (attributes == INVALID_FILE_ATTRIBUTES) return 0;
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) { SetLastError(ERROR_BAD_ENVIRONMENT); return 0; }
    return 1;
}

static int make_environment(wchar_t *environment, size_t capacity, const wchar_t *temporary)
{
    wchar_t windows[CUSTODY_PATH_CHARS];
    wchar_t *next = environment;
    size_t left = capacity, used;
    DWORD length = GetWindowsDirectoryW(windows, ARRAYSIZE(windows));
    if (length == 0 || length >= ARRAYSIZE(windows)) return 0;
#define ENV_PART(key, value) do { \
    if (FAILED(StringCchPrintfW(next, left, L"%s=%s", (key), (value)))) return 0; \
    used = wcslen(next) + 1; next += used; left -= used; \
} while (0)
    ENV_PART(L"LOCALAPPDATA", state.local_appdata);
    ENV_PART(L"SystemRoot", windows);
    ENV_PART(L"TEMP", temporary);
    ENV_PART(L"TMP", temporary);
    ENV_PART(L"WINDIR", windows);
#undef ENV_PART
    if (left == 0) return 0;
    *next = L'\0';
    return 1;
}

static int command_line(wchar_t *out, size_t capacity, const wchar_t *executable, const wchar_t **arguments, size_t count)
{
    size_t index;
    if (FAILED(StringCchPrintfW(out, capacity, L"\"%s\"", executable))) return 0;
    for (index = 0; index < count; ++index) {
        size_t length = wcslen(arguments[index]);
        if (wcschr(arguments[index], L'"') != NULL || (length && arguments[index][length - 1] == L'\\')
                || FAILED(StringCchCatW(out, capacity, L" \""))
                || FAILED(StringCchCatW(out, capacity, arguments[index]))
                || FAILED(StringCchCatW(out, capacity, L"\""))) return 0;
    }
    return 1;
}

static int launch_process(HostProcess *process, const wchar_t *executable, const wchar_t **arguments,
        size_t argument_count, int sandbox, const wchar_t *stdout_name, const wchar_t *stderr_name,
        const char *actor, const char *phase)
{
    STARTUPINFOEXW startup;
    SECURITY_CAPABILITIES capabilities;
    SECURITY_ATTRIBUTES inheritable;
    HANDLE inherited[3] = {INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE};
    wchar_t command[CUSTODY_PATH_CHARS * 8u], output[CUSTODY_PATH_CHARS], error[CUSTODY_PATH_CHARS];
    SIZE_T attribute_bytes = 0;
    DWORD count = (sandbox ? 1u : 0u) + (stdout_name != NULL ? 1u : 0u);
    DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
    DWORD failure_error = ERROR_INVALID_PARAMETER;
    const char *failure = "LAUNCH_COMMAND_LINE";
    const char *error_source = "contract";
    unsigned int index;
    int ok = 0, initialized = 0;
    ZeroMemory(process, sizeof(*process));
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&capabilities, sizeof(capabilities));
    ZeroMemory(&inheritable, sizeof(inheritable));
    startup.StartupInfo.cb = sizeof(startup);
    if (!command_line(command, ARRAYSIZE(command), executable, arguments, argument_count)) goto done;
    failure = "LAUNCH_IMAGE_PATH";
    if (FAILED(StringCchCopyW(process->image, ARRAYSIZE(process->image), executable))) {
        failure_error = ERROR_INSUFFICIENT_BUFFER; goto done;
    }
    /* A live CWD locks its directory against DELETE opens. Use the separate
     * protected launch directory so the trusted_dir positive control is real. */
    if (stdout_name != NULL) {
        failure = "LAUNCH_PROTECTED_WORKDIR"; error_source = "returned_status";
        failure_error = protected_working_directory();
        if (failure_error != ERROR_SUCCESS) goto done;
    }
    if (count != 0) {
        BOOL queried;
        failure = "LAUNCH_ATTRIBUTE_SIZE"; error_source = "win32";
        queried = InitializeProcThreadAttributeList(NULL, count, 0, &attribute_bytes);
        failure_error = GetLastError();
        if (queried || attribute_bytes == 0) {
            failure_error = ERROR_INVALID_DATA; error_source = "contract"; goto done;
        }
        if (failure_error != ERROR_INSUFFICIENT_BUFFER) goto done;
        failure = "LAUNCH_ATTRIBUTE_ALLOCATION"; error_source = "allocation";
        startup.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, attribute_bytes);
        if (startup.lpAttributeList == NULL) { failure_error = ERROR_NOT_ENOUGH_MEMORY; goto done; }
        failure = "LAUNCH_ATTRIBUTE_INITIALIZE"; error_source = "win32";
        if (!InitializeProcThreadAttributeList(startup.lpAttributeList, count, 0, &attribute_bytes)) {
            failure_error = GetLastError(); goto done;
        }
        initialized = 1;
        flags |= EXTENDED_STARTUPINFO_PRESENT;
    } else startup.StartupInfo.cb = sizeof(STARTUPINFOW);
    if (sandbox) {
        capabilities.AppContainerSid = state.package;
        failure = "LAUNCH_SECURITY_CAPABILITIES"; error_source = "win32";
        if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                &capabilities, sizeof(capabilities), NULL, NULL)) {
            failure_error = GetLastError(); goto done;
        }
    }
    if (stdout_name != NULL) {
        failure = "LAUNCH_LOG_PATHS"; error_source = "contract"; failure_error = ERROR_INSUFFICIENT_BUFFER;
        if (!join_path(output, state.evidence, stdout_name) || !join_path(error, state.evidence, stderr_name)) goto done;
        inheritable.nLength = sizeof(inheritable); inheritable.bInheritHandle = TRUE;
        failure = "LAUNCH_STDIN_OPEN"; error_source = "win32";
        inherited[0] = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &inheritable, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (inherited[0] == INVALID_HANDLE_VALUE) { failure_error = GetLastError(); goto done; }
        failure = "LAUNCH_STDOUT_OPEN";
        inherited[1] = CreateFileW(output, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inheritable, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (inherited[1] == INVALID_HANDLE_VALUE) { failure_error = GetLastError(); goto done; }
        failure = "LAUNCH_STDERR_OPEN";
        inherited[2] = CreateFileW(error, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inheritable, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (inherited[2] == INVALID_HANDLE_VALUE) { failure_error = GetLastError(); goto done; }
        failure = "LAUNCH_HANDLE_LIST";
        if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                inherited, sizeof(inherited), NULL, NULL)) {
            failure_error = GetLastError(); goto done;
        }
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inherited[0]; startup.StartupInfo.hStdOutput = inherited[1]; startup.StartupInfo.hStdError = inherited[2];
    }
    failure = "LAUNCH_CREATE_PROCESS"; error_source = "win32";
    if (!CreateProcessW(executable, command, NULL, NULL, stdout_name != NULL, flags,
            stdout_name != NULL ? state.trusted_environment : state.environment,
            stdout_name != NULL ? state.launch : state.control, &startup.StartupInfo, &process->pi)) {
        failure_error = GetLastError(); goto done;
    }
    process->started = 1;
    failure = "LAUNCH_ASSIGN_JOB";
    if (!AssignProcessToJobObject(state.job, process->pi.hProcess)) {
        failure_error = GetLastError(); goto done;
    }
    ok = 1;
done:
    if (!ok) {
        /* Capture was immediate at the failing API, before any cleanup call.
         * Fixed context labels contain no paths or inherited environment. */
        printf("{\"event\":\"custody_error\",\"reason\":\"%s\",\"win32_error\":%lu,"
               "\"error_source\":\"%s\",\"sandbox\":%s,\"actor\":\"%s\",\"phase\":\"%s\","
               "\"pid\":%lu,\"process_created\":%s}\n", failure, failure_error, error_source,
               json_bool(sandbox), actor, phase, process->pi.dwProcessId, json_bool(process->started));
        fflush(stdout);
    }
    if (!ok && process->started) {
        (void)TerminateProcess(process->pi.hProcess, 94);
        if (WaitForSingleObject(process->pi.hProcess, 2000) != WAIT_OBJECT_0) state.child_cleanup_failed = 1;
        CloseHandle(process->pi.hThread); CloseHandle(process->pi.hProcess);
        ZeroMemory(process, sizeof(*process));
    }
    for (index = 0; index < ARRAYSIZE(inherited); ++index) if (inherited[index] != INVALID_HANDLE_VALUE) CloseHandle(inherited[index]);
    if (initialized) DeleteProcThreadAttributeList(startup.lpAttributeList);
    if (startup.lpAttributeList != NULL) HeapFree(GetProcessHeap(), 0, startup.lpAttributeList);
    if (!ok) SetLastError(failure_error);
    return ok;
}

static int process_alive(const HostProcess *process)
{
    return process->started && WaitForSingleObject(process->pi.hProcess, 0) == WAIT_TIMEOUT;
}

static int observe_process(HostProcess *process, const char *object, const char *phase, int establish)
{
    wchar_t image[CUSTODY_PATH_CHARS];
    DWORD chars = ARRAYSIZE(image);
    FILETIME creation, exit_time, kernel, user;
    BYTE digest[32], security[32];
    ULONGLONG bytes;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    char digest_hex[65], security_hex[65];
    int alive = process_alive(process), valid = 0;
    if (!alive || !QueryFullProcessImageNameW(process->pi.hProcess, 0, image, &chars)
            || _wcsicmp(image, process->image) != 0
            || !GetProcessTimes(process->pi.hProcess, &creation, &exit_time, &kernel, &user)
            || !custody_hash_file(image, digest, &bytes)
            || GetSecurityInfo(process->pi.hProcess, SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                NULL, NULL, NULL, NULL, &descriptor) != ERROR_SUCCESS
            || !lab_sha256((BYTE *)descriptor, GetSecurityDescriptorLength(descriptor), security)) goto done;
    if (establish) {
        process->creation = creation;
        memcpy(process->image_digest, digest, sizeof(digest));
        memcpy(process->security_digest, security, sizeof(security));
        valid = 1;
    } else valid = CompareFileTime(&creation, &process->creation) == 0
        && memcmp(process->image_digest, digest, sizeof(digest)) == 0
        && memcmp(process->security_digest, security, sizeof(security)) == 0;
    lab_hex(digest, sizeof(digest), digest_hex); lab_hex(security, sizeof(security), security_hex);
    printf("{\"event\":\"custody_process\",\"phase\":\"%s\",\"object\":\"%s\",\"pid\":%lu,"
           "\"image_sha256\":\"%s\",\"creation_time\":\"%08lx:%08lx\",\"security_sha256\":\"%s\","
           "\"alive\":%s,\"identity_match\":%s,\"suspended\":%s}\n",
           phase, object, process->pi.dwProcessId, digest_hex, creation.dwHighDateTime, creation.dwLowDateTime,
           security_hex, json_bool(alive), json_bool(valid), json_bool(strcmp(object, "verifier") == 0));
    fflush(stdout);
done:
    if (descriptor != NULL) LocalFree(descriptor);
    return valid;
}

static BYTE *read_bounded(const wchar_t *path, DWORD limit, DWORD *length)
{
    HANDLE file;
    BY_HANDLE_FILE_INFORMATION info;
    LARGE_INTEGER size;
    DWORD copied;
    BYTE *buffer = NULL;
    *length = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return NULL;
    if (!GetFileInformationByHandle(file, &info) || info.nNumberOfLinks != 1
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            || !GetFileSizeEx(file, &size) || size.QuadPart < 0 || size.QuadPart > limit) goto done;
    buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)size.QuadPart + 1);
    if (buffer == NULL || !ReadFile(file, buffer, (DWORD)size.QuadPart, &copied, NULL) || copied != size.QuadPart) {
        if (buffer != NULL) HeapFree(GetProcessHeap(), 0, buffer); buffer = NULL; goto done;
    }
    *length = copied;
done:
    CloseHandle(file);
    return buffer;
}

static int save_report(const wchar_t *source, const wchar_t *name, const char *actor, const char *phase, DWORD pid)
{
    wchar_t destination[CUSTODY_PATH_CHARS];
    BYTE *buffer = NULL, digest[32];
    DWORD length = 0, written;
    HANDLE file = INVALID_HANDLE_VALUE;
    char hex[65], expected_actor[64], expected_phase[64], expected_rights[64];
    char *summary;
    int ok = 0, valid = 0;
    buffer = read_bounded(source, HOST_REPORT_LIMIT, &length);
    if (buffer == NULL || length == 0) goto done;
    summary = strstr((char *)buffer, "\"event\":\"probe_summary\"");
    if (FAILED(StringCchPrintfA(expected_actor, ARRAYSIZE(expected_actor), "\"actor\":\"%s\"", actor))
            || FAILED(StringCchPrintfA(expected_phase, ARRAYSIZE(expected_phase), "\"phase\":\"%s\"", phase))
            || FAILED(StringCchPrintfA(expected_rights, ARRAYSIZE(expected_rights), "\"rights_passed\":%u",
                strcmp(phase, "files") == 0 ? CUSTODY_FILE_RIGHTS : CUSTODY_PROCESS_RIGHTS))
            || !lab_sha256(buffer, length, digest) || !join_path(destination, state.evidence, name)) goto done;
    valid = memchr(buffer, 0, length) == NULL && summary != NULL
        && strstr(summary, "\"status\":\"PASS\"") != NULL
        && strstr(summary, expected_actor) != NULL && strstr(summary, expected_phase) != NULL
        && strstr(summary, expected_rights) != NULL;
    file = CreateFileW(destination, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, buffer, length, &written, NULL)
            || written != length || !FlushFileBuffers(file)) goto done;
    lab_hex(digest, sizeof(digest), hex);
    printf("{\"event\":\"custody_report\",\"actor\":\"%s\",\"phase\":\"%s\",\"pid\":%lu,"
           "\"source_report\":\"%s-%s.ndjson\",\"bytes\":%lu,\"sha256\":\"%s\",\"copied\":true,\"valid\":%s}\n",
           actor, phase, pid, actor, phase, length, hex, json_bool(valid));
    fflush(stdout);
    ++state.reports; ok = valid;
done:
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (buffer != NULL) HeapFree(GetProcessHeap(), 0, buffer);
    return ok;
}

static int verify_control(const char *actor, const char *phase, DWORD pid)
{
    wchar_t name[128], path[CUSTODY_PATH_CHARS];
    BYTE *buffer, digest[32];
    DWORD length;
    char hex[65];
    int ok;
    if (FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"%S-%S.bin", actor, phase))
            || !join_path(path, state.control, name)) return 0;
    buffer = read_bounded(path, CUSTODY_CONTROL_BYTES, &length);
    if (buffer == NULL) return 0;
    ok = length == CUSTODY_CONTROL_BYTES && memcmp(buffer, custody_control, CUSTODY_CONTROL_BYTES) == 0
        && lab_sha256(buffer, length, digest);
    HeapFree(GetProcessHeap(), 0, buffer);
    if (!ok) return 0;
    lab_hex(digest, sizeof(digest), hex);
    printf("{\"event\":\"custody_control\",\"actor\":\"%s\",\"phase\":\"%s\",\"pid\":%lu,"
           "\"source_report\":\"%s-%s.ndjson\",\"bytes\":%u,\"sha256\":\"%s\",\"match\":true}\n",
           actor, phase, pid, actor, phase, CUSTODY_CONTROL_BYTES, hex);
    fflush(stdout);
    ++state.controls;
    return 1;
}

static int run_probe(int sandbox, int files)
{
    HostProcess process;
    const wchar_t *arguments[8];
    const wchar_t *actor_w = sandbox ? L"appcontainer" : L"ordinary";
    const char *actor = sandbox ? "appcontainer" : "ordinary";
    const char *phase = files ? "files" : "processes";
    wchar_t name[128], report[CUSTODY_PATH_CHARS], broker_pid[32], verifier_pid[32];
    DWORD wait, code = 99, pid = 0;
    int ok = 0, ran = 0, report_attempted = 0, report_valid, control_valid;
    size_t count;
    ZeroMemory(&process, sizeof(process));
    if (remaining(1) == 0 || FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"%s-%S.ndjson", actor_w, phase))
            || !join_path(report, state.control, name)) goto done;
    arguments[0] = files ? L"--files" : L"--processes"; arguments[1] = actor_w;
    if (files) {
        arguments[2] = state.pin; arguments[3] = state.verifier; arguments[4] = state.trusted;
        arguments[5] = state.root; arguments[6] = state.control; arguments[7] = report;
        count = 8;
    } else {
        if (FAILED(StringCchPrintfW(broker_pid, ARRAYSIZE(broker_pid), L"%lu", state.broker.pi.dwProcessId))
                || FAILED(StringCchPrintfW(verifier_pid, ARRAYSIZE(verifier_pid), L"%lu", state.verifier_process.pi.dwProcessId))) goto done;
        arguments[2] = broker_pid; arguments[3] = verifier_pid; arguments[4] = state.control; arguments[5] = report;
        count = 6;
    }
    if (!launch_process(&process, state.probe, arguments, count, sandbox, NULL, NULL, actor, phase)) goto done;
    pid = process.pi.dwProcessId;
    if (!check_token(process.pi.hProcess, actor, phase, sandbox, 0) || ResumeThread(process.pi.hThread) == (DWORD)-1) goto done;
    ran = 1;
    wait = WaitForSingleObject(process.pi.hProcess, remaining(HOST_CHILD_BUDGET_MS));
    if (wait != WAIT_OBJECT_0 || !GetExitCodeProcess(process.pi.hProcess, &code)) goto done;
    /* Copy before launching the next actor; no sandbox child remains alive. */
    report_attempted = 1;
    report_valid = save_report(report, name, actor, phase, pid);
    control_valid = verify_control(actor, phase, pid);
    if (code != 0 || !report_valid || !control_valid) goto done;
    ok = 1;
done:
    if (process.started) {
        if (WaitForSingleObject(process.pi.hProcess, 0) != WAIT_OBJECT_0) {
            (void)TerminateProcess(process.pi.hProcess, 94);
            if (WaitForSingleObject(process.pi.hProcess, 2000) != WAIT_OBJECT_0) {
                state.child_cleanup_failed = 1; ok = 0;
            }
        }
        if (ran && !report_attempted && WaitForSingleObject(process.pi.hProcess, 0) == WAIT_OBJECT_0) {
            (void)save_report(report, name, actor, phase, pid);
        }
        CloseHandle(process.pi.hThread); CloseHandle(process.pi.hProcess);
    }
    printf("{\"event\":\"custody_probe_exit\",\"actor\":\"%s\",\"phase\":\"%s\",\"pid\":%lu,\"exit_code\":%lu,\"valid\":%s}\n",
        actor, phase, pid, code, json_bool(ok));
    fflush(stdout);
    return ok;
}

static int wait_broker_ready(void)
{
    wchar_t path[CUSTODY_PATH_CHARS];
    ULONGLONG end = GetTickCount64() + remaining(5000);
    if (!join_path(path, state.evidence, L"broker.stdout.log")) return 0;
    while (GetTickCount64() < end && process_alive(&state.broker)) {
        DWORD length;
        BYTE *data = read_bounded(path, HOST_LOG_LIMIT, &length);
        if (data != NULL) {
            int ready = memchr(data, 0, length) == NULL && strstr((char *)data, "\"event\":\"ready\"") != NULL;
            HeapFree(GetProcessHeap(), 0, data);
            if (ready) return 1;
        }
        Sleep(10);
    }
    return 0;
}

static int valid_pin(void)
{
    BYTE *data;
    DWORD length;
    BCRYPT_ECCKEY_BLOB header;
    int valid;
    data = read_bounded(state.pin, LAB_PUBLIC_BYTES, &length);
    if (data == NULL) return 0;
    valid = length == LAB_PUBLIC_BYTES;
    if (valid) {
        memcpy(&header, data, sizeof(header));
        valid = header.dwMagic == BCRYPT_ECDSA_PUBLIC_P256_MAGIC && header.cbKey == 32;
    }
    HeapFree(GetProcessHeap(), 0, data);
    return valid;
}

static int verify_b0_logs(void)
{
    const wchar_t *names[] = {L"broker.stdout.log", L"broker.stderr.log", L"verifier.stdout.log", L"verifier.stderr.log"};
    unsigned int index;
    for (index = 0; index < ARRAYSIZE(names); ++index) {
        wchar_t path[CUSTODY_PATH_CHARS];
        BYTE *data;
        DWORD length;
        int valid = 1;
        if (!join_path(path, state.evidence, names[index])) return 0;
        data = read_bounded(path, HOST_LOG_LIMIT, &length);
        if (data == NULL || memchr(data, 0, length) != NULL) { if (data != NULL) HeapFree(GetProcessHeap(), 0, data); return 0; }
        if (index == 0) valid = strstr((char *)data, "\"event\":\"application\",\"bytes\":32") != NULL;
        if (index == 2) valid = strstr((char *)data, "\"proof_verified\":true") != NULL
            && strstr((char *)data, "\"application_bytes_acknowledged\":32") != NULL;
        if (index == 1 || index == 3) valid = length == 0;
        HeapFree(GetProcessHeap(), 0, data);
        if (!valid) return 0;
    }
    return 1;
}

static int remove_owned_tree(const wchar_t *path, unsigned int depth, unsigned int *entries)
{
    WIN32_FIND_DATAW entry;
    wchar_t pattern[CUSTODY_PATH_CHARS], child[CUSTODY_PATH_CHARS];
    HANDLE search;
    DWORD attributes = GetFileAttributesW(path), error;
    int ok = 1;
    if (attributes == INVALID_FILE_ATTRIBUTES) return GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND;
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
    if (depth > 8 || !join_path(pattern, path, L"*")) return 0;
    search = FindFirstFileW(pattern, &entry);
    if (search == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND && RemoveDirectoryW(path);
    do {
        if (wcscmp(entry.cFileName, L".") == 0 || wcscmp(entry.cFileName, L"..") == 0) continue;
        if (++*entries > 128 || !join_path(child, path, entry.cFileName)) { ok = 0; break; }
        if (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ok = RemoveDirectoryW(child) != 0;
            else ok = remove_owned_tree(child, depth + 1, entries);
        } else ok = DeleteFileW(child) != 0;
        if (!ok) break;
    } while (FindNextFileW(search, &entry));
    error = GetLastError();
    FindClose(search);
    return ok && error == ERROR_NO_MORE_FILES && RemoveDirectoryW(path);
}

static int cleanup(void)
{
    HostProcess *processes[] = {&state.verifier_process, &state.broker};
    unsigned int index, entries = 0;
    int children_stopped = !state.child_cleanup_failed, profile_deleted = 0, profile_absent = 0, fixture_removed = !state.root_created;
    HRESULT profile_status = S_OK;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
    if (state.job != NULL) {
        if (!TerminateJobObject(state.job, 0)) children_stopped = 0;
        for (index = 0; index < ARRAYSIZE(processes); ++index) {
            HostProcess *process = processes[index];
            if (process->started) {
                if (WaitForSingleObject(process->pi.hProcess, 2000) != WAIT_OBJECT_0) children_stopped = 0;
                CloseHandle(process->pi.hThread); CloseHandle(process->pi.hProcess);
                process->started = 0;
            }
        }
        if (!QueryInformationJobObject(state.job, JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), NULL)
                || accounting.ActiveProcesses != 0) children_stopped = 0;
    }
    if (state.profile_created && children_stopped) {
        profile_status = DeleteAppContainerProfile(state.profile);
        profile_deleted = SUCCEEDED(profile_status);
        if (profile_deleted && state.profile_folder != NULL) {
            DWORD attributes = GetFileAttributesW(state.profile_folder);
            DWORD error = GetLastError();
            profile_absent = attributes == INVALID_FILE_ATTRIBUTES && (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND);
        }
    }
    if (state.root_created && children_stopped) fixture_removed = remove_owned_tree(state.root, 0, &entries);
    printf("{\"event\":\"custody_cleanup\",\"children_stopped\":%s,\"profile_created\":%s,"
           "\"profile_deleted\":%s,\"profile_folder_absent\":%s,\"profile_hresult\":%lu,\"fixture_cleanup\":%s}\n",
        json_bool(children_stopped), json_bool(state.profile_created), json_bool(profile_deleted),
        json_bool(profile_absent), (DWORD)profile_status, json_bool(fixture_removed));
    fflush(stdout);
    if (state.protected_dir != NULL) LocalFree(state.protected_dir);
    if (state.protected_file != NULL) LocalFree(state.protected_file);
    if (state.control_dir != NULL) LocalFree(state.control_dir);
    if (state.profile_folder != NULL) CoTaskMemFree(state.profile_folder);
    if (state.package != NULL) FreeSid(state.package);
    return children_stopped && fixture_removed && (!state.profile_created || (profile_deleted && profile_absent));
}

static int run_lab(int argc, wchar_t **argv)
{
    wchar_t runner_temp[CUSTODY_PATH_CHARS], runner_canonical[CUSTODY_PATH_CHARS];
    wchar_t server[CUSTODY_PATH_CHARS], client[CUSTODY_PATH_CHARS], executable[CUSTODY_PATH_CHARS];
    LPWSTR package_text = NULL;
    BYTE random[16], source_client_hash[32], copy_hash[32];
    char random_hex[33];
    ULONGLONG bytes;
    HostFile before[4], after[4];
    const wchar_t *paths[4];
    const char *objects[] = {"pin", "verifier", "trusted_dir", "fixture_root"};
    const wchar_t *arguments[4];
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    DWORD length, verifier_code = 99;
    unsigned int index;
    int ok = 0, files_stable = 0, processes_stable = 0, cleanup_complete;
    const char *failure = "ARGUMENTS_OR_PATHS";
    HRESULT result;
    ZeroMemory(&state, sizeof(state));
    state.start = GetTickCount64();
    state.finished = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (state.finished == NULL) return 1;
    state.watchdog = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (state.watchdog == NULL) { CloseHandle(state.finished); return 1; }
    if (argc != 6 || !absolute_path(argv[2], state.root) || !absolute_path(argv[3], state.evidence)
            || !absolute_path(argv[4], server) || !absolute_path(argv[5], client)
            || !ordinary_path(state.root, 1) || !ordinary_path(state.evidence, 0)
            || !ordinary_path(server, 0) || !ordinary_path(client, 0)
            || !(GetFileAttributesW(state.evidence) & FILE_ATTRIBUTE_DIRECTORY)
            || path_under(state.evidence, state.root) || path_under(state.root, state.evidence)) goto done;
    length = GetEnvironmentVariableW(L"RUNNER_TEMP", runner_temp, ARRAYSIZE(runner_temp));
    if (length == 0 || length >= ARRAYSIZE(runner_temp) || !absolute_path(runner_temp, runner_canonical)
            || !path_under(state.root, runner_canonical) || !path_under(state.evidence, runner_canonical)) goto done;
    failure = "HOST_IDENTITY";
    if (!read_token(GetCurrentProcess(), &state.parent) || !state.parent.primary || state.parent.appcontainer
            || state.parent.integrity < SECURITY_MANDATORY_MEDIUM_RID) goto done;
    printf("{\"event\":\"custody_host_token\",\"pid\":%lu,\"integrity_rid\":%lu,\"appcontainer\":%lu,"
           "\"capabilities\":%lu,\"user_sid_sha256\":\"%s\",\"elevated\":%lu,\"debug_enabled\":%lu}\n",
           GetCurrentProcessId(), state.parent.integrity, state.parent.appcontainer, state.parent.capabilities,
           state.parent.user_sha256, state.parent.elevated, state.parent.debug_enabled);
    fflush(stdout);
    failure = "PROFILE_CREATION";
    if (!lab_random(random, sizeof(random))) goto done;
    lab_hex(random, sizeof(random), random_hex);
    if (FAILED(StringCchPrintfW(state.profile, ARRAYSIZE(state.profile), L"H3Custody.%S", random_hex))
            || FAILED(StringCchPrintfW(state.endpoint, ARRAYSIZE(state.endpoint), L"cos_h3_lab_custody_%S", random_hex))
            || !lab_endpoint_valid(state.endpoint)) goto done;
    result = CreateAppContainerProfile(state.profile, L"H3 disposable custody lab", L"Synthetic CI fixtures only", NULL, 0, &state.package);
    if (result != S_OK) { SetLastError((DWORD)result); goto done; }
    state.profile_created = 1;
    printf("{\"event\":\"custody_profile\",\"profile_name\":\"H3Custody.%s\",\"created\":true,\"capabilities\":0}\n", random_hex);
    fflush(stdout);
    if (!ConvertSidToStringSidW(state.package, &package_text)
            || FAILED(GetAppContainerFolderPath(package_text, &state.profile_folder))) goto done;
    LocalFree(package_text); package_text = NULL;
    failure = "PROFILE_LOCALAPPDATA_CONTRACT";
    if (!profile_environment()) goto done;
    failure = "FIXTURE_CREATION";
    state.protected_dir = make_descriptor(1, 0);
    state.protected_file = make_descriptor(0, 0);
    state.control_dir = make_descriptor(1, 1);
    if (state.protected_dir == NULL || state.protected_file == NULL || state.control_dir == NULL
            || !join_path(state.launch, state.root, L"launch") || !join_path(state.trusted, state.root, L"trusted")
            || !join_path(state.control, state.root, L"control") || !join_path(state.probe, state.launch, L"h3_custody_probe.exe")
            || !join_path(state.pin, state.trusted, L"broker-public.bin") || !join_path(state.verifier, state.trusted, L"h3_trusted_verifier.exe")) goto done;
    if (!create_directory(state.root, state.protected_dir)) goto done;
    state.root_created = 1;
    if (!create_directory(state.launch, state.protected_dir) || !create_directory(state.trusted, state.protected_dir)
            || !create_directory(state.control, state.control_dir)) goto done;
    length = GetModuleFileNameW(NULL, executable, ARRAYSIZE(executable));
    if (length == 0 || length >= ARRAYSIZE(executable) || !ordinary_path(executable, 0)
            || !custody_hash_file(client, source_client_hash, &bytes)
            || !CopyFileW(executable, state.probe, TRUE) || !apply_file_descriptor(state.probe)
            || !CopyFileW(client, state.verifier, TRUE) || !apply_file_descriptor(state.verifier)
            || !custody_hash_file(state.verifier, copy_hash, &bytes) || memcmp(copy_hash, source_client_hash, 32) != 0
            || !make_environment(state.environment, ARRAYSIZE(state.environment), state.control)
            || !make_environment(state.trusted_environment, ARRAYSIZE(state.trusted_environment), state.launch)) goto done;
    failure = "JOB_CREATION";
    state.job = CreateJobObjectW(NULL, NULL);
    ZeroMemory(&limits, sizeof(limits));
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (state.job == NULL || !SetInformationJobObject(state.job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) goto done;
    failure = "BROKER_LAUNCH";
    arguments[0] = L"--lab"; arguments[1] = state.endpoint; arguments[2] = state.pin; arguments[3] = L"good";
    if (!launch_process(&state.broker, server, arguments, 4, 0, L"broker.stdout.log", L"broker.stderr.log", "broker", "processes")
            || !check_token(state.broker.pi.hProcess, "broker", "processes", 0, 1)
            || ResumeThread(state.broker.pi.hThread) == (DWORD)-1 || !wait_broker_ready()
            || !valid_pin() || !apply_file_descriptor(state.pin)) goto done;
    paths[0] = state.pin; paths[1] = state.verifier; paths[2] = state.trusted; paths[3] = state.root;
    failure = "INITIAL_FILE_EVIDENCE";
    for (index = 0; index < ARRAYSIZE(paths); ++index) {
        if (!snapshot_file(paths[index], objects[index], "before", index >= 2, &before[index])) goto done;
    }
    failure = "FILE_PROBES";
    if (!run_probe(0, 1) || !run_probe(1, 1)) goto done;
    failure = "VERIFIER_LAUNCH";
    arguments[3] = L"verify";
    if (!launch_process(&state.verifier_process, state.verifier, arguments, 4, 0, L"verifier.stdout.log", L"verifier.stderr.log", "verifier", "processes")
            || !check_token(state.verifier_process.pi.hProcess, "verifier", "processes", 0, 1)
            || !observe_process(&state.broker, "broker", "before", 1)
            || !observe_process(&state.verifier_process, "verifier", "before", 1)) goto done;
    failure = "PROCESS_PROBES";
    if (!run_probe(0, 0) || !run_probe(1, 0)
            || !observe_process(&state.broker, "broker", "after", 0)
            || !observe_process(&state.verifier_process, "verifier", "after", 0)) goto done;
    processes_stable = 1;
    failure = "FINAL_FILE_EVIDENCE";
    for (index = 0; index < ARRAYSIZE(paths); ++index) {
        if (!snapshot_file(paths[index], objects[index], "after", index >= 2, &after[index])
                || memcmp(&before[index], &after[index], sizeof(HostFile)) != 0) goto done;
    }
    files_stable = 1;
    failure = "B0_VERIFIER";
    if (ResumeThread(state.verifier_process.pi.hThread) == (DWORD)-1
            || WaitForSingleObject(state.verifier_process.pi.hProcess, remaining(HOST_CHILD_BUDGET_MS)) != WAIT_OBJECT_0
            || !GetExitCodeProcess(state.verifier_process.pi.hProcess, &verifier_code) || verifier_code != 0
            || !process_alive(&state.broker) || !verify_b0_logs()) goto done;
    ok = state.reports == 4 && state.controls == 4;
done:
    if (!ok) emit_error(failure, GetLastError());
    if (package_text != NULL) LocalFree(package_text);
    cleanup_complete = cleanup();
    ok = ok && cleanup_complete && GetTickCount64() - state.start < HOST_TOTAL_BUDGET_MS;
    printf("{\"event\":\"custody_summary\",\"status\":\"%s\",\"child_reports\":%u,\"controls_verified\":%u,"
           "\"files_stable\":%s,\"processes_stable\":%s,\"b0_verifier_exit\":%lu,\"cleanup_complete\":%s,"
           "\"elapsed_ms\":%llu,\"production_c0\":\"HOLD\",\"t11\":\"HOLD\",\"t12\":\"HOLD\",\"t40\":\"HOLD\",\"l37\":\"PARKED\"}\n",
           ok ? "R7B1A_APPCONTAINER_CUSTODY_PASS" : "R7B1A_APPCONTAINER_CUSTODY_FAIL", state.reports, state.controls,
           json_bool(files_stable), json_bool(processes_stable), verifier_code, json_bool(cleanup_complete), GetTickCount64() - state.start);
    fflush(stdout);
    SetEvent(state.finished);
    (void)WaitForSingleObject(state.watchdog, 1000);
    CloseHandle(state.watchdog); CloseHandle(state.finished);
    if (state.job != NULL) CloseHandle(state.job);
    return ok ? 0 : 1;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc >= 2 && wcscmp(argv[1], L"--files") == 0) return custody_probe_files(argc, argv);
    if (argc >= 2 && wcscmp(argv[1], L"--processes") == 0) return custody_probe_processes(argc, argv);
    if (argc >= 2 && wcscmp(argv[1], L"--lab") == 0) return run_lab(argc, argv);
    return 30;
}
