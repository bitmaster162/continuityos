/* Disposable, owned virtual-service profile lifecycle comparison. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <lm.h>
#include <sddl.h>
#include <strsafe.h>
#include <userenv.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "userenv.lib")

#define PATH_CAP 512u
#define NAME_CAP 64u
#define ACTIVE_MS 120000u
#define CLEANUP_MS 25000u
#define SERVICE_MS 90000u
#define LEDGER_MAGIC 0x48335049u
#define LEDGER_VERSION 1u
#define IMAGE_LIMIT (64ULL * 1024ULL * 1024ULL)
#define READ_EXECUTE (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)

typedef struct Ledger {
    DWORD magic, version, bytes;
    char nonce[33], source[41];
    wchar_t root[PATH_CAP], service[NAME_CAP], user[21];
    BYTE controller_sid[SECURITY_MAX_SID_SIZE];
    BYTE service_sid[SECURITY_MAX_SID_SIZE], user_sid[SECURITY_MAX_SID_SIZE];
    BYTE image_sha256[32];
    DWORD image_volume, image_index_high, image_index_low;
    DWORD primary_pid;
    FILETIME primary_creation;
    DWORD names_absent, account_created, user_sid_known, service_created, service_sid_known;
    DWORD service_profile_absent_before, user_profile_absent_before;
    DWORD configuration_valid, start_attempted, identity_bound, profile_created;
    DWORD service_pid;
    FILETIME service_creation;
    LUID authentication_id;
} Ledger;

typedef struct JournalSlot {
    ULONGLONG generation;
    Ledger data;
    BYTE checksum[32];
} JournalSlot;

typedef struct Journal {
    JournalSlot slots[2];
} Journal;

typedef struct ProfileState {
    int hku, list, valid;
    DWORD hku_error, list_error, hku_close, list_close;
} ProfileState;

typedef struct Run {
    Ledger ledger;
    wchar_t image[PATH_CAP], ledger_path[PATH_CAP], account[96], command[1200], comment[160], display[160];
    const char *phase, *failure_stage;
    DWORD failure_error;
    int recovery, ledger_ready, handles_ok, setup_valid;
    int ownership_valid, primary_exit_confirmed, process_identity_valid;
    SC_HANDLE manager, service;
    HANDLE process;
    ULONGLONG active_deadline, cleanup_deadline;
    int exit_confirmed, service_absent, account_absent, dormant_absent;
    int delete_succeeded, after_hku_absent, after_list_absent, delete_attempted;
    DWORD delete_attempts, delete_error, delete_first_error;
    ULONGLONG delete_elapsed;
    ULONGLONG cleanup_elapsed;
} Run;

static Run run;
static SERVICE_STATUS_HANDLE status_handle;
static SERVICE_STATUS service_status;
static HANDLE service_stop;
static DWORD service_result;
static SRWLOCK service_lock = SRWLOCK_INIT;

static const char *truth(int value) { return value ? "true" : "false"; }

static void emit(const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    (void)vprintf(format, arguments);
    va_end(arguments);
    (void)fflush(stdout);
}

static void fail(const char *stage, DWORD error)
{
    if (run.failure_stage == NULL) {
        run.failure_stage = stage;
        run.failure_error = error ? error : ERROR_INVALID_DATA;
    }
    emit("{\"event\":\"profile_isolation_error\",\"phase\":\"%s\",\"stage\":\"%s\",\"win32_error\":%lu}\n",
        run.phase, stage, error);
}

static int close_kernel(HANDLE *handle, const char *kind)
{
    DWORD error = ERROR_SUCCESS;
    if (*handle == NULL || *handle == INVALID_HANDLE_VALUE) return 1;
    if (!CloseHandle(*handle)) error = GetLastError();
    else *handle = NULL;
    if (error != ERROR_SUCCESS) run.handles_ok = 0;
    emit("{\"event\":\"profile_isolation_handle_release\",\"phase\":\"%s\",\"kind\":\"%s\",\"win32_error\":%lu}\n",
        run.phase, kind, error);
    return error == ERROR_SUCCESS;
}

static int close_service(SC_HANDLE *handle, const char *kind)
{
    DWORD error = ERROR_SUCCESS;
    if (*handle == NULL) return 1;
    if (!CloseServiceHandle(*handle)) error = GetLastError();
    else *handle = NULL;
    if (error != ERROR_SUCCESS) run.handles_ok = 0;
    emit("{\"event\":\"profile_isolation_handle_release\",\"phase\":\"%s\",\"kind\":\"%s\",\"win32_error\":%lu}\n",
        run.phase, kind, error);
    return error == ERROR_SUCCESS;
}

static int lower_hex(const char *value, size_t count)
{
    size_t index;
    if (strlen(value) != count) return 0;
    for (index = 0; index < count; ++index)
        if (!((value[index] >= '0' && value[index] <= '9') || (value[index] >= 'a' && value[index] <= 'f'))) return 0;
    return 1;
}

static int ascii_argument(const wchar_t *value, char *out, size_t count)
{
    size_t index;
    if (wcslen(value) != count) return 0;
    for (index = 0; index < count; ++index) {
        if (value[index] > 127) return 0;
        out[index] = (char)value[index];
    }
    out[count] = '\0';
    return lower_hex(out, count);
}

static void hex_digest(const BYTE digest[32], char text[65])
{
    const char *digits = "0123456789abcdef";
    DWORD index;
    for (index = 0; index < 32; ++index) {
        text[index * 2] = digits[digest[index] >> 4];
        text[index * 2 + 1] = digits[digest[index] & 15];
    }
    text[64] = '\0';
}

static int hash_memory(const void *memory, ULONG bytes, BYTE digest[32])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    int valid = 0;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0
            || BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0) < 0
            || BCryptHashData(hash, (PUCHAR)memory, bytes, 0) < 0
            || BCryptFinishHash(hash, digest, 32, 0) < 0) goto done;
    valid = 1;
done:
    if (hash != NULL && BCryptDestroyHash(hash) < 0) valid = 0;
    if (algorithm != NULL && BCryptCloseAlgorithmProvider(algorithm, 0) < 0) valid = 0;
    return valid;
}

static int ordinary_path(const wchar_t *path, int directory)
{
    wchar_t current[PATH_CAP];
    DWORD attributes, count = 0;
    wchar_t *slash;
    if (FAILED(StringCchCopyW(current, PATH_CAP, path))) return 0;
    attributes = GetFileAttributesW(current);
    if (attributes == INVALID_FILE_ATTRIBUTES || !!(attributes & FILE_ATTRIBUTE_DIRECTORY) != !!directory) return 0;
    for (;;) {
        attributes = GetFileAttributesW(current);
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
        slash = wcsrchr(current, L'\\');
        if (slash == NULL || slash <= current + 2) break;
        *slash = L'\0';
        if (++count > 32) return 0;
    }
    return 1;
}

static int hash_image(const wchar_t *path, BYTE digest[32], BY_HANDLE_FILE_INFORMATION *identity)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    HANDLE file = INVALID_HANDLE_VALUE;
    BYTE block[4096];
    DWORD bytes;
    ULONGLONG total = 0;
    int valid = 0;
    if (!ordinary_path(path, 0)) goto done;
    file = CreateFileW(path, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, identity)
            || identity->nNumberOfLinks != 1 || (identity->dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            || BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0
            || BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0) < 0) goto done;
    for (;;) {
        if (!ReadFile(file, block, sizeof(block), &bytes, NULL)) goto done;
        if (!bytes) break;
        total += bytes;
        if (total > IMAGE_LIMIT || BCryptHashData(hash, block, bytes, 0) < 0) goto done;
    }
    if (!total || BCryptFinishHash(hash, digest, 32, 0) < 0) goto done;
    valid = 1;
done:
    if (hash != NULL && BCryptDestroyHash(hash) < 0) valid = 0;
    if (algorithm != NULL && BCryptCloseAlgorithmProvider(algorithm, 0) < 0) valid = 0;
    if (file != INVALID_HANDLE_VALUE && !close_kernel(&file, "image_file")) valid = 0;
    return valid;
}

static PSECURITY_DESCRIPTOR make_sd(int directory, int service_object, int readers)
{
    LPWSTR controller = NULL, service = NULL, user = NULL;
    wchar_t sddl[2048], suffix[700];
    PSECURITY_DESCRIPTOR descriptor = NULL;
    const wchar_t *flags = directory ? L"OICI" : L"";
    DWORD full = service_object ? SERVICE_ALL_ACCESS : FILE_ALL_ACCESS;
    if (!ConvertSidToStringSidW(run.ledger.controller_sid, &controller)
            || FAILED(StringCchPrintfW(sddl, ARRAYSIZE(sddl),
                L"O:%sD:P(A;%s;0x%08lx;;;SY)(A;%s;0x%08lx;;;%s)", controller, flags, full, flags, full, controller))) goto done;
    if (service_object) {
        if (!ConvertSidToStringSidW(run.ledger.user_sid, &user)
                || FAILED(StringCchPrintfW(suffix, ARRAYSIZE(suffix), L"(A;;0x%08lx;;;%s)",
                    (DWORD)(SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL), user))
                || FAILED(StringCchCatW(sddl, ARRAYSIZE(sddl), suffix))) goto done;
    } else if (readers) {
        if (!ConvertSidToStringSidW(run.ledger.service_sid, &service)
                || !ConvertSidToStringSidW(run.ledger.user_sid, &user)
                || FAILED(StringCchPrintfW(suffix, ARRAYSIZE(suffix), L"(A;%s;0x%08lx;;;%s)(A;%s;0x%08lx;;;%s)",
                    flags, (DWORD)READ_EXECUTE, service, flags, (DWORD)READ_EXECUTE, user))
                || FAILED(StringCchCatW(sddl, ARRAYSIZE(sddl), suffix))) goto done;
    }
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, NULL)) descriptor = NULL;
done:
    if (controller != NULL) LocalFree(controller);
    if (service != NULL) LocalFree(service);
    if (user != NULL) LocalFree(user);
    return descriptor;
}

static int sd_matches(PSECURITY_DESCRIPTOR descriptor, int directory, int service_object, int readers)
{
    PSID owner = NULL;
    PACL dacl = NULL;
    BOOL present, defaulted;
    SECURITY_DESCRIPTOR_CONTROL control;
    BYTE system[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(system), revision, index, seen = 0;
    DWORD expected = service_object ? 3u : (readers ? 4u : 2u);
    DWORD full = service_object ? SERVICE_ALL_ACCESS : FILE_ALL_ACCESS;
    BYTE flags = (BYTE)(directory ? OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE : 0);
    if (!IsValidSecurityDescriptor(descriptor) || !CreateWellKnownSid(WinLocalSystemSid, NULL, system, &size)
            || !GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) || owner == NULL
            || !EqualSid(owner, run.ledger.controller_sid)
            || !GetSecurityDescriptorControl(descriptor, &control, &revision) || !(control & SE_DACL_PROTECTED)
            || !GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present || dacl == NULL
            || !IsValidAcl(dacl) || dacl->AceCount != expected) return 0;
    for (index = 0; index < dacl->AceCount; ++index) {
        ACCESS_ALLOWED_ACE *ace;
        DWORD bit, mask;
        PSID sid;
        if (!GetAce(dacl, index, (void **)&ace) || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE
                || ace->Header.AceFlags != flags
                || (DWORD)ace->Header.AceSize < (DWORD)FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + 8u) return 0;
        sid = &ace->SidStart;
        if (GetSidLengthRequired(((SID *)sid)->SubAuthorityCount)
                > (DWORD)ace->Header.AceSize - (DWORD)FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) || !IsValidSid(sid)) return 0;
        if (EqualSid(sid, system)) { bit = 1; mask = full; }
        else if (EqualSid(sid, run.ledger.controller_sid)) { bit = 2; mask = full; }
        else if (!service_object && readers && EqualSid(sid, run.ledger.service_sid)) { bit = 4; mask = READ_EXECUTE; }
        else if ((service_object || readers) && EqualSid(sid, run.ledger.user_sid)) {
            bit = 8; mask = service_object ? SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL : READ_EXECUTE;
        } else return 0;
        if ((seen & bit) || ace->Mask != mask) return 0;
        seen |= bit;
    }
    return seen == (service_object ? 11u : (readers ? 15u : 3u));
}

static int check_file_sd(const wchar_t *path, int directory, int readers)
{
    PSECURITY_DESCRIPTOR descriptor = NULL;
    DWORD error;
    int valid = 0;
    if (!ordinary_path(path, directory)) return 0;
    error = GetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &descriptor);
    if (error == ERROR_SUCCESS) valid = sd_matches(descriptor, directory, 0, readers);
    if (descriptor != NULL) LocalFree(descriptor);
    return valid;
}

static int set_file_sd(const wchar_t *path, int directory, int readers)
{
    PSECURITY_DESCRIPTOR descriptor = make_sd(directory, 0, readers);
    PACL dacl = NULL;
    BOOL present, defaulted;
    DWORD error = ERROR_INVALID_SECURITY_DESCR;
    if (descriptor != NULL && GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) && present)
        error = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
            | PROTECTED_DACL_SECURITY_INFORMATION, run.ledger.controller_sid, NULL, dacl, NULL);
    if (descriptor != NULL) LocalFree(descriptor);
    return error == ERROR_SUCCESS && check_file_sd(path, directory, readers);
}

static int slot_valid(const JournalSlot *slot)
{
    BYTE digest[32];
    return slot->generation != 0 && slot->data.magic == LEDGER_MAGIC && slot->data.version == LEDGER_VERSION
        && slot->data.bytes == sizeof(Ledger)
        && hash_memory(slot, (ULONG)FIELD_OFFSET(JournalSlot, checksum), digest)
        && memcmp(digest, slot->checksum, 32) == 0;
}

static int read_journal(Journal *journal, DWORD *selected)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    LARGE_INTEGER size;
    BY_HANDLE_FILE_INFORMATION information;
    DWORD read, index;
    int valid = 0, first, second;
    if (!check_file_sd(run.ledger_path, 0, 0)) goto done;
    file = CreateFileW(run.ledger_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, &information) || information.nNumberOfLinks != 1
            || !GetFileSizeEx(file, &size) || size.QuadPart != (LONGLONG)sizeof(*journal)
            || !ReadFile(file, journal, sizeof(*journal), &read, NULL) || read != sizeof(*journal)) goto done;
    first = slot_valid(&journal->slots[0]); second = slot_valid(&journal->slots[1]);
    if (!first && !second) goto done;
    if (first && second && journal->slots[0].generation == journal->slots[1].generation) goto done;
    index = !first ? 1u : (!second ? 0u : (journal->slots[1].generation > journal->slots[0].generation ? 1u : 0u));
    *selected = index;
    valid = 1;
done:
    if (file != INVALID_HANDLE_VALUE && !close_kernel(&file, "ledger_read")) valid = 0;
    return valid;
}

/* Two fixed slots retain the previous complete ownership intent after a torn update. */
static int save_ledger(int initial)
{
    Journal journal;
    JournalSlot slot;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    SECURITY_ATTRIBUTES attributes;
    HANDLE file = INVALID_HANDLE_VALUE;
    LARGE_INTEGER offset;
    DWORD selected = 0, target = 0, written;
    int valid = 0;
    ZeroMemory(&journal, sizeof(journal)); ZeroMemory(&slot, sizeof(slot)); ZeroMemory(&attributes, sizeof(attributes));
    if (!initial && !read_journal(&journal, &selected)) goto done;
    target = initial ? 0u : 1u - selected;
    slot.generation = initial ? 1 : journal.slots[selected].generation + 1;
    slot.data = run.ledger;
    if (!slot.generation || !hash_memory(&slot, (ULONG)FIELD_OFFSET(JournalSlot, checksum), slot.checksum)) goto done;
    descriptor = make_sd(0, 0, 0);
    if (descriptor == NULL) goto done;
    attributes.nLength = sizeof(attributes); attributes.lpSecurityDescriptor = descriptor;
    file = CreateFileW(run.ledger_path, GENERIC_WRITE, FILE_SHARE_READ, &attributes,
        initial ? CREATE_NEW : OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) goto done;
    if (initial) {
        journal.slots[0] = slot;
        if (!WriteFile(file, &journal, sizeof(journal), &written, NULL) || written != sizeof(journal)) goto done;
    } else {
        offset.QuadPart = (LONGLONG)(target * sizeof(JournalSlot));
        if (!SetFilePointerEx(file, offset, NULL, FILE_BEGIN)
                || !WriteFile(file, &slot, sizeof(slot), &written, NULL) || written != sizeof(slot)) goto done;
    }
    if (!FlushFileBuffers(file)) goto done;
    valid = 1;
done:
    if (file != INVALID_HANDLE_VALUE && !close_kernel(&file, "ledger_write")) valid = 0;
    if (descriptor != NULL) LocalFree(descriptor);
    if (valid) {
        Journal verify;
        DWORD current;
        valid = read_journal(&verify, &current) && verify.slots[current].generation == slot.generation
            && memcmp(&verify.slots[current].data, &run.ledger, sizeof(Ledger)) == 0;
    }
    if (valid) run.ledger_ready = 1;
    return valid;
}

static DWORD remaining_until(ULONGLONG deadline, DWORD limit)
{
    ULONGLONG now = GetTickCount64(), available;
    if (now >= deadline) return 0;
    available = deadline - now;
    return available < limit ? (DWORD)available : limit;
}

static void *token_information(HANDLE token, TOKEN_INFORMATION_CLASS kind)
{
    DWORD bytes = 0;
    void *data = NULL;
    if (GetTokenInformation(token, kind, NULL, 0, &bytes) || GetLastError() != ERROR_INSUFFICIENT_BUFFER
            || !bytes || bytes > 65536u) return NULL;
    data = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
    if (data != NULL && !GetTokenInformation(token, kind, data, bytes, &bytes)) {
        (void)HeapFree(GetProcessHeap(), 0, data); data = NULL;
    }
    return data;
}

static int controller_identity(void)
{
    HANDLE token = NULL;
    TOKEN_USER *user = NULL;
    TOKEN_GROUPS *groups = NULL;
    TOKEN_ELEVATION elevation;
    TOKEN_TYPE type;
    BYTE administrators[SECURITY_MAX_SID_SIZE];
    DWORD bytes, size = sizeof(administrators), index, appcontainer;
    int enabled_admin = 0, valid = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) goto done;
    user = token_information(token, TokenUser); groups = token_information(token, TokenGroups);
    if (user == NULL || groups == NULL || !IsValidSid(user->User.Sid)
            || !GetTokenInformation(token, TokenType, &type, sizeof(type), &bytes)
            || !GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes)
            || !GetTokenInformation(token, TokenIsAppContainer, &appcontainer, sizeof(appcontainer), &bytes)
            || !CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size)) goto done;
    for (index = 0; index < groups->GroupCount; ++index)
        if (EqualSid(groups->Groups[index].Sid, administrators)
                && (groups->Groups[index].Attributes & SE_GROUP_ENABLED)
                && !(groups->Groups[index].Attributes & SE_GROUP_USE_FOR_DENY_ONLY)) enabled_admin = 1;
    valid = type == TokenPrimary && elevation.TokenIsElevated && !appcontainer && enabled_admin
        && CopySid(sizeof(run.ledger.controller_sid), run.ledger.controller_sid, user->User.Sid);
done:
    if (user != NULL) (void)HeapFree(GetProcessHeap(), 0, user);
    if (groups != NULL) (void)HeapFree(GetProcessHeap(), 0, groups);
    if (!close_kernel(&token, "controller_token")) valid = 0;
    return valid;
}

static int lookup_sid(const wchar_t *name, BYTE sid[SECURITY_MAX_SID_SIZE])
{
    wchar_t domain[256];
    DWORD bytes = SECURITY_MAX_SID_SIZE, count = ARRAYSIZE(domain);
    SID_NAME_USE use;
    return LookupAccountNameW(NULL, name, sid, &bytes, domain, &count, &use)
        && IsValidSid(sid) && GetLengthSid(sid) <= SECURITY_MAX_SID_SIZE;
}

static ProfileState profile_state(PSID sid, const char *role, const char *stage)
{
    ProfileState observation;
    LPWSTR text = NULL;
    wchar_t path[320];
    HKEY key = NULL;
    ZeroMemory(&observation, sizeof(observation));
    observation.hku_error = observation.list_error = ERROR_INVALID_SID;
    if (!IsValidSid(sid) || !ConvertSidToStringSidW(sid, &text)
            || FAILED(StringCchPrintfW(path, ARRAYSIZE(path),
                L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s", text))) goto done;
    observation.hku_error = (DWORD)RegOpenKeyExW(HKEY_USERS, text, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
    if (observation.hku_error == ERROR_SUCCESS) {
        observation.hku = 1; observation.hku_close = (DWORD)RegCloseKey(key); key = NULL;
    }
    observation.list_error = (DWORD)RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
    if (observation.list_error == ERROR_SUCCESS) {
        observation.list = 1; observation.list_close = (DWORD)RegCloseKey(key); key = NULL;
    }
    observation.valid = (observation.hku_error == ERROR_SUCCESS || observation.hku_error == ERROR_FILE_NOT_FOUND)
        && (observation.list_error == ERROR_SUCCESS || observation.list_error == ERROR_FILE_NOT_FOUND)
        && !observation.hku_close && !observation.list_close;
done:
    if (observation.hku_close || observation.list_close) run.handles_ok = 0;
    emit("{\"event\":\"profile_isolation_profile_state\",\"phase\":\"%s\",\"role\":\"%s\",\"stage\":\"%s\","
        "\"sid\":\"%ls\",\"hku_present\":%s,\"profile_list_present\":%s,\"hku_error\":%lu,\"profile_list_error\":%lu,"
        "\"hku_close_error\":%lu,\"profile_list_close_error\":%lu,\"valid\":%s}\n",
        run.phase, role, stage, text == NULL ? L"" : text, truth(observation.hku), truth(observation.list),
        observation.hku_error, observation.list_error, observation.hku_close, observation.list_close, truth(observation.valid));
    if (text != NULL) LocalFree(text);
    return observation;
}

static int same_creation(FILETIME first, FILETIME second)
{
    return first.dwHighDateTime == second.dwHighDateTime && first.dwLowDateTime == second.dwLowDateTime;
}

static int original_controller_exited(void)
{
    HANDLE process;
    FILETIME creation, exit, kernel, user;
    int valid = 0;
    if (!run.ledger.primary_pid || run.ledger.primary_pid == GetCurrentProcessId()) return 0;
    process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, run.ledger.primary_pid);
    if (process == NULL) return GetLastError() == ERROR_INVALID_PARAMETER;
    if (GetProcessTimes(process, &creation, &exit, &kernel, &user))
        valid = !same_creation(creation, run.ledger.primary_creation) || WaitForSingleObject(process, 0) == WAIT_OBJECT_0;
    if (!close_kernel(&process, "original_controller_process")) valid = 0;
    return valid;
}

static int stored_sid_valid(const BYTE sid[SECURITY_MAX_SID_SIZE])
{
    return GetSidLengthRequired(((const SID *)sid)->SubAuthorityCount) <= SECURITY_MAX_SID_SIZE
        && IsValidSid((PSID)sid);
}

static int ledger_semantics(const Ledger *ledger, const Ledger *expected)
{
    const DWORD flags[] = {ledger->names_absent, ledger->account_created, ledger->user_sid_known,
        ledger->service_created, ledger->service_sid_known, ledger->service_profile_absent_before,
        ledger->user_profile_absent_before, ledger->configuration_valid, ledger->start_attempted,
        ledger->identity_bound, ledger->profile_created};
    size_t index;
    if (ledger->nonce[32] != '\0' || ledger->source[40] != '\0'
            || memcmp(ledger->nonce, expected->nonce, sizeof(ledger->nonce)) != 0
            || memcmp(ledger->source, expected->source, sizeof(ledger->source)) != 0
            || wmemchr(ledger->root, L'\0', PATH_CAP) == NULL || wcscmp(ledger->root, expected->root) != 0
            || wmemchr(ledger->service, L'\0', NAME_CAP) == NULL || wcscmp(ledger->service, expected->service) != 0
            || wmemchr(ledger->user, L'\0', ARRAYSIZE(ledger->user)) == NULL || wcscmp(ledger->user, expected->user) != 0
            || !stored_sid_valid(ledger->controller_sid)
            || !EqualSid((PSID)ledger->controller_sid, (PSID)expected->controller_sid)
            || memcmp(ledger->image_sha256, expected->image_sha256, 32) != 0
            || ledger->image_volume != expected->image_volume || ledger->image_index_high != expected->image_index_high
            || ledger->image_index_low != expected->image_index_low || !ledger->primary_pid
            || !(ledger->primary_creation.dwHighDateTime || ledger->primary_creation.dwLowDateTime)) return 0;
    for (index = 0; index < ARRAYSIZE(flags); ++index) if (flags[index] > 1) return 0;
    if (!ledger->names_absent || (ledger->user_sid_known && (!ledger->account_created || !stored_sid_valid(ledger->user_sid)))
            || (ledger->service_sid_known && (!ledger->service_created || !stored_sid_valid(ledger->service_sid)))
            || (ledger->service_created && !ledger->user_sid_known)
            || (ledger->user_profile_absent_before && !ledger->user_sid_known)
            || (ledger->service_profile_absent_before && !ledger->service_sid_known)) return 0;
    if ((ledger->configuration_valid && (!ledger->service_created || !ledger->service_sid_known || !ledger->user_sid_known
            || !ledger->service_profile_absent_before || !ledger->user_profile_absent_before))
            || (ledger->start_attempted && !ledger->configuration_valid)
            || (ledger->identity_bound && (!ledger->start_attempted || !ledger->service_pid
                || !(ledger->service_creation.dwHighDateTime || ledger->service_creation.dwLowDateTime)))
            || (ledger->profile_created && !ledger->identity_bound)) return 0;
    return 1;
}

static int initialize_controller(const wchar_t *root, const wchar_t *nonce, const wchar_t *source)
{
    wchar_t program_files[PATH_CAP], module[PATH_CAP], canonical[PATH_CAP];
    DWORD bytes = sizeof(program_files), length, index;
    BY_HANDLE_FILE_INFORMATION image_identity;
    FILETIME exit, kernel, user;
    char image_sha[65];
    LPWSTR controller = NULL;
    if (!ascii_argument(nonce, run.ledger.nonce, 32) || !ascii_argument(source, run.ledger.source, 40)
            || !controller_identity()) return 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", L"ProgramFilesDir",
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, program_files, &bytes) != ERROR_SUCCESS
            || FAILED(StringCchPrintfW(run.ledger.root, PATH_CAP, L"%s\\ContinuityOS_H3_ProfileIsolation_%s", program_files, nonce))
            || FAILED(StringCchPrintfW(run.ledger.service, NAME_CAP, L"cos_h3b_%s", nonce))
            || FAILED(StringCchCopyNW(run.ledger.user, ARRAYSIZE(run.ledger.user), L"h3b_", 4))) return 0;
    for (index = 0; index < 16; ++index) run.ledger.user[index + 4] = nonce[index];
    run.ledger.user[20] = L'\0';
    length = GetFullPathNameW(root, PATH_CAP, canonical, NULL);
    if (!length || length >= PATH_CAP || _wcsicmp(canonical, run.ledger.root) != 0
            || FAILED(StringCchPrintfW(run.image, PATH_CAP, L"%s\\profile-isolation.exe", run.ledger.root))
            || FAILED(StringCchPrintfW(run.ledger_path, PATH_CAP, L"%s\\ownership.bin", run.ledger.root))
            || FAILED(StringCchPrintfW(run.account, ARRAYSIZE(run.account), L"NT SERVICE\\%s", run.ledger.service))
            || FAILED(StringCchPrintfW(run.command, ARRAYSIZE(run.command), L"\"%s\" --service %s", run.image, run.ledger.service))
            || FAILED(StringCchPrintfW(run.comment, ARRAYSIZE(run.comment), L"H3_PROFILE_ISOLATION:%s:%s", nonce, source))
            || FAILED(StringCchPrintfW(run.display, ARRAYSIZE(run.display), L"H3 profile isolation %s", nonce))) return 0;
    length = GetModuleFileNameW(NULL, module, PATH_CAP);
    if (!length || length >= PATH_CAP || _wcsicmp(module, run.image) != 0 || !ordinary_path(run.ledger.root, 1)
            || !hash_image(run.image, run.ledger.image_sha256, &image_identity)) return 0;
    run.ledger.image_volume = image_identity.dwVolumeSerialNumber;
    run.ledger.image_index_high = image_identity.nFileIndexHigh; run.ledger.image_index_low = image_identity.nFileIndexLow;
    run.ledger.magic = LEDGER_MAGIC; run.ledger.version = LEDGER_VERSION; run.ledger.bytes = sizeof(Ledger);
    if (run.recovery) {
        Journal journal;
        DWORD selected;
        if (!read_journal(&journal, &selected) || !ledger_semantics(&journal.slots[selected].data, &run.ledger)) return 0;
        run.ledger = journal.slots[selected].data; run.ledger_ready = 1;
        if (!((check_file_sd(run.ledger.root, 1, 0) || (run.ledger.service_sid_known && run.ledger.user_sid_known
                && check_file_sd(run.ledger.root, 1, 1))))
                || !((check_file_sd(run.image, 0, 0) || (run.ledger.service_sid_known && run.ledger.user_sid_known
                    && check_file_sd(run.image, 0, 1))))) return 0;
        run.primary_exit_confirmed = original_controller_exited();
        if (!run.primary_exit_confirmed) return 0;
    } else {
        if (!check_file_sd(run.ledger.root, 1, 0) || !check_file_sd(run.image, 0, 0)
                || GetFileAttributesW(run.ledger_path) != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) return 0;
        run.ledger.primary_pid = GetCurrentProcessId();
        if (!GetProcessTimes(GetCurrentProcess(), &run.ledger.primary_creation, &exit, &kernel, &user)) return 0;
    }
    hex_digest(run.ledger.image_sha256, image_sha);
    if (!ConvertSidToStringSidW(run.ledger.controller_sid, &controller)) return 0;
    emit("{\"event\":\"profile_isolation_begin\",\"phase\":\"%s\",\"schema_version\":1,\"pid\":%lu,\"nonce\":\"%s\","
        "\"source_sha\":\"%s\",\"image_sha256\":\"%s\",\"image_volume\":%lu,\"image_index_high\":%lu,\"image_index_low\":%lu,"
        "\"controller_sid\":\"%ls\",\"primary_pid\":%lu,\"primary_creation_high\":%lu,\"primary_creation_low\":%lu,"
        "\"original_controller_exit_confirmed\":%s,\"active_budget_ms\":%u,\"cleanup_budget_ms\":%u,\"service_budget_ms\":%u}\n",
        run.phase, GetCurrentProcessId(), run.ledger.nonce, run.ledger.source, image_sha, run.ledger.image_volume,
        run.ledger.image_index_high, run.ledger.image_index_low, controller, run.ledger.primary_pid,
        run.ledger.primary_creation.dwHighDateTime, run.ledger.primary_creation.dwLowDateTime,
        truth(run.primary_exit_confirmed), ACTIVE_MS, CLEANUP_MS, SERVICE_MS);
    LocalFree(controller);
    run.ownership_valid = 1;
    return 1;
}

static int free_network(void *buffer)
{
    NET_API_STATUS status;
    if (buffer == NULL) return 1;
    status = NetApiBufferFree(buffer);
    if (status != NERR_Success) run.handles_ok = 0;
    return status == NERR_Success;
}

static int owned_account(int allow_absent)
{
    USER_INFO_23 *information = NULL;
    NET_API_STATUS status = NetUserGetInfo(NULL, run.ledger.user, 23, (BYTE **)&information);
    int valid = 0;
    if (status == NERR_UserNotFound) { run.account_absent = 1; return allow_absent; }
    if (status != NERR_Success) return 0;
    if (information->usri23_comment != NULL && wcscmp(information->usri23_comment, run.comment) == 0
            && information->usri23_name != NULL && _wcsicmp(information->usri23_name, run.ledger.user) == 0
            && IsValidSid(information->usri23_user_sid) && GetLengthSid(information->usri23_user_sid) <= SECURITY_MAX_SID_SIZE
            && (!run.ledger.user_sid_known || EqualSid(run.ledger.user_sid, information->usri23_user_sid))) {
        valid = CopySid(sizeof(run.ledger.user_sid), run.ledger.user_sid, information->usri23_user_sid);
        if (valid) { run.ledger.user_sid_known = 1; run.account_absent = 0; }
    }
    if (!free_network(information)) valid = 0;
    return valid;
}

static int fresh_names(void)
{
    USER_INFO_0 *information = NULL;
    SC_HANDLE service = NULL;
    NET_API_STATUS status;
    DWORD error;
    status = NetUserGetInfo(NULL, run.ledger.user, 0, (BYTE **)&information);
    if (information != NULL && !free_network(information)) return 0;
    if (status != NERR_UserNotFound) return 0;
    run.manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (run.manager == NULL) return 0;
    service = OpenServiceW(run.manager, run.ledger.service, SERVICE_QUERY_STATUS);
    error = service == NULL ? GetLastError() : ERROR_ALREADY_EXISTS;
    if (!close_service(&service, "preexisting_service_check") || error != ERROR_SERVICE_DOES_NOT_EXIST) return 0;
    run.ledger.names_absent = 1;
    return save_ledger(1);
}

static int create_account(void)
{
    USER_INFO_1 information;
    LOCALGROUP_MEMBERS_INFO_0 member;
    BYTE random[32], users[SECURITY_MAX_SID_SIZE];
    char hex[65];
    wchar_t password[69], group[256], domain[256];
    DWORD index, parameter = 0, size = sizeof(users), group_count = ARRAYSIZE(group), domain_count = ARRAYSIZE(domain);
    SID_NAME_USE use;
    NET_API_STATUS status;
    ProfileState state;
    LPWSTR sid = NULL;
    int valid = 0;
    ZeroMemory(&information, sizeof(information)); ZeroMemory(password, sizeof(password));
    if (BCryptGenRandom(NULL, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return 0;
    hex_digest(random, hex); SecureZeroMemory(random, sizeof(random));
    password[0] = L'A'; password[1] = L'a'; password[2] = L'9'; password[3] = L'!';
    for (index = 0; index < 64; ++index) password[index + 4] = (wchar_t)hex[index];
    SecureZeroMemory(hex, sizeof(hex));
    information.usri1_name = run.ledger.user; information.usri1_password = password;
    information.usri1_priv = USER_PRIV_USER; information.usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD;
    information.usri1_comment = run.comment;
    status = NetUserAdd(NULL, 1, (BYTE *)&information, &parameter);
    SecureZeroMemory(password, sizeof(password));
    if (status != NERR_Success) { SetLastError(status); return 0; }
    run.ledger.account_created = 1;
    if (!save_ledger(0) || !owned_account(0) || !save_ledger(0)) return 0;
    if (!CreateWellKnownSid(WinBuiltinUsersSid, NULL, users, &size)
            || !LookupAccountSidW(NULL, users, group, &group_count, domain, &domain_count, &use)) return 0;
    member.lgrmi0_sid = run.ledger.user_sid;
    status = NetLocalGroupAddMembers(NULL, group, 0, (BYTE *)&member, 1);
    if (status != NERR_Success && status != ERROR_MEMBER_IN_ALIAS) { SetLastError(status); return 0; }
    state = profile_state(run.ledger.user_sid, "dormant", "before_start");
    if (!state.valid || state.hku || state.list) { SetLastError(ERROR_ALREADY_EXISTS); return 0; }
    run.ledger.user_profile_absent_before = 1;
    if (!save_ledger(0) || !ConvertSidToStringSidW(run.ledger.user_sid, &sid)) goto done;
    emit("{\"event\":\"profile_isolation_account\",\"phase\":\"%s\",\"name\":\"%ls\",\"sid\":\"%ls\","
        "\"created\":true,\"comment_nonce_source_match\":true,\"users_membership\":true,\"logon_attempted\":false,"
        "\"profile_absent_before\":true,\"requested_flags\":%lu,\"valid\":true}\n",
        run.phase, run.ledger.user, sid, information.usri1_flags);
    valid = 1;
done:
    if (sid != NULL) LocalFree(sid);
    return valid;
}

static int basic_service_configuration(void)
{
    union { ULONGLONG alignment; BYTE bytes[8192]; } buffer;
    QUERY_SERVICE_CONFIGW *configuration = (QUERY_SERVICE_CONFIGW *)buffer.bytes;
    DWORD bytes;
    if (!QueryServiceConfigW(run.service, configuration, sizeof(buffer), &bytes)) return 0;
    return configuration->dwServiceType == SERVICE_WIN32_OWN_PROCESS && configuration->dwStartType == SERVICE_DEMAND_START
        && configuration->dwErrorControl == SERVICE_ERROR_NORMAL && configuration->lpServiceStartName != NULL
        && _wcsicmp(configuration->lpServiceStartName, run.account) == 0 && configuration->lpBinaryPathName != NULL
        && wcscmp(configuration->lpBinaryPathName, run.command) == 0 && configuration->lpDisplayName != NULL
        && wcscmp(configuration->lpDisplayName, run.display) == 0;
}

static int service_configuration(const char *stage)
{
    union { ULONGLONG alignment; BYTE bytes[8192]; } config_buffer;
    union { ULONGLONG alignment; BYTE bytes[1024]; } privileges_buffer, actions_buffer;
    union { ULONGLONG alignment; BYTE bytes[4096]; } security_buffer;
    QUERY_SERVICE_CONFIGW *configuration = (QUERY_SERVICE_CONFIGW *)config_buffer.bytes;
    SERVICE_REQUIRED_PRIVILEGES_INFOW *privileges = (SERVICE_REQUIRED_PRIVILEGES_INFOW *)privileges_buffer.bytes;
    SERVICE_FAILURE_ACTIONSW *actions = (SERVICE_FAILURE_ACTIONSW *)actions_buffer.bytes;
    SERVICE_SID_INFO sid_type;
    SERVICE_FAILURE_ACTIONS_FLAG action_flag;
    DWORD bytes, security_bytes;
    BYTE command_digest[32], security_digest[32];
    char command_sha[65], security_sha[65];
    LPWSTR service_sid = NULL, user_sid = NULL;
    int valid = 0;
    if (!QueryServiceConfigW(run.service, configuration, sizeof(config_buffer), &bytes)
            || !QueryServiceConfig2W(run.service, SERVICE_CONFIG_SERVICE_SID_INFO, (BYTE *)&sid_type, sizeof(sid_type), &bytes)
            || !QueryServiceConfig2W(run.service, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, privileges_buffer.bytes, sizeof(privileges_buffer), &bytes)
            || !QueryServiceConfig2W(run.service, SERVICE_CONFIG_FAILURE_ACTIONS, actions_buffer.bytes, sizeof(actions_buffer), &bytes)
            || !QueryServiceConfig2W(run.service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (BYTE *)&action_flag, sizeof(action_flag), &bytes)
            || !QueryServiceObjectSecurity(run.service, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                security_buffer.bytes, sizeof(security_buffer), &security_bytes)) goto done;
    valid = basic_service_configuration() && sid_type.dwServiceSidType == SERVICE_SID_TYPE_UNRESTRICTED
        && privileges->pmszRequiredPrivileges != NULL && wcscmp(privileges->pmszRequiredPrivileges, L"SeChangeNotifyPrivilege") == 0
        && privileges->pmszRequiredPrivileges[wcslen(L"SeChangeNotifyPrivilege") + 1] == L'\0'
        && actions->cActions == 0 && actions->dwResetPeriod == 0 && !action_flag.fFailureActionsOnNonCrashFailures
        && (actions->lpCommand == NULL || !actions->lpCommand[0]) && (actions->lpRebootMsg == NULL || !actions->lpRebootMsg[0])
        && sd_matches(security_buffer.bytes, 0, 1, 0)
        && (configuration->lpDependencies == NULL || !configuration->lpDependencies[0])
        && (configuration->lpLoadOrderGroup == NULL || !configuration->lpLoadOrderGroup[0]);
    if (!hash_memory(configuration->lpBinaryPathName, (ULONG)(wcslen(configuration->lpBinaryPathName) * sizeof(wchar_t)), command_digest)
            || !hash_memory(security_buffer.bytes, GetSecurityDescriptorLength(security_buffer.bytes), security_digest)
            || !ConvertSidToStringSidW(run.ledger.service_sid, &service_sid)
            || !ConvertSidToStringSidW(run.ledger.user_sid, &user_sid)) { valid = 0; goto done; }
    hex_digest(command_digest, command_sha); hex_digest(security_digest, security_sha);
    emit("{\"event\":\"profile_isolation_service_config\",\"phase\":\"%s\",\"stage\":\"%s\",\"name\":\"%ls\","
        "\"account\":\"NT SERVICE\\\\%ls\",\"service_sid\":\"%ls\",\"dormant_sid\":\"%ls\",\"service_type\":%lu,\"start_type\":%lu,"
        "\"error_control\":%lu,\"sid_type\":%lu,\"required_privileges\":\"SeChangeNotifyPrivilege\",\"recovery_action_count\":%lu,"
        "\"recovery_on_noncrash\":%s,\"binary_path_sha256_utf16le\":\"%s\",\"security_sha256\":\"%s\","
        "\"service_dacl_ace_count\":3,\"ordinary_service_mask\":%lu,\"valid\":%s}\n",
        run.phase, stage, run.ledger.service, run.ledger.service, service_sid, user_sid, configuration->dwServiceType,
        configuration->dwStartType, configuration->dwErrorControl, sid_type.dwServiceSidType, actions->cActions,
        truth(action_flag.fFailureActionsOnNonCrashFailures), command_sha, security_sha,
        (DWORD)(SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL), truth(valid));
done:
    if (service_sid != NULL) LocalFree(service_sid);
    if (user_sid != NULL) LocalFree(user_sid);
    return valid;
}

static int create_service(void)
{
    SERVICE_SID_INFO sid_type;
    SERVICE_REQUIRED_PRIVILEGES_INFOW required;
    SERVICE_FAILURE_ACTIONSW actions;
    SERVICE_FAILURE_ACTIONS_FLAG action_flag;
    wchar_t privileges[] = L"SeChangeNotifyPrivilege\0";
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PACL dacl = NULL;
    BOOL present, defaulted;
    DWORD error;
    ProfileState state;
    int valid = 0;
    run.service = CreateServiceW(run.manager, run.ledger.service, run.display, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, run.command,
        NULL, NULL, NULL, run.account, NULL);
    if (run.service == NULL) return 0;
    run.ledger.service_created = 1;
    if (!save_ledger(0) || !lookup_sid(run.account, run.ledger.service_sid)) return 0;
    run.ledger.service_sid_known = 1;
    if (!save_ledger(0)) return 0;
    state = profile_state(run.ledger.service_sid, "service", "before_start");
    if (!state.valid || state.hku || state.list) { SetLastError(ERROR_ALREADY_EXISTS); return 0; }
    run.ledger.service_profile_absent_before = 1;
    if (!save_ledger(0)) return 0;
    sid_type.dwServiceSidType = SERVICE_SID_TYPE_UNRESTRICTED;
    required.pmszRequiredPrivileges = privileges;
    ZeroMemory(&actions, sizeof(actions)); ZeroMemory(&action_flag, sizeof(action_flag));
    if (!ChangeServiceConfig2W(run.service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid_type)
            || !ChangeServiceConfig2W(run.service, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &required)
            || !ChangeServiceConfig2W(run.service, SERVICE_CONFIG_FAILURE_ACTIONS, &actions)
            || !ChangeServiceConfig2W(run.service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &action_flag)) return 0;
    descriptor = make_sd(0, 1, 0);
    if (descriptor == NULL || !GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present) goto done;
    error = SetNamedSecurityInfoW(run.ledger.service, SE_SERVICE,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        run.ledger.controller_sid, NULL, dacl, NULL);
    if (error != ERROR_SUCCESS) { SetLastError(error); goto done; }
    if (!service_configuration("before_start")) goto done;
    if (!set_file_sd(run.ledger.root, 1, 1) || !set_file_sd(run.image, 0, 1)) goto done;
    run.ledger.configuration_valid = 1;
    valid = save_ledger(0);
done:
    if (descriptor != NULL) LocalFree(descriptor);
    return valid;
}

static int service_token(DWORD scm_pid, DWORD scm_state, const char *stage)
{
    HANDLE token = NULL;
    TOKEN_USER *user = NULL;
    TOKEN_GROUPS *groups = NULL, *restricted = NULL;
    TOKEN_PRIVILEGES *privileges = NULL;
    TOKEN_MANDATORY_LABEL *label = NULL;
    TOKEN_STATISTICS statistics;
    TOKEN_TYPE type;
    TOKEN_ELEVATION elevation;
    TOKEN_ELEVATION_TYPE elevation_type;
    BYTE administrators[SECURITY_MAX_SID_SIZE], image_digest[32];
    BY_HANDLE_FILE_INFORMATION image_identity;
    wchar_t path[PATH_CAP];
    FILETIME creation, exit, kernel, cpu_user;
    DWORD bytes, size = sizeof(administrators), count = PATH_CAP, index, integrity, session, appcontainer;
    DWORD privilege_attributes = 0;
    LUID change_notify;
    LPWSTR user_sid = NULL;
    char image_sha[65];
    int valid = 0, admin_present = 0, only_change = 1, token_restricted, token_closed = 0;
    if (run.process == NULL || GetProcessId(run.process) != scm_pid
            || !GetProcessTimes(run.process, &creation, &exit, &kernel, &cpu_user)
            || !QueryFullProcessImageNameW(run.process, 0, path, &count) || _wcsicmp(path, run.image) != 0
            || !hash_image(path, image_digest, &image_identity)
            || memcmp(image_digest, run.ledger.image_sha256, 32) != 0
            || image_identity.dwVolumeSerialNumber != run.ledger.image_volume
            || image_identity.nFileIndexHigh != run.ledger.image_index_high || image_identity.nFileIndexLow != run.ledger.image_index_low
            || !OpenProcessToken(run.process, TOKEN_QUERY, &token)) goto done;
    user = token_information(token, TokenUser); groups = token_information(token, TokenGroups);
    restricted = token_information(token, TokenRestrictedSids); privileges = token_information(token, TokenPrivileges);
    label = token_information(token, TokenIntegrityLevel);
    if (user == NULL || groups == NULL || restricted == NULL || privileges == NULL || label == NULL
            || !IsValidSid(user->User.Sid) || !IsValidSid(label->Label.Sid) || !*GetSidSubAuthorityCount(label->Label.Sid)
            || groups->GroupCount > 256 || privileges->PrivilegeCount > 64
            || !GetTokenInformation(token, TokenType, &type, sizeof(type), &bytes)
            || !GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes)
            || !GetTokenInformation(token, TokenElevationType, &elevation_type, sizeof(elevation_type), &bytes)
            || !GetTokenInformation(token, TokenIsAppContainer, &appcontainer, sizeof(appcontainer), &bytes)
            || !GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &bytes)
            || !GetTokenInformation(token, TokenStatistics, &statistics, sizeof(statistics), &bytes)
            || !CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size)
            || !LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &change_notify)
            || !ConvertSidToStringSidW(user->User.Sid, &user_sid)) goto done;
    integrity = *GetSidSubAuthority(label->Label.Sid, (DWORD)*GetSidSubAuthorityCount(label->Label.Sid) - 1);
    for (index = 0; index < groups->GroupCount; ++index)
        if (EqualSid(groups->Groups[index].Sid, administrators)) admin_present = 1;
    for (index = 0; index < privileges->PrivilegeCount; ++index) {
        LUID value = privileges->Privileges[index].Luid;
        if (value.LowPart != change_notify.LowPart || value.HighPart != change_notify.HighPart) only_change = 0;
        emit("{\"event\":\"profile_isolation_token_privilege\",\"phase\":\"%s\",\"stage\":\"%s\",\"pid\":%lu,\"index\":%lu,"
            "\"luid_high\":%ld,\"luid_low\":%lu,\"attributes\":%lu,\"change_notify_match\":%s}\n",
            run.phase, stage, scm_pid, index, value.HighPart, value.LowPart, privileges->Privileges[index].Attributes,
            truth(value.LowPart == change_notify.LowPart && value.HighPart == change_notify.HighPart));
    }
    if (privileges->PrivilegeCount == 1) privilege_attributes = privileges->Privileges[0].Attributes;
    token_restricted = IsTokenRestricted(token) != FALSE;
    valid = type == TokenPrimary && !appcontainer && session == 0 && EqualSid(user->User.Sid, run.ledger.service_sid)
        && !admin_present && restricted->GroupCount == 0 && !token_restricted && only_change && privileges->PrivilegeCount == 1;
    if (run.ledger.identity_bound) valid = valid && scm_pid == run.ledger.service_pid
        && same_creation(creation, run.ledger.service_creation)
        && statistics.AuthenticationId.HighPart == run.ledger.authentication_id.HighPart
        && statistics.AuthenticationId.LowPart == run.ledger.authentication_id.LowPart;
    token_closed = close_kernel(&token, "service_token");
    valid = valid && token_closed;
    if (valid && !run.ledger.identity_bound) {
        run.ledger.service_pid = scm_pid; run.ledger.service_creation = creation;
        run.ledger.authentication_id = statistics.AuthenticationId;
        run.ledger.identity_bound = 1;
    }
    hex_digest(image_digest, image_sha);
    emit("{\"event\":\"profile_isolation_service_binding\",\"phase\":\"%s\",\"stage\":\"%s\",\"pid\":%lu,\"scm_pid\":%lu,"
        "\"scm_state\":%lu,\"creation_high\":%lu,\"creation_low\":%lu,\"user_sid\":\"%ls\",\"primary\":%s,"
        "\"session_id\":%lu,\"appcontainer\":%lu,\"integrity_rid\":%lu,\"elevated\":%lu,\"elevation_type\":%u,"
        "\"restricted_count\":%lu,\"is_token_restricted\":%s,\"admin_sid_present\":%s,\"group_count\":%lu,"
        "\"privilege_count\":%lu,\"only_change_notify\":%s,\"change_notify_luid_high\":%ld,\"change_notify_luid_low\":%lu,"
        "\"privilege_attributes\":%lu,\"authentication_id_high\":%ld,\"authentication_id_low\":%lu,\"image_sha256\":\"%s\","
        "\"image_volume\":%lu,\"image_index_high\":%lu,\"image_index_low\":%lu,\"image_path_match\":true,"
        "\"image_hash_match\":true,\"token_closed\":%s,\"valid\":%s}\n",
        run.phase, stage, GetProcessId(run.process), scm_pid, scm_state, creation.dwHighDateTime, creation.dwLowDateTime,
        user_sid, truth(type == TokenPrimary), session, appcontainer, integrity, elevation.TokenIsElevated, (unsigned int)elevation_type,
        restricted->GroupCount, truth(token_restricted), truth(admin_present), groups->GroupCount, privileges->PrivilegeCount,
        truth(only_change), change_notify.HighPart, change_notify.LowPart, privilege_attributes, statistics.AuthenticationId.HighPart,
        statistics.AuthenticationId.LowPart, image_sha, image_identity.dwVolumeSerialNumber, image_identity.nFileIndexHigh,
        image_identity.nFileIndexLow, truth(token_closed), truth(valid));
done:
    if (user_sid != NULL) LocalFree(user_sid);
    if (user != NULL) (void)HeapFree(GetProcessHeap(), 0, user);
    if (groups != NULL) (void)HeapFree(GetProcessHeap(), 0, groups);
    if (restricted != NULL) (void)HeapFree(GetProcessHeap(), 0, restricted);
    if (privileges != NULL) (void)HeapFree(GetProcessHeap(), 0, privileges);
    if (label != NULL) (void)HeapFree(GetProcessHeap(), 0, label);
    if (!close_kernel(&token, "service_token")) valid = 0;
    return valid;
}

static int start_and_bind(void)
{
    SERVICE_STATUS_PROCESS status;
    DWORD bytes;
    ProfileState profile;
    run.ledger.start_attempted = 1;
    if (!save_ledger(0)) return 0;
    if (!remaining_until(run.active_deadline, 1)) { SetLastError(ERROR_TIMEOUT); return 0; }
    if (!StartServiceW(run.service, 0, NULL)) return 0;
    for (;;) {
        if (!QueryServiceStatusEx(run.service, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof(status), &bytes)) return 0;
        if (status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId) break;
        if (status.dwCurrentState == SERVICE_STOPPED || !remaining_until(run.active_deadline, 1)) return 0;
        Sleep(remaining_until(run.active_deadline, 20));
    }
    if (!remaining_until(run.active_deadline, 1)) { SetLastError(ERROR_TIMEOUT); return 0; }
    run.process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, status.dwProcessId);
    if (run.process == NULL || !service_token(status.dwProcessId, status.dwCurrentState, "running") || !save_ledger(0)) return 0;
    run.process_identity_valid = 1;
    if (!QueryServiceStatusEx(run.service, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof(status), &bytes)
            || status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId != run.ledger.service_pid
            || WaitForSingleObject(run.process, 0) != WAIT_TIMEOUT) return 0;
    profile = profile_state(run.ledger.service_sid, "service", "running");
    if (!profile.valid || !profile.hku || !profile.list) return 0;
    run.ledger.profile_created = 1;
    return save_ledger(0);
}

static int scm_pid_valid(DWORD state)
{
    return state == SERVICE_RUNNING || state == SERVICE_PAUSE_PENDING || state == SERVICE_PAUSED
        || state == SERVICE_CONTINUE_PENDING;
}

static void emit_service_exit(const char *method, DWORD open_error, DWORD wait, int waited,
    int creation_observed, int creation_match, DWORD exit_code, int exit_observed)
{
    char wait_text[32], creation_text[8], exit_text[32];
    if (waited) (void)StringCchPrintfA(wait_text, ARRAYSIZE(wait_text), "%lu", wait);
    else (void)StringCchCopyA(wait_text, ARRAYSIZE(wait_text), "null");
    (void)StringCchCopyA(creation_text, ARRAYSIZE(creation_text), creation_observed ? truth(creation_match) : "null");
    if (exit_observed) (void)StringCchPrintfA(exit_text, ARRAYSIZE(exit_text), "%lu", exit_code);
    else (void)StringCchCopyA(exit_text, ARRAYSIZE(exit_text), "null");
    emit("{\"event\":\"profile_isolation_service_exit\",\"phase\":\"%s\",\"pid\":%lu,\"creation_high\":%lu,\"creation_low\":%lu,"
        "\"method\":\"%s\",\"open_error\":%lu,\"wait_status\":%s,\"creation_match\":%s,\"exit_code\":%s,\"confirmed\":%s}\n",
        run.phase, run.ledger.service_pid, run.ledger.service_creation.dwHighDateTime, run.ledger.service_creation.dwLowDateTime,
        method, open_error, wait_text, creation_text, exit_text, truth(run.exit_confirmed));
}

static int recover_process(DWORD scm_pid, DWORD scm_state)
{
    FILETIME creation, exit, kernel, user;
    DWORD error, wait, exit_code = 0, exit_error = ERROR_SUCCESS;
    int exit_observed;
    if (!run.ledger.start_attempted) {
        run.exit_confirmed = 1;
        emit_service_exit("not_started", 0, 0, 0, 0, 0, 0, 0);
        return 1;
    }
    if (!run.ledger.identity_bound) return 0;
    if (scm_pid_valid(scm_state) && scm_pid != run.ledger.service_pid) return 0;
    run.process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, run.ledger.service_pid);
    if (run.process == NULL) {
        error = GetLastError(); run.exit_confirmed = error == ERROR_INVALID_PARAMETER;
        emit_service_exit(run.exit_confirmed ? "pid_absent" : "unconfirmed", error, 0, 0, 0, 0, 0, 0);
        return run.exit_confirmed;
    }
    if (!GetProcessTimes(run.process, &creation, &exit, &kernel, &user)) return 0;
    if (!same_creation(creation, run.ledger.service_creation)) {
        /* A reused PID proves original exit. Its successor is never controlled or token-queried. */
        run.exit_confirmed = 1;
        emit_service_exit("pid_reused", 0, 0, 0, 1, 0, 0, 0);
        return close_kernel(&run.process, "service_pid_successor");
    }
    wait = WaitForSingleObject(run.process, 0);
    if (wait == WAIT_OBJECT_0) {
        run.exit_confirmed = 1;
        exit_observed = GetExitCodeProcess(run.process, &exit_code) != FALSE;
        if (!exit_observed) exit_error = GetLastError();
        emit_service_exit("handle_signaled", 0, wait, 1, 1, 1, exit_code, exit_observed);
        if (!exit_observed || exit_code != 0) fail("SERVICE_EXIT_CODE", exit_observed ? exit_code : exit_error);
        return 1;
    }
    if (wait != WAIT_TIMEOUT || !service_token(run.ledger.service_pid, scm_state, "recovery")) return 0;
    run.process_identity_valid = 1;
    return 1;
}

static int stop_owned_service(void)
{
    SERVICE_STATUS_PROCESS status;
    SERVICE_STATUS stopped;
    SC_HANDLE check = NULL;
    DWORD bytes, error, stop_error = 0, delete_error = 0, absence_error = 0, wait = WAIT_FAILED, exit_code = 0;
    DWORD exit_error = ERROR_SUCCESS;
    int owned = 0, stopped_observed = 0, delete_attempted = 0, exit_observed = 0;
    ZeroMemory(&status, sizeof(status));
    if (run.manager == NULL) run.manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (run.manager == NULL) { fail("CLEANUP_SCM_OPEN", GetLastError()); goto done; }
    if (run.service == NULL) {
        run.service = OpenServiceW(run.manager, run.ledger.service, SERVICE_ALL_ACCESS);
        if (run.service == NULL) {
            absence_error = GetLastError();
            if (absence_error != ERROR_SERVICE_DOES_NOT_EXIST) { fail("CLEANUP_SERVICE_OPEN", absence_error); goto done; }
            run.service_absent = 1; owned = 1; stopped_observed = 1;
        }
    }
    if (run.service != NULL) {
        if (!basic_service_configuration()
                || (run.ledger.configuration_valid && !service_configuration("cleanup"))) {
            fail("CLEANUP_SERVICE_OWNERSHIP", ERROR_INVALID_DATA); goto done;
        }
        owned = 1;
        if (!QueryServiceStatusEx(run.service, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof(status), &bytes)) {
            fail("CLEANUP_SERVICE_STATUS", GetLastError()); goto done;
        }
    }
    if (!run.ledger.start_attempted && run.service != NULL && status.dwCurrentState != SERVICE_STOPPED) {
        fail("UNEXPECTED_SERVICE_START", ERROR_INVALID_STATE); goto done;
    }
    if (run.recovery && !recover_process(status.dwProcessId, status.dwCurrentState)) {
        fail("RECOVERY_PROCESS_BINDING", ERROR_INVALID_DATA); goto done;
    }
    if (!run.ledger.start_attempted) run.exit_confirmed = 1;
    if (run.service != NULL) {
        for (;;) {
            if (status.dwCurrentState == SERVICE_STOPPED) { stopped_observed = 1; break; }
            if (run.ledger.identity_bound && scm_pid_valid(status.dwCurrentState) && status.dwProcessId != run.ledger.service_pid) {
                fail("CLEANUP_SERVICE_PID_CHANGED", ERROR_INVALID_DATA); goto done;
            }
            if (!ControlService(run.service, SERVICE_CONTROL_STOP, &stopped)) {
                stop_error = GetLastError();
                if (stop_error != ERROR_SERVICE_NOT_ACTIVE && stop_error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
                    fail("CLEANUP_SERVICE_STOP", stop_error); goto done;
                }
            }
            if (!remaining_until(run.cleanup_deadline, 1)) { fail("CLEANUP_SERVICE_STOP", ERROR_TIMEOUT); goto done; }
            Sleep(remaining_until(run.cleanup_deadline, 20));
            if (!QueryServiceStatusEx(run.service, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof(status), &bytes)) {
                fail("CLEANUP_SERVICE_STATUS", GetLastError()); goto done;
            }
        }
    }
    if (!run.exit_confirmed && run.ledger.identity_bound && run.process != NULL) {
        wait = WaitForSingleObject(run.process, remaining_until(run.cleanup_deadline, CLEANUP_MS));
        run.exit_confirmed = wait == WAIT_OBJECT_0;
        if (run.exit_confirmed) {
            exit_observed = GetExitCodeProcess(run.process, &exit_code) != FALSE;
            if (!exit_observed) exit_error = GetLastError();
        }
        emit_service_exit(run.exit_confirmed ? "handle_signaled" : "unconfirmed", 0, wait, 1, 1, 1, exit_code, exit_observed);
        if (run.exit_confirmed && (!exit_observed || exit_code != 0)) fail("SERVICE_EXIT_CODE", exit_observed ? exit_code : exit_error);
    }
    if (!run.exit_confirmed || !stopped_observed) { fail("SERVICE_EXIT_UNCONFIRMED", ERROR_INVALID_STATE); goto done; }
    if (run.service != NULL) {
        delete_attempted = 1;
        if (!DeleteService(run.service)) {
            delete_error = GetLastError();
            if (delete_error != ERROR_SERVICE_MARKED_FOR_DELETE) { fail("SERVICE_DELETE", delete_error); goto done; }
        }
        if (!close_service(&run.service, "owned_service")) goto done;
        for (;;) {
            check = OpenServiceW(run.manager, run.ledger.service, SERVICE_QUERY_STATUS);
            error = check == NULL ? GetLastError() : ERROR_SUCCESS;
            if (!close_service(&check, "service_absence_check")) goto done;
            absence_error = error;
            if (error == ERROR_SERVICE_DOES_NOT_EXIST) { run.service_absent = 1; break; }
            if (error != ERROR_SUCCESS && error != ERROR_SERVICE_MARKED_FOR_DELETE) { fail("SERVICE_ABSENCE", error); goto done; }
            if (!remaining_until(run.cleanup_deadline, 1)) { fail("SERVICE_ABSENCE", ERROR_TIMEOUT); goto done; }
            Sleep(remaining_until(run.cleanup_deadline, 20));
        }
    }
done:
    (void)close_service(&check, "service_absence_check");
    (void)close_service(&run.service, "owned_service");
    (void)close_kernel(&run.process, "service_process");
    (void)close_service(&run.manager, "scm_manager");
    emit("{\"event\":\"profile_isolation_service_cleanup\",\"phase\":\"%s\",\"ownership_verified\":%s,\"stopped_observed\":%s,"
        "\"stop_error\":%lu,\"delete_attempted\":%s,\"delete_error\":%lu,\"absence_error\":%lu,\"service_absent\":%s,"
        "\"process_exit_confirmed\":%s,\"handles_closed\":%s}\n", run.phase, truth(owned), truth(stopped_observed), stop_error,
        truth(delete_attempted), delete_error, absence_error, truth(run.service_absent), truth(run.exit_confirmed),
        truth(run.handles_ok && run.process == NULL && run.service == NULL && run.manager == NULL));
    return owned && stopped_observed && run.exit_confirmed && run.service_absent && run.handles_ok
        && run.process == NULL && run.service == NULL && run.manager == NULL;
}

static void delete_owned_profile(int service_ready)
{
    ProfileState before, after;
    LPWSTR sid = NULL;
    ULONGLONG started = GetTickCount64();
    int already_absent = 0, permitted = 0, handles_closed_before = 0;
    ZeroMemory(&before, sizeof(before)); ZeroMemory(&after, sizeof(after));
    if (!run.ledger.service_sid_known) goto done;
    before = profile_state(run.ledger.service_sid, "service", "before_delete");
    already_absent = before.valid && !before.hku && !before.list;
    handles_closed_before = service_ready && run.handles_ok;
    permitted = service_ready && run.handles_ok && run.ledger.service_profile_absent_before && before.valid;
    if (permitted && already_absent) run.delete_succeeded = 1;
    else if (permitted && run.ledger.identity_bound && run.exit_confirmed
            && ConvertSidToStringSidW(run.ledger.service_sid, &sid)) {
        while (remaining_until(run.cleanup_deadline, 1)) {
            run.delete_attempted = 1; ++run.delete_attempts;
            if (DeleteProfileW(sid, NULL, NULL)) { run.delete_succeeded = 1; run.delete_error = ERROR_SUCCESS; break; }
            run.delete_error = GetLastError();
            if (run.delete_attempts == 1) run.delete_first_error = run.delete_error;
            if (run.delete_error != ERROR_SHARING_VIOLATION && run.delete_error != ERROR_BUSY) break;
            Sleep(remaining_until(run.cleanup_deadline, 50));
        }
        if (!run.delete_attempts) run.delete_error = ERROR_TIMEOUT;
    }
    after = profile_state(run.ledger.service_sid, "service", "after_delete");
    run.after_hku_absent = after.valid && !after.hku;
    run.after_list_absent = after.valid && !after.list;
done:
    run.delete_elapsed = GetTickCount64() - started;
    if (!run.delete_succeeded || !run.after_hku_absent || !run.after_list_absent)
        fail("PROFILE_DELETE", run.delete_error ? run.delete_error : ERROR_INVALID_STATE);
    emit("{\"event\":\"profile_isolation_profile_delete\",\"phase\":\"%s\",\"permitted\":%s,\"already_absent\":%s,"
        "\"attempted\":%s,\"attempts\":%lu,\"first_error\":%lu,\"last_error\":%lu,\"succeeded\":%s,"
        "\"hku_absent\":%s,\"profile_list_absent\":%s,\"elapsed_ms\":%llu,\"cleanup_budget_ms\":%u,\"handles_closed_before\":%s}\n",
        run.phase, truth(permitted), truth(already_absent), truth(run.delete_attempted), run.delete_attempts, run.delete_first_error,
        run.delete_error, truth(run.delete_succeeded), truth(run.after_hku_absent), truth(run.after_list_absent),
        run.delete_elapsed, CLEANUP_MS, truth(handles_closed_before));
    if (sid != NULL) LocalFree(sid);
}

static void delete_owned_account(void)
{
    ProfileState profile;
    NET_API_STATUS status = ERROR_INVALID_DATA;
    LPWSTR sid = NULL;
    int owned = owned_account(1), attempted = 0;
    if (owned && run.ledger.user_sid_known) {
        profile = profile_state(run.ledger.user_sid, "dormant", "cleanup");
        run.dormant_absent = profile.valid && !profile.hku && !profile.list;
        if (run.dormant_absent && !run.account_absent) {
            attempted = 1; status = NetUserDel(NULL, run.ledger.user);
            if (status == NERR_Success) {
                USER_INFO_0 *information = NULL;
                NET_API_STATUS query = NetUserGetInfo(NULL, run.ledger.user, 0, (BYTE **)&information);
                run.account_absent = query == NERR_UserNotFound;
                if (!free_network(information)) run.account_absent = 0;
                if (!run.account_absent) status = query;
            }
        } else if (run.account_absent) status = NERR_Success;
        (void)ConvertSidToStringSidW(run.ledger.user_sid, &sid);
    } else if (owned && run.account_absent && !run.ledger.account_created) {
        run.dormant_absent = 1; status = NERR_Success;
    }
    if (!owned || !run.account_absent || !run.dormant_absent) fail("ACCOUNT_CLEANUP", status);
    emit("{\"event\":\"profile_isolation_account_cleanup\",\"phase\":\"%s\",\"name\":\"%ls\",\"sid\":\"%ls\","
        "\"ownership_verified\":%s,\"delete_attempted\":%s,\"delete_error\":%lu,\"account_absent\":%s,\"profile_absent\":%s}\n",
        run.phase, run.ledger.user, sid == NULL ? L"" : sid, truth(owned), truth(attempted), status,
        truth(run.account_absent), truth(run.dormant_absent));
    if (sid != NULL) LocalFree(sid);
}

static int cleanup(void)
{
    ULONGLONG started = GetTickCount64();
    int service_ready;
    run.cleanup_deadline = started + CLEANUP_MS;
    service_ready = stop_owned_service();
    delete_owned_profile(service_ready);
    delete_owned_account();
    run.cleanup_elapsed = GetTickCount64() - started;
    return service_ready && run.delete_succeeded && run.after_hku_absent && run.after_list_absent
        && run.account_absent && run.dormant_absent && run.handles_ok;
}

static int report_service(DWORD state, DWORD error)
{
    BOOL result;
    AcquireSRWLockExclusive(&service_lock);
    service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    service_status.dwCurrentState = state;
    service_status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0;
    service_status.dwWin32ExitCode = error;
    service_status.dwServiceSpecificExitCode = 0;
    service_status.dwCheckPoint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? 1 : 0;
    service_status.dwWaitHint = service_status.dwCheckPoint ? 5000 : 0;
    result = SetServiceStatus(status_handle, &service_status);
    if (!result && !service_result) service_result = GetLastError();
    ReleaseSRWLockExclusive(&service_lock);
    return result != FALSE;
}

static DWORD WINAPI service_control(DWORD control, DWORD event_type, void *event_data, void *context)
{
    DWORD error = NO_ERROR;
    (void)event_type; (void)event_data; (void)context;
    AcquireSRWLockShared(&service_lock);
    if (control == SERVICE_CONTROL_STOP) {
        if (service_stop != NULL && !SetEvent(service_stop)) error = GetLastError();
    } else if (control != SERVICE_CONTROL_INTERROGATE) error = ERROR_CALL_NOT_IMPLEMENTED;
    ReleaseSRWLockShared(&service_lock);
    return error;
}

static void WINAPI service_entry(DWORD count, wchar_t **arguments)
{
    DWORD wait;
    if (!count || arguments == NULL || arguments[0] == NULL) { service_result = ERROR_INVALID_PARAMETER; return; }
    status_handle = RegisterServiceCtrlHandlerExW(arguments[0], service_control, NULL);
    if (status_handle == NULL) { service_result = GetLastError(); return; }
    if (!report_service(SERVICE_START_PENDING, NO_ERROR)) return;
    service_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (service_stop == NULL) { service_result = GetLastError(); (void)report_service(SERVICE_STOPPED, service_result); return; }
    if (report_service(SERVICE_RUNNING, NO_ERROR)) {
        wait = WaitForSingleObject(service_stop, SERVICE_MS);
        if (wait != WAIT_OBJECT_0) service_result = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
    }
    (void)report_service(SERVICE_STOP_PENDING, service_result);
    AcquireSRWLockExclusive(&service_lock);
    if (!CloseHandle(service_stop) && !service_result) service_result = GetLastError();
    service_stop = NULL;
    ReleaseSRWLockExclusive(&service_lock);
    (void)report_service(SERVICE_STOPPED, service_result);
}

static int service_mode(const wchar_t *name)
{
    SERVICE_TABLE_ENTRYW table[2];
    char nonce[33];
    if (wcslen(name) != 40 || wcsncmp(name, L"cos_h3b_", 8) != 0 || !ascii_argument(name + 8, nonce, 32)) return 2;
    ZeroMemory(table, sizeof(table));
    table[0].lpServiceName = (LPWSTR)name; table[0].lpServiceProc = service_entry;
    if (!StartServiceCtrlDispatcherW(table)) return 3;
    return service_result == NO_ERROR ? 0 : 4;
}

static DWORD WINAPI controller_watchdog(void *unused)
{
    (void)unused;
    if (WaitForSingleObject(GetCurrentProcess(), ACTIVE_MS + CLEANUP_MS) == WAIT_TIMEOUT) ExitProcess(95);
    return 0;
}

static int controller_mode(int argc, wchar_t **argv)
{
    int initialized = 0, complete = 0;
    const char *stage = "INITIALIZE";
    DWORD error;
    HANDLE watchdog = NULL;
    ZeroMemory(&run, sizeof(run));
    run.recovery = argc > 1 && wcscmp(argv[1], L"--recover") == 0;
    run.phase = run.recovery ? "recovery" : "primary"; run.handles_ok = 1;
    run.active_deadline = GetTickCount64() + ACTIVE_MS;
    if (argc != 5) { fail("ARGUMENTS", ERROR_INVALID_PARAMETER); goto finish; }
    if (!run.recovery) {
        watchdog = CreateThread(NULL, 0, controller_watchdog, NULL, 0, NULL);
        if (watchdog == NULL || !close_kernel(&watchdog, "controller_watchdog_thread")) goto failed;
    }
    if (!initialize_controller(argv[2], argv[3], argv[4])) goto failed;
    initialized = 1;
    if (!run.recovery && !remaining_until(run.active_deadline, 1)) { SetLastError(ERROR_TIMEOUT); goto failed; }
    if (run.recovery) {
        run.setup_valid = run.ledger.configuration_valid && run.ledger.identity_bound && run.ledger.profile_created
            && run.ledger.user_profile_absent_before && run.ledger.service_profile_absent_before;
    } else {
        stage = "FRESH_NAMES"; if (!fresh_names()) goto failed;
        if (!remaining_until(run.active_deadline, 1)) { SetLastError(ERROR_TIMEOUT); goto failed; }
        stage = "CREATE_ACCOUNT"; if (!create_account()) goto failed;
        if (!remaining_until(run.active_deadline, 1)) { SetLastError(ERROR_TIMEOUT); goto failed; }
        stage = "CREATE_SERVICE"; if (!create_service()) goto failed;
        if (!remaining_until(run.active_deadline, 1)) { SetLastError(ERROR_TIMEOUT); goto failed; }
        stage = "START_AND_BIND"; if (!start_and_bind()) goto failed;
        run.setup_valid = 1;
    }
    goto compensate;
failed:
    error = GetLastError(); fail(stage, error ? error : ERROR_INVALID_DATA);
compensate:
    if (initialized && run.ownership_valid && run.ledger_ready) complete = cleanup();
finish:
    (void)close_kernel(&watchdog, "controller_watchdog_thread_final");
    (void)close_kernel(&run.process, "service_process_final");
    (void)close_service(&run.service, "owned_service_final");
    (void)close_service(&run.manager, "scm_manager_final");
    complete = complete && run.handles_ok && run.process == NULL && run.service == NULL && run.manager == NULL;
    emit("{\"event\":\"profile_isolation_result\",\"phase\":\"%s\",\"schema_version\":1,\"setup_valid\":%s,\"identity_bound\":%s,"
        "\"profile_created\":%s,\"service_exit_confirmed\":%s,\"handles_closed\":%s,\"service_absent\":%s,"
        "\"service_profile_deleted\":%s,\"service_hku_absent\":%s,\"service_profile_list_absent\":%s,\"account_absent\":%s,"
        "\"dormant_profile_absent\":%s,\"cleanup_complete\":%s,\"delete_attempted\":%s,\"delete_attempts\":%lu,"
        "\"delete_first_error\":%lu,\"delete_error\":%lu,\"delete_elapsed_ms\":%llu,\"cleanup_elapsed_ms\":%llu,"
        "\"failure_stage\":%s%s%s,\"failure_error\":%lu,\"original_luid_status\":\"UNOBSERVED\"}\n", run.phase,
        truth(run.setup_valid), truth(run.ledger.identity_bound), truth(run.ledger.profile_created), truth(run.exit_confirmed),
        truth(run.handles_ok && run.process == NULL && run.service == NULL && run.manager == NULL), truth(run.service_absent),
        truth(run.delete_succeeded), truth(run.after_hku_absent), truth(run.after_list_absent), truth(run.account_absent),
        truth(run.dormant_absent), truth(complete), truth(run.delete_attempted), run.delete_attempts, run.delete_first_error,
        run.delete_error, run.delete_elapsed, run.cleanup_elapsed, run.failure_stage == NULL ? "" : "\"",
        run.failure_stage == NULL ? "null" : run.failure_stage, run.failure_stage == NULL ? "" : "\"", run.failure_error);
    return run.setup_valid && run.ledger.identity_bound && run.ledger.profile_created && complete && run.failure_stage == NULL ? 0 : 1;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc == 3 && wcscmp(argv[1], L"--service") == 0) return service_mode(argv[2]);
    if (argc >= 2 && (wcscmp(argv[1], L"--run") == 0 || wcscmp(argv[1], L"--recover") == 0)) return controller_mode(argc, argv);
    return 2;
}
