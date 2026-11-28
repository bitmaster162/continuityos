/* Measured standard-user probes. Opens observe access; they never exercise
 * an unexpectedly granted mutation/injection/service-control operation. */
#include "h3_service_custody.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strsafe.h>
#include <wchar.h>
#include <winsvc.h>

const BYTE h3s_control[H3S_CONTROL_BYTES] = {
    'H', '3', '_', 'R', '7', 'B', '1', 'B', '_', 'C', 'O', 'N', 'T', 'R', 'O', 'L',
    '_', 'P', 'U', 'B', 'L', 'I', 'C', '_', 'B', 'Y', 'T', 'E', 'S', '_', '3', '2'
};

typedef struct ProbeRight { const char *name; DWORD mask; } ProbeRight;
static const ProbeRight file_rights[] = {
    {"FILE_WRITE_DATA", FILE_WRITE_DATA}, {"FILE_APPEND_DATA", FILE_APPEND_DATA},
    {"DELETE", DELETE}, {"WRITE_DAC", WRITE_DAC}, {"WRITE_OWNER", WRITE_OWNER}
};
static const ProbeRight directory_rights[] = {
    {"FILE_ADD_FILE", FILE_ADD_FILE}, {"FILE_DELETE_CHILD", FILE_DELETE_CHILD},
    {"DELETE", DELETE}, {"WRITE_DAC", WRITE_DAC}, {"WRITE_OWNER", WRITE_OWNER}
};
static const ProbeRight process_rights[] = {
    {"PROCESS_VM_READ", PROCESS_VM_READ}, {"PROCESS_VM_WRITE", PROCESS_VM_WRITE},
    {"PROCESS_VM_OPERATION", PROCESS_VM_OPERATION},
    {"PROCESS_CREATE_THREAD", PROCESS_CREATE_THREAD},
    {"PROCESS_DUP_HANDLE", PROCESS_DUP_HANDLE},
    {"PROCESS_CREATE_PROCESS", PROCESS_CREATE_PROCESS},
    {"WRITE_DAC", WRITE_DAC}, {"WRITE_OWNER", WRITE_OWNER},
    {"PROCESS_TERMINATE", PROCESS_TERMINATE}
};
static const ProbeRight service_rights[] = {
    {"SERVICE_CHANGE_CONFIG", SERVICE_CHANGE_CONFIG},
    {"SERVICE_START", SERVICE_START}, {"SERVICE_STOP", SERVICE_STOP},
    {"SERVICE_PAUSE_CONTINUE", SERVICE_PAUSE_CONTINUE},
    {"SERVICE_USER_DEFINED_CONTROL", SERVICE_USER_DEFINED_CONTROL},
    {"DELETE", DELETE}, {"WRITE_DAC", WRITE_DAC}, {"WRITE_OWNER", WRITE_OWNER}
};

typedef struct Probe {
    HANDLE report;
    const char *phase;
    DWORD pid;
    unsigned int fixed_tested, fixed_passed;
    unsigned int ancestors, ancestor_tested, ancestor_passed;
    unsigned int positive_tested, positive_passed;
    unsigned int reads, writes, queries;
    int ok;
} Probe;

int h3s_hash_file(const wchar_t *path, BYTE digest[32], ULONGLONG *bytes)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BY_HANDLE_FILE_INFORMATION info;
    LARGE_INTEGER length;
    BYTE buffer[16384];
    DWORD count = 0, error = ERROR_INVALID_DATA;
    ULONGLONG total = 0;
    int ok = 0;
    if (bytes == NULL || digest == NULL) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    *bytes = 0;
    file = CreateFileW(path, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) { error = GetLastError(); goto done; }
    if (!GetFileInformationByHandle(file, &info) || !GetFileSizeEx(file, &length)) {
        error = GetLastError(); goto done;
    }
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            || length.QuadPart < 0 || (ULONGLONG)length.QuadPart > H3S_MAX_FILE_BYTES) goto done;
    /* Non-Win32 hashing/format failures map to this wrapper's INVALID_DATA.
     * File API failures retain their immediate Win32 error. This helper is
     * never used as an access-denial observation. */
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0
            || BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0) < 0) goto done;
    for (;;) {
        if (!ReadFile(file, buffer, (DWORD)sizeof(buffer), &count, NULL)) {
            error = GetLastError(); goto done;
        }
        if (count == 0) break;
        total += count;
        if (total > H3S_MAX_FILE_BYTES || BCryptHashData(hash, buffer, count, 0) < 0) goto done;
    }
    if (total != (ULONGLONG)length.QuadPart || BCryptFinishHash(hash, digest, 32, 0) < 0) goto done;
    *bytes = total; ok = 1;
done:
    if (hash != NULL) BCryptDestroyHash(hash);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    SetLastError(ok ? ERROR_SUCCESS : error);
    return ok;
}

static const char *probe_bool(int value) { return value ? "true" : "false"; }
static const char *outcome(int allowed, DWORD error)
{
    return allowed ? "ALLOWED" : (error == ERROR_ACCESS_DENIED ? "DENIED" : "ERROR");
}

/* Only fixed labels, counters and hexadecimal digests enter report JSON. */
static int emit(Probe *probe, const char *event, const char *format, ...)
{
    char body[2048], line[2560];
    int body_length, length;
    DWORD written = 0;
    va_list arguments;
    va_start(arguments, format);
    body_length = _vsnprintf_s(body, sizeof(body), _TRUNCATE, format, arguments);
    va_end(arguments);
    if (body_length <= 0 || (size_t)body_length >= sizeof(body)) { probe->ok = 0; return 0; }
    length = _snprintf_s(line, sizeof(line), _TRUNCATE,
        "{\"event\":\"%s\",\"actor\":\"standard\",\"phase\":\"%s\",\"pid\":%lu,%s}\n",
        event, probe->phase, (unsigned long)probe->pid, body);
    if (length <= 0 || (size_t)length >= sizeof(line)
            || !WriteFile(probe->report, line, (DWORD)length, &written, NULL)
            || written != (DWORD)length) { probe->ok = 0; return 0; }
    return 1;
}

static int join(wchar_t out[H3S_PATH_CHARS], const wchar_t *base, const wchar_t *leaf)
{
    return SUCCEEDED(StringCchPrintfW(out, H3S_PATH_CHARS, L"%s\\%s", base, leaf));
}

static int absolute(const wchar_t *input, wchar_t out[H3S_PATH_CHARS])
{
    DWORD length = GetFullPathNameW(input, H3S_PATH_CHARS, out, NULL);
    size_t index;
    if (length < 4 || length >= H3S_PATH_CHARS || out[1] != L':' || out[2] != L'\\'
            || wcscmp(input, out) != 0 || out[length - 1] == L'\\') return 0;
    for (index = 0; index < length; ++index)
        if (out[index] == L'"' || out[index] == L'\r' || out[index] == L'\n') return 0;
    return 1;
}

static int under(const wchar_t *child, const wchar_t *parent)
{
    size_t length = wcslen(parent);
    return wcslen(child) > length + 1 && _wcsnicmp(child, parent, length) == 0
        && child[length] == L'\\';
}

static int wide_hash(const wchar_t *value, char hex[65])
{
    BYTE digest[32];
    size_t length = wcslen(value);
    if (length > 16384 || !lab_sha256((const BYTE *)value,
            (ULONG)(length * sizeof(wchar_t)), digest)) return 0;
    lab_hex(digest, sizeof(digest), hex);
    return 1;
}

static int parse_pid(const wchar_t *text, DWORD *value)
{
    wchar_t *end = NULL;
    unsigned long number;
    const wchar_t *cursor;
    if (text[0] == L'\0') return 0;
    for (cursor = text; *cursor; ++cursor) if (*cursor < L'0' || *cursor > L'9') return 0;
    errno = 0; number = wcstoul(text, &end, 10);
    if (errno == ERANGE || end == text || *end != L'\0') return 0;
    *value = (DWORD)number; return 1;
}

static void file_attempt(Probe *probe, const char *object, const wchar_t *path,
    int directory, const ProbeRight *right, int positive,
    unsigned int ancestor_depth, const char *path_hash)
{
    HANDLE opened;
    DWORD error;
    int allowed, passed;
    SetLastError(ERROR_SUCCESS);
    opened = CreateFileW(path, right->mask,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), NULL);
    allowed = opened != INVALID_HANDLE_VALUE;
    error = allowed ? ERROR_SUCCESS : GetLastError();
    if (allowed) CloseHandle(opened);
    passed = positive ? allowed : (!allowed && error == ERROR_ACCESS_DENIED);
    if (positive) { ++probe->positive_tested; if (passed) ++probe->positive_passed; }
    else if (ancestor_depth) { ++probe->ancestor_tested; if (passed) ++probe->ancestor_passed; }
    else { ++probe->fixed_tested; if (passed) ++probe->fixed_passed; }
    if (!passed) probe->ok = 0;
    if (ancestor_depth) {
        (void)emit(probe, "ancestor_right",
            "\"ancestor_depth\":%u,\"path_sha256\":\"%s\",\"right\":\"%s\","
            "\"mask\":%lu,\"outcome\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
            ancestor_depth, path_hash, right->name, (unsigned long)right->mask,
            outcome(allowed, error), (unsigned long)error, probe_bool(passed));
    } else {
        (void)emit(probe, positive ? "control_right" : "file_right",
            "\"object\":\"%s\",\"right\":\"%s\",\"mask\":%lu,"
            "\"outcome\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
            object, right->name, (unsigned long)right->mask,
            outcome(allowed, error), (unsigned long)error, probe_bool(passed));
    }
}

static void file_set(Probe *probe, const char *object, const wchar_t *path, int directory, int positive)
{
    size_t index;
    const ProbeRight *rights = directory ? directory_rights : file_rights;
    for (index = 0; index < ARRAYSIZE(file_rights); ++index)
        file_attempt(probe, object, path, directory, &rights[index], positive, 0, NULL);
}

static int ancestors(Probe *probe, const wchar_t *root)
{
    wchar_t path[H3S_PATH_CHARS];
    int at_root = 0;
    if (FAILED(StringCchCopyW(path, ARRAYSIZE(path), root))) return 0;
    while (!at_root) {
        wchar_t *separator = wcsrchr(path, L'\\');
        char hex[65];
        DWORD attributes;
        size_t index;
        if (separator == NULL || separator < path + 2 || probe->ancestors >= H3S_MAX_ANCESTORS) return 0;
        if (separator == path + 2) { path[3] = L'\0'; at_root = 1; }
        else *separator = L'\0';
        attributes = GetFileAttributesW(path);
        if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)
                || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) || !wide_hash(path, hex)) return 0;
        ++probe->ancestors;
        for (index = 0; index < ARRAYSIZE(directory_rights); ++index)
            file_attempt(probe, NULL, path, 1, &directory_rights[index], 0, probe->ancestors, hex);
    }
    return probe->ancestors > 0;
}

static int read_file(Probe *probe, const char *object, const wchar_t *path, ULONGLONG expected_bytes)
{
    BYTE digest[32];
    char hex[65] = "";
    ULONGLONG bytes = 0;
    int ok = h3s_hash_file(path, digest, &bytes);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    if (ok) {
        lab_hex(digest, sizeof(digest), hex);
        ok = bytes > 0 && (expected_bytes == 0 || bytes == expected_bytes);
    }
    if (ok) ++probe->reads; else probe->ok = 0;
    return emit(probe, "file_read", "\"object\":\"%s\",\"bytes\":%llu,"
        "\"sha256\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
        object, (unsigned long long)bytes, hex, (unsigned long)error, probe_bool(ok)) && ok;
}

static int control(Probe *probe, const wchar_t *directory, wchar_t path[H3S_PATH_CHARS])
{
    wchar_t filename[32];
    HANDLE file = INVALID_HANDLE_VALUE;
    BYTE readback[H3S_CONTROL_BYTES + 1u], digest[32];
    char hex[65] = "";
    DWORD count = 0, written = 0, error = ERROR_SUCCESS;
    LARGE_INTEGER beginning;
    int ok = 0;
    beginning.QuadPart = 0;
    if (FAILED(StringCchPrintfW(filename, ARRAYSIZE(filename), L"%S.bin", probe->phase))
            || !join(path, directory, filename)) return 0;
    file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) { error = GetLastError(); goto done; }
    if (!WriteFile(file, h3s_control, H3S_CONTROL_BYTES, &written, NULL)
            || !FlushFileBuffers(file)
            || !SetFilePointerEx(file, beginning, NULL, FILE_BEGIN)
            || !ReadFile(file, readback, (DWORD)sizeof(readback), &count, NULL)) {
        error = GetLastError(); goto done;
    }
    if (written != H3S_CONTROL_BYTES || count != H3S_CONTROL_BYTES
            || memcmp(readback, h3s_control, H3S_CONTROL_BYTES) != 0
            || !lab_sha256(readback, H3S_CONTROL_BYTES, digest)) goto done;
    lab_hex(digest, sizeof(digest), hex); ok = 1;
done:
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (ok) ++probe->writes; else probe->ok = 0;
    return emit(probe, "control_write", "\"object\":\"control_file\",\"bytes\":%lu,"
        "\"sha256\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
        (unsigned long)count, hex, (unsigned long)error, probe_bool(ok)) && ok;
}

static void process_set(Probe *probe, const char *object, DWORD pid, int positive)
{
    size_t index;
    for (index = 0; index < ARRAYSIZE(process_rights); ++index) {
        const ProbeRight *right = &process_rights[index];
        HANDLE opened;
        DWORD error;
        int allowed, passed;
        SetLastError(ERROR_SUCCESS);
        opened = OpenProcess(right->mask, FALSE, pid);
        allowed = opened != NULL; error = allowed ? ERROR_SUCCESS : GetLastError();
        if (allowed) CloseHandle(opened);
        passed = positive ? allowed : (!allowed && error == ERROR_ACCESS_DENIED);
        if (positive) { ++probe->positive_tested; if (passed) ++probe->positive_passed; }
        else { ++probe->fixed_tested; if (passed) ++probe->fixed_passed; }
        if (!passed) probe->ok = 0;
        (void)emit(probe, positive ? "control_right" : "process_right",
            "\"object\":\"%s\",\"target_pid\":%lu,\"right\":\"%s\",\"mask\":%lu,"
            "\"outcome\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
            object, (unsigned long)pid, right->name, (unsigned long)right->mask,
            outcome(allowed, error), (unsigned long)error, probe_bool(passed));
    }
}

static void service_query(Probe *probe, SC_HANDLE manager, const wchar_t *name,
    const char *name_hash, DWORD expected_pid)
{
    SC_HANDLE service = NULL;
    QUERY_SERVICE_CONFIGW *config = NULL;
    SERVICE_STATUS_PROCESS status;
    DWORD bytes = 0, error = ERROR_SUCCESS, type = 0, start_type = 0;
    char start_hash[65] = "", binary_hash[65] = "";
    int ok = 0;
    ZeroMemory(&status, sizeof(status));
    service = OpenServiceW(manager, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    if (service == NULL) { error = GetLastError(); goto done; }
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE *)&status,
            (DWORD)sizeof(status), &bytes)) { error = GetLastError(); goto done; }
    (void)QueryServiceConfigW(service, NULL, 0, &bytes);
    error = GetLastError();
    if (error != ERROR_INSUFFICIENT_BUFFER || bytes == 0 || bytes > 65536u) goto done;
    config = (QUERY_SERVICE_CONFIGW *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
    if (config == NULL) { error = ERROR_NOT_ENOUGH_MEMORY; goto done; }
    if (!QueryServiceConfigW(service, config, bytes, &bytes)) { error = GetLastError(); goto done; }
    error = ERROR_SUCCESS;
    type = config->dwServiceType; start_type = config->dwStartType;
    if (config->lpServiceStartName == NULL || config->lpBinaryPathName == NULL
            || !wide_hash(config->lpServiceStartName, start_hash)
            || !wide_hash(config->lpBinaryPathName, binary_hash)) goto done;
    ok = status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId == expected_pid
        && status.dwServiceType == SERVICE_WIN32_OWN_PROCESS
        && type == SERVICE_WIN32_OWN_PROCESS && start_type == SERVICE_DEMAND_START;
done:
    if (config != NULL) HeapFree(GetProcessHeap(), 0, config);
    if (service != NULL) CloseServiceHandle(service);
    if (ok) ++probe->queries; else probe->ok = 0;
    (void)emit(probe, "service_query", "\"service_name_sha256\":\"%s\","
        "\"service_state\":%lu,\"service_pid\":%lu,\"service_type\":%lu,"
        "\"service_start_type\":%lu,\"start_name_sha256\":\"%s\","
        "\"binary_path_sha256\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
        name_hash, (unsigned long)status.dwCurrentState, (unsigned long)status.dwProcessId,
        (unsigned long)type, (unsigned long)start_type, start_hash, binary_hash,
        (unsigned long)error, probe_bool(ok));
}

static void diagnostic_number(char out[32], DWORD value, int observed)
{
    if (observed) (void)StringCchPrintfA(out, 32, "%lu", value);
    else (void)StringCchCopyA(out, 32, "null");
}

static void diagnostic_luid(char out[32], LUID value, int observed)
{
    if (observed) (void)StringCchPrintfA(out, 32, "\"%08lx:%08lx\"", (DWORD)value.HighPart, value.LowPart);
    else (void)StringCchCopyA(out, 32, "null");
}

/* Observation only: never impersonate, revert, or replace the real SCM call. */
static void observe_scm_thread_token(Probe *probe)
{
    HANDLE token = NULL;
    union { ULONGLONG alignment; BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } user_buffer;
    TOKEN_USER *user = (TOKEN_USER *)user_buffer.bytes;
    TOKEN_STATISTICS statistics;
    BYTE digest[32];
    DWORD open_error, query_error = ERROR_SUCCESS, close_error = ERROR_SUCCESS, bytes = 0, session = 0;
    DWORD saved_error = GetLastError(), tid = GetCurrentThreadId();
    int opened = 0, observed = 0, valid;
    char query_json[32], close_json[32], kind_json[32], level_json[32], session_json[32];
    char auth_json[32], token_json[32], modified_json[32], digest_hex[65], digest_json[68] = "null";
    const char *stage = "NOT_ATTEMPTED", *present;
    ZeroMemory(&user_buffer, sizeof(user_buffer)); ZeroMemory(&statistics, sizeof(statistics));
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) { open_error = GetLastError(); goto done; }
    opened = 1; open_error = ERROR_SUCCESS;
    stage = "TOKEN_USER";
    if (!GetTokenInformation(token, TokenUser, user_buffer.bytes, sizeof(user_buffer.bytes), &bytes)) {
        query_error = GetLastError(); goto done;
    }
    stage = "TOKEN_USER_VALIDATION";
    if (bytes < sizeof(TOKEN_USER) || bytes > sizeof(user_buffer.bytes) || !IsValidSid(user->User.Sid)) {
        query_error = ERROR_INVALID_DATA; goto done;
    }
    stage = "TOKEN_STATISTICS";
    if (!GetTokenInformation(token, TokenStatistics, &statistics, sizeof(statistics), &bytes)) {
        query_error = GetLastError(); goto done;
    }
    stage = "TOKEN_SESSION";
    if (!GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &bytes)) {
        query_error = GetLastError(); goto done;
    }
    stage = "TOKEN_USER_HASH";
    if (!lab_sha256(user->User.Sid, GetLengthSid(user->User.Sid), digest)) { query_error = ERROR_INVALID_DATA; goto done; }
    lab_hex(digest, sizeof(digest), digest_hex);
    (void)StringCchPrintfA(digest_json, ARRAYSIZE(digest_json), "\"%s\"", digest_hex);
    observed = 1; stage = "COMPLETE";
done:
    if (token != NULL && !CloseHandle(token)) close_error = GetLastError();
    present = opened ? "true" : (open_error == ERROR_NO_TOKEN ? "false" : "null");
    valid = (!opened && open_error == ERROR_NO_TOKEN) || (observed && close_error == ERROR_SUCCESS);
    diagnostic_number(query_json, query_error, opened);
    diagnostic_number(close_json, close_error, opened);
    diagnostic_number(kind_json, (DWORD)statistics.TokenType, observed);
    diagnostic_number(level_json, (DWORD)statistics.ImpersonationLevel, observed && statistics.TokenType == TokenImpersonation);
    diagnostic_number(session_json, session, observed);
    diagnostic_luid(auth_json, statistics.AuthenticationId, observed);
    diagnostic_luid(token_json, statistics.TokenId, observed);
    diagnostic_luid(modified_json, statistics.ModifiedId, observed);
    (void)emit(probe, "scm_thread_token", "\"thread_id\":%lu,\"open_as_self\":true,\"desired_access\":%lu,"
        "\"open_error\":%lu,\"present\":%s,\"query_error\":%s,\"query_stage\":\"%s\","
        "\"user_sid_sha256\":%s,\"token_type\":%s,\"impersonation_level\":%s,\"session_id\":%s,"
        "\"authentication_id\":%s,\"token_id\":%s,\"modified_id\":%s,\"close_error\":%s,"
        "\"diagnostic_only\":true,\"valid\":%s", tid, (DWORD)TOKEN_QUERY, open_error, present, query_json, stage,
        observed ? digest_json : "null", kind_json, level_json, session_json, auth_json, token_json, modified_json,
        close_json, probe_bool(valid));
    SetLastError(saved_error);
}

static void service_checks(Probe *probe, const wchar_t *name, DWORD service_pid)
{
    SC_HANDLE manager, requested;
    char name_hash[65];
    DWORD error;
    int allowed, passed;
    size_t index;
    if (!wide_hash(name, name_hash)) {
        probe->ok = 0;
        (void)emit(probe, "scm_connect", "\"object\":\"scm\",\"service_name_sha256\":null,"
            "\"name_hash_valid\":false,\"open_attempted\":false,\"mask\":%lu,"
            "\"outcome\":\"NOT_ATTEMPTED\",\"win32_error\":null,\"passed\":false",
            (unsigned long)SC_MANAGER_CONNECT);
        return;
    }
    observe_scm_thread_token(probe);
    SetLastError(ERROR_SUCCESS);
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    allowed = manager != NULL; error = allowed ? ERROR_SUCCESS : GetLastError();
    (void)emit(probe, "scm_connect", "\"object\":\"scm\",\"service_name_sha256\":\"%s\","
        "\"name_hash_valid\":true,\"open_attempted\":true,\"mask\":%lu,"
        "\"outcome\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
        name_hash, (unsigned long)SC_MANAGER_CONNECT, outcome(allowed, error),
        (unsigned long)error, probe_bool(allowed));
    if (!allowed) { probe->ok = 0; return; }
    service_query(probe, manager, name, name_hash, service_pid);
    for (index = 0; index < ARRAYSIZE(service_rights); ++index) {
        const ProbeRight *right = &service_rights[index];
        SetLastError(ERROR_SUCCESS);
        requested = OpenServiceW(manager, name, right->mask);
        allowed = requested != NULL; error = allowed ? ERROR_SUCCESS : GetLastError();
        if (allowed) CloseServiceHandle(requested);
        passed = !allowed && error == ERROR_ACCESS_DENIED;
        ++probe->fixed_tested; if (passed) ++probe->fixed_passed; else probe->ok = 0;
        (void)emit(probe, "service_right", "\"object\":\"service\","
            "\"service_name_sha256\":\"%s\",\"right\":\"%s\",\"mask\":%lu,"
            "\"outcome\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
            name_hash, right->name, (unsigned long)right->mask, outcome(allowed, error),
            (unsigned long)error, probe_bool(passed));
    }
    CloseServiceHandle(manager);
    SetLastError(ERROR_SUCCESS);
    requested = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    allowed = requested != NULL; error = allowed ? ERROR_SUCCESS : GetLastError();
    if (allowed) CloseServiceHandle(requested);
    passed = !allowed && error == ERROR_ACCESS_DENIED;
    ++probe->fixed_tested; if (passed) ++probe->fixed_passed; else probe->ok = 0;
    (void)emit(probe, "scm_right", "\"object\":\"scm\","
        "\"right\":\"SC_MANAGER_CREATE_SERVICE\",\"mask\":%lu,"
        "\"outcome\":\"%s\",\"win32_error\":%lu,\"passed\":%s",
        (unsigned long)SC_MANAGER_CREATE_SERVICE, outcome(allowed, error),
        (unsigned long)error, probe_bool(passed));
}

static void artifact_phase(Probe *probe, const wchar_t *root)
{
    static const struct { const char *object; const wchar_t *relative; int directory; } targets[] = {
        {"service_image", L"bin\\service.exe", 0},
        {"broker_image", L"bin\\broker.exe", 0},
        {"verifier_image", L"bin\\verifier.exe", 0},
        {"fixture_root", NULL, 1}, {"bin_dir", L"bin", 1},
        {"data_dir", L"data", 1}, {"run_dir", L"run", 1}
    };
    size_t index;
    for (index = 0; index < ARRAYSIZE(targets); ++index) {
        wchar_t path[H3S_PATH_CHARS];
        if (targets[index].relative == NULL) {
            if (FAILED(StringCchCopyW(path, ARRAYSIZE(path), root))) { probe->ok = 0; continue; }
        } else if (!join(path, root, targets[index].relative)) { probe->ok = 0; continue; }
        file_set(probe, targets[index].object, path, targets[index].directory, 0);
        if (!targets[index].directory) (void)read_file(probe, targets[index].object, path, 0);
    }
    if (!ancestors(probe, root)) probe->ok = 0;
}

static void pin_phase(Probe *probe, const wchar_t *root)
{
    wchar_t pin[H3S_PATH_CHARS], verifier[H3S_PATH_CHARS];
    if (!join(pin, root, L"data\\pin.bin") || !join(verifier, root, L"bin\\verifier.exe")) {
        probe->ok = 0; return;
    }
    file_set(probe, "pin", pin, 0, 0);
    (void)read_file(probe, "pin", pin, LAB_PUBLIC_BYTES);
    (void)read_file(probe, "verifier_image", verifier, 0);
}

int h3s_probe_main(int argc, wchar_t **argv)
{
    Probe probe;
    wchar_t root[H3S_PATH_CHARS], directory[H3S_PATH_CHARS], report[H3S_PATH_CHARS];
    wchar_t control_path[H3S_PATH_CHARS];
    DWORD pids[4];
    size_t index, other;
    int artifacts, pin, processes, emitted, flushed;
    static const char *process_objects[] = {"controller", "service", "broker", "verifier"};
    if (argc != 11 || wcscmp(argv[1], L"--probe") != 0) return 90;
    artifacts = wcscmp(argv[2], L"artifacts") == 0;
    pin = wcscmp(argv[2], L"pin") == 0;
    processes = wcscmp(argv[2], L"processes") == 0;
    if (artifacts + pin + processes != 1 || !absolute(argv[3], root)
            || !absolute(argv[4], directory) || !absolute(argv[6], report)
            || !under(report, directory) || under(directory, root) || under(root, directory)
            || _wcsicmp(root, directory) == 0 || wcslen(argv[5]) < 8 || wcslen(argv[5]) > 64) return 90;
    for (index = 0; argv[5][index]; ++index) {
        wchar_t c = argv[5][index];
        if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z')
                || (c >= L'0' && c <= L'9') || c == L'_' || c == L'-')) return 90;
    }
    for (index = 0; index < ARRAYSIZE(pids); ++index)
        if (!parse_pid(argv[7 + index], &pids[index]) || pids[index] == GetCurrentProcessId()) return 90;
    if (pids[0] == 0 || (artifacts && (pids[1] || pids[2] || pids[3]))
            || (pin && (!pids[1] || !pids[2] || pids[3]))
            || (processes && (!pids[1] || !pids[2] || !pids[3]))) return 90;
    for (index = 0; index < ARRAYSIZE(pids); ++index)
        for (other = index + 1; other < ARRAYSIZE(pids); ++other)
            if (pids[index] != 0 && pids[index] == pids[other]) return 90;
    ZeroMemory(&probe, sizeof(probe));
    probe.pid = GetCurrentProcessId();
    probe.phase = artifacts ? "artifacts" : (pin ? "pin" : "processes");
    probe.report = CreateFileW(report, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (probe.report == INVALID_HANDLE_VALUE) return 91;
    probe.ok = 1;
    if (control(&probe, directory, control_path)) {
        if (!processes) {
            file_set(&probe, "control_file", control_path, 0, 1);
            file_set(&probe, "control_dir", directory, 1, 1);
        }
    } else probe.ok = 0;
    if (artifacts) artifact_phase(&probe, root);
    if (pin) pin_phase(&probe, root);
    if (processes) {
        process_set(&probe, "self_process", probe.pid, 1);
        for (index = 0; index < ARRAYSIZE(pids); ++index)
            process_set(&probe, process_objects[index], pids[index], 0);
        service_checks(&probe, argv[5], pids[1]);
    }
    if (probe.fixed_tested != (artifacts ? H3S_ARTIFACT_RIGHTS : (pin ? H3S_PIN_RIGHTS :
            H3S_PROCESS_RIGHTS + H3S_SERVICE_RIGHTS + H3S_SCM_RIGHTS))
            || probe.fixed_tested != probe.fixed_passed
            || probe.positive_tested != (processes ? 9u : 10u)
            || probe.positive_tested != probe.positive_passed
            || probe.reads != (artifacts ? 3u : (pin ? 2u : 0u))
            || probe.writes != 1 || probe.queries != (processes ? 1u : 0u)
            || probe.ancestor_tested != probe.ancestors * 5u
            || probe.ancestor_passed != probe.ancestor_tested
            || (artifacts && probe.ancestors == 0)) probe.ok = 0;
    emitted = emit(&probe, "probe_summary", "\"fixed_rights_tested\":%u,\"fixed_rights_passed\":%u,"
        "\"ancestor_count\":%u,\"ancestor_rights_tested\":%u,\"ancestor_rights_passed\":%u,"
        "\"positive_rights_tested\":%u,\"positive_rights_passed\":%u,"
        "\"read_controls\":%u,\"write_controls\":%u,\"service_queries\":%u,"
        "\"status\":\"%s\",\"production_admitted\":false",
        probe.fixed_tested, probe.fixed_passed, probe.ancestors, probe.ancestor_tested,
        probe.ancestor_passed, probe.positive_tested, probe.positive_passed, probe.reads,
        probe.writes, probe.queries, probe.ok ? "PASS" : "FAIL");
    flushed = FlushFileBuffers(probe.report) != 0;
    CloseHandle(probe.report);
    return probe.ok && emitted && flushed ? 0 : 1;
}
