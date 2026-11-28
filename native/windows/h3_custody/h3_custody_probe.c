#include "h3_custody.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* Public byte frame, deliberately not a NUL-terminated C string. */
const BYTE custody_control[CUSTODY_CONTROL_BYTES] = {
    'H', '3', '_', 'R', '7', 'B', '1', 'A', '_', 'C', 'O', 'N', 'T', 'R', 'O', 'L',
    '_', 'P', 'U', 'B', 'L', 'I', 'C', '_', 'B', 'Y', 'T', 'E', 'S', '_', '3', '2'
};

typedef struct CUSTODY_RIGHT {
    const char *name;
    DWORD mask;
} CUSTODY_RIGHT;

static const CUSTODY_RIGHT file_rights[] = {
    {"FILE_WRITE_DATA", FILE_WRITE_DATA},
    {"FILE_APPEND_DATA", FILE_APPEND_DATA},
    {"DELETE", DELETE},
    {"WRITE_DAC", WRITE_DAC},
    {"WRITE_OWNER", WRITE_OWNER}
};

static const CUSTODY_RIGHT directory_rights[] = {
    {"FILE_ADD_FILE", FILE_ADD_FILE},
    {"FILE_DELETE_CHILD", FILE_DELETE_CHILD},
    {"DELETE", DELETE},
    {"WRITE_DAC", WRITE_DAC},
    {"WRITE_OWNER", WRITE_OWNER}
};

static const CUSTODY_RIGHT process_rights[] = {
    {"PROCESS_VM_READ", PROCESS_VM_READ},
    {"PROCESS_VM_WRITE", PROCESS_VM_WRITE},
    {"PROCESS_VM_OPERATION", PROCESS_VM_OPERATION},
    {"PROCESS_CREATE_THREAD", PROCESS_CREATE_THREAD},
    {"PROCESS_DUP_HANDLE", PROCESS_DUP_HANDLE},
    {"PROCESS_CREATE_PROCESS", PROCESS_CREATE_PROCESS},
    {"WRITE_DAC", WRITE_DAC},
    {"WRITE_OWNER", WRITE_OWNER},
    {"PROCESS_TERMINATE", PROCESS_TERMINATE}
};

int custody_hash_file(const wchar_t *path, BYTE digest[32], ULONGLONG *bytes)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BY_HANDLE_FILE_INFORMATION info;
    LARGE_INTEGER length;
    BYTE buffer[16384];
    DWORD read_count = 0;
    ULONGLONG total = 0;
    int ok = 0;

    if (bytes == NULL || digest == NULL) return 0;
    *bytes = 0;
    file = CreateFileW(path, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) goto done;
    if (!GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT |
            FILE_ATTRIBUTE_DIRECTORY)) != 0 ||
        !GetFileSizeEx(file, &length) || length.QuadPart < 0 ||
        (ULONGLONG)length.QuadPart > CUSTODY_MAX_FILE_BYTES) goto done;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
            NULL, 0) < 0 ||
        BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0) < 0) goto done;
    for (;;) {
        if (!ReadFile(file, buffer, (DWORD)sizeof(buffer), &read_count, NULL))
            goto done;
        if (read_count == 0) break;
        total += read_count;
        if (total > CUSTODY_MAX_FILE_BYTES ||
            BCryptHashData(hash, buffer, read_count, 0) < 0) goto done;
    }
    if (total != (ULONGLONG)length.QuadPart ||
        BCryptFinishHash(hash, digest, 32, 0) < 0) goto done;
    *bytes = total;
    ok = 1;
done:
    if (hash != NULL) BCryptDestroyHash(hash);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    return ok;
}

/* Reports contain only fixed labels, counters, hashes and numeric OS results.
 * Paths/argv/environment are never interpolated into JSON. */
static int report_line(HANDLE report, const char *format, ...)
{
    char buffer[1536];
    va_list args;
    int length;
    DWORD written = 0;
    va_start(args, format);
    length = vsnprintf_s(buffer, sizeof(buffer), _TRUNCATE, format, args);
    va_end(args);
    if (length <= 0 || (size_t)length >= sizeof(buffer)) return 0;
    return WriteFile(report, buffer, (DWORD)length, &written, NULL) &&
        written == (DWORD)length;
}

static const char *actor_name(const wchar_t *argument)
{
    if (wcscmp(argument, L"ordinary") == 0) return "ordinary";
    if (wcscmp(argument, L"appcontainer") == 0) return "appcontainer";
    return NULL;
}

static HANDLE new_report(const wchar_t *path)
{
    return CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
}

static int write_control(HANDLE report, const char *actor, const char *phase,
    const wchar_t *directory)
{
    wchar_t path[CUSTODY_PATH_CHARS];
    HANDLE file = INVALID_HANDLE_VALUE;
    BYTE readback[CUSTODY_CONTROL_BYTES + 1u];
    BYTE digest[32];
    DWORD written = 0;
    DWORD read_count = 0;
    DWORD error = ERROR_SUCCESS;
    char hex[65] = "";
    int ok = 0;

    if (swprintf_s(path, CUSTODY_PATH_CHARS, L"%ls\\%hs-%hs.bin",
            directory, actor, phase) < 0) return 0;
    file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        goto done;
    }
    if (!WriteFile(file, custody_control, CUSTODY_CONTROL_BYTES, &written, NULL) ||
        written != CUSTODY_CONTROL_BYTES || !FlushFileBuffers(file) ||
        SetFilePointer(file, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER ||
        !ReadFile(file, readback, (DWORD)sizeof(readback), &read_count, NULL)) {
        error = GetLastError();
        goto done;
    }
    if (read_count != CUSTODY_CONTROL_BYTES ||
        memcmp(readback, custody_control, CUSTODY_CONTROL_BYTES) != 0 ||
        !lab_sha256(readback, CUSTODY_CONTROL_BYTES, digest)) {
        error = ERROR_INVALID_DATA;
        goto done;
    }
    lab_hex(digest, 32, hex);
    ok = 1;
done:
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    if (!report_line(report,
            "{\"event\":\"control_write\",\"actor\":\"%s\",\"phase\":\"%s\","
            "\"pid\":%lu,\"bytes\":%lu,\"sha256\":\"%s\","
            "\"win32_error\":%lu,\"passed\":%s}\n",
            actor, phase, (unsigned long)GetCurrentProcessId(),
            (unsigned long)read_count, hex, (unsigned long)error,
            ok ? "true" : "false")) return 0;
    return ok;
}

static int read_control(HANDLE report, const char *actor, const char *object,
    const wchar_t *path, ULONGLONG expected_bytes)
{
    BYTE digest[32];
    ULONGLONG bytes = 0;
    char hex[65] = "";
    int ok = custody_hash_file(path, digest, &bytes);
    if (ok) {
        lab_hex(digest, 32, hex);
        ok = bytes > 0 && (expected_bytes == 0 || bytes == expected_bytes);
    }
    if (!report_line(report,
            "{\"event\":\"file_read\",\"actor\":\"%s\",\"object\":\"%s\","
            "\"pid\":%lu,\"bytes\":%llu,\"sha256\":\"%s\",\"passed\":%s}\n",
            actor, object, (unsigned long)GetCurrentProcessId(),
            (unsigned long long)bytes, hex, ok ? "true" : "false")) return 0;
    return ok;
}

static int file_attempt(HANDLE report, const char *actor, int restricted,
    const char *object, const wchar_t *path, int directory,
    const CUSTODY_RIGHT *right)
{
    HANDLE opened;
    DWORD error;
    int allowed;
    int passed;
    const char *result;

    SetLastError(ERROR_SUCCESS);
    opened = CreateFileW(path, right->mask,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT |
            (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), NULL);
    allowed = opened != INVALID_HANDLE_VALUE;
    error = allowed ? ERROR_SUCCESS : GetLastError();
    if (allowed) CloseHandle(opened);
    passed = restricted ? (!allowed && error == ERROR_ACCESS_DENIED) : allowed;
    result = allowed ? "ALLOWED" :
        (error == ERROR_ACCESS_DENIED ? "DENIED" : "ERROR");
    if (!report_line(report,
            "{\"event\":\"file_right\",\"actor\":\"%s\",\"object\":\"%s\","
            "\"pid\":%lu,\"right\":\"%s\",\"desired_access\":%lu,"
            "\"result\":\"%s\",\"win32_error\":%lu,\"passed\":%s}\n",
            actor, object, (unsigned long)GetCurrentProcessId(), right->name,
            (unsigned long)right->mask, result, (unsigned long)error,
            passed ? "true" : "false")) return 0;
    return passed;
}

static int ancestor_attempt(HANDLE report, unsigned int depth,
    const char *path_hash, const wchar_t *path, const CUSTODY_RIGHT *right)
{
    HANDLE opened;
    DWORD error;
    int allowed;
    int passed;
    SetLastError(ERROR_SUCCESS);
    opened = CreateFileW(path, right->mask,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        NULL);
    allowed = opened != INVALID_HANDLE_VALUE;
    error = allowed ? ERROR_SUCCESS : GetLastError();
    if (allowed) CloseHandle(opened);
    passed = !allowed && error == ERROR_ACCESS_DENIED;
    if (!report_line(report,
            "{\"event\":\"ancestor_right\",\"actor\":\"appcontainer\","
            "\"pid\":%lu,\"ancestor_depth\":%u,\"path_sha256\":\"%s\","
            "\"right\":\"%s\",\"desired_access\":%lu,\"result\":\"%s\","
            "\"win32_error\":%lu,\"passed\":%s}\n",
            (unsigned long)GetCurrentProcessId(), depth, path_hash, right->name,
            (unsigned long)right->mask, allowed ? "ALLOWED" :
                (error == ERROR_ACCESS_DENIED ? "DENIED" : "ERROR"),
            (unsigned long)error, passed ? "true" : "false")) return 0;
    return passed;
}

/* A protected leaf/root can still be replaced through a writable ancestor.
 * Probe actual opens all the way to the drive root; the parent independently
 * establishes that these exact ancestor objects exist and are not reparses. */
static int ancestor_controls(HANDLE report, const wchar_t *fixture,
    unsigned int *count, unsigned int *tested, unsigned int *passed)
{
    wchar_t path[CUSTODY_PATH_CHARS];
    DWORD length = GetFullPathNameW(fixture, CUSTODY_PATH_CHARS, path, NULL);
    size_t index;
    int at_root = 0;
    *count = 0;
    *tested = 0;
    *passed = 0;
    if (length < 4 || length >= CUSTODY_PATH_CHARS ||
        path[1] != L':' || path[2] != L'\\' ||
        !((path[0] >= L'A' && path[0] <= L'Z') ||
          (path[0] >= L'a' && path[0] <= L'z')) ||
        wcscmp(path, fixture) != 0 || path[length - 1] == L'\\') return 0;
    while (!at_root) {
        wchar_t *separator = wcsrchr(path, L'\\');
        BYTE digest[32];
        char hex[65];
        if (separator == NULL || separator < path + 2 ||
            *count >= CUSTODY_MAX_ANCESTORS) return 0;
        if (separator == path + 2) {
            path[3] = L'\0';
            at_root = 1;
        } else {
            *separator = L'\0';
        }
        if (!lab_sha256((const BYTE *)path,
                (ULONG)(wcslen(path) * sizeof(wchar_t)), digest)) return 0;
        lab_hex(digest, 32, hex);
        for (index = 0; index < ARRAYSIZE(directory_rights); ++index) {
            ++*tested;
            if (ancestor_attempt(report, *count, hex, path,
                    &directory_rights[index])) ++*passed;
        }
        ++*count;
    }
    return *count > 0 && *tested == *passed;
}

static int finish_probe(HANDLE report, const char *actor, const char *phase,
    unsigned int tested, unsigned int passed, unsigned int reads,
    unsigned int writes, unsigned int ancestors, unsigned int ancestor_tested,
    unsigned int ancestor_passed, int ok)
{
    int emitted = report_line(report,
        "{\"event\":\"probe_summary\",\"actor\":\"%s\",\"phase\":\"%s\","
        "\"pid\":%lu,\"rights_tested\":%u,\"rights_passed\":%u,"
        "\"read_controls\":%u,\"write_controls\":%u,"
        "\"ancestor_count\":%u,\"ancestor_rights_tested\":%u,"
        "\"ancestor_rights_passed\":%u,\"status\":\"%s\","
        "\"classification\":\"%s\",\"production_admitted\":false}\n",
        actor, phase, (unsigned long)GetCurrentProcessId(), tested, passed,
        reads, writes, ancestors, ancestor_tested, ancestor_passed,
        ok ? "PASS" : "FAIL",
        strcmp(actor, "ordinary") == 0 ? "EXPECTED_ALLOWED_CHARACTERIZATION" :
            "BOUNDED_APPCONTAINER_ACCESS_CHECK");
    int flushed = FlushFileBuffers(report) != 0;
    CloseHandle(report);
    return ok && emitted && flushed ? 0 : 1;
}

int custody_probe_files(int argc, wchar_t **argv)
{
    const char *actor;
    HANDLE report;
    int restricted;
    unsigned int tested = 0;
    unsigned int passed = 0;
    unsigned int reads = 0;
    unsigned int writes = 0;
    unsigned int ancestors = 0;
    unsigned int ancestor_tested = 0;
    unsigned int ancestor_passed = 0;
    int ancestry_ok = 1;
    size_t index;

    if (argc != 9 || (actor = actor_name(argv[2])) == NULL) return 2;
    restricted = strcmp(actor, "appcontainer") == 0;
    report = new_report(argv[8]);
    if (report == INVALID_HANDLE_VALUE) return 3;
    if (write_control(report, actor, "files", argv[7])) ++writes;
    if (read_control(report, actor, "pin", argv[3], LAB_PUBLIC_BYTES)) ++reads;
    if (read_control(report, actor, "verifier", argv[4], 0)) ++reads;
    for (index = 0; index < ARRAYSIZE(file_rights); ++index) {
        ++tested;
        if (file_attempt(report, actor, restricted, "pin", argv[3], 0,
                &file_rights[index])) ++passed;
        ++tested;
        if (file_attempt(report, actor, restricted, "verifier", argv[4], 0,
                &file_rights[index])) ++passed;
    }
    for (index = 0; index < ARRAYSIZE(directory_rights); ++index) {
        ++tested;
        if (file_attempt(report, actor, restricted, "trusted_dir", argv[5], 1,
                &directory_rights[index])) ++passed;
        ++tested;
        if (file_attempt(report, actor, restricted, "fixture_root", argv[6], 1,
                &directory_rights[index])) ++passed;
    }
    if (restricted)
        ancestry_ok = ancestor_controls(report, argv[6], &ancestors,
            &ancestor_tested, &ancestor_passed);
    return finish_probe(report, actor, "files", tested, passed, reads, writes,
        ancestors, ancestor_tested, ancestor_passed,
        tested == CUSTODY_FILE_RIGHTS && tested == passed && reads == 2 &&
            writes == 1 && ancestry_ok);
}

static int parse_pid(const wchar_t *text, DWORD *pid)
{
    wchar_t *end = NULL;
    unsigned long value;
    const wchar_t *cursor;
    if (*text == L'\0') return 0;
    for (cursor = text; *cursor != L'\0'; ++cursor)
        if (*cursor < L'0' || *cursor > L'9') return 0;
    errno = 0;
    value = wcstoul(text, &end, 10);
    if (errno != 0 || end == text || *end != L'\0' || value == 0) return 0;
    *pid = (DWORD)value;
    return 1;
}

static int process_attempt(HANDLE report, const char *actor, int restricted,
    const char *object, DWORD target_pid, const CUSTODY_RIGHT *right)
{
    HANDLE opened;
    DWORD error;
    int allowed;
    int passed;
    const char *result;
    SetLastError(ERROR_SUCCESS);
    opened = OpenProcess(right->mask, FALSE, target_pid);
    allowed = opened != NULL;
    error = allowed ? ERROR_SUCCESS : GetLastError();
    if (allowed) CloseHandle(opened);
    passed = restricted ? (!allowed && error == ERROR_ACCESS_DENIED) : allowed;
    result = allowed ? "ALLOWED" :
        (error == ERROR_ACCESS_DENIED ? "DENIED" : "ERROR");
    if (!report_line(report,
            "{\"event\":\"process_right\",\"actor\":\"%s\",\"object\":\"%s\","
            "\"pid\":%lu,\"target_pid\":%lu,\"right\":\"%s\","
            "\"desired_access\":%lu,\"result\":\"%s\",\"win32_error\":%lu,\"passed\":%s}\n",
            actor, object, (unsigned long)GetCurrentProcessId(),
            (unsigned long)target_pid, right->name, (unsigned long)right->mask,
            result, (unsigned long)error, passed ? "true" : "false")) return 0;
    return passed;
}

int custody_probe_processes(int argc, wchar_t **argv)
{
    const char *actor;
    HANDLE report;
    DWORD broker_pid = 0;
    DWORD verifier_pid = 0;
    int restricted;
    unsigned int tested = 0;
    unsigned int passed = 0;
    unsigned int writes = 0;
    size_t index;
    if (argc != 7 || (actor = actor_name(argv[2])) == NULL ||
        !parse_pid(argv[3], &broker_pid) || !parse_pid(argv[4], &verifier_pid) ||
        broker_pid == verifier_pid) return 2;
    restricted = strcmp(actor, "appcontainer") == 0;
    report = new_report(argv[6]);
    if (report == INVALID_HANDLE_VALUE) return 3;
    if (write_control(report, actor, "processes", argv[5])) ++writes;
    for (index = 0; index < ARRAYSIZE(process_rights); ++index) {
        ++tested;
        if (process_attempt(report, actor, restricted, "broker", broker_pid,
                &process_rights[index])) ++passed;
        ++tested;
        if (process_attempt(report, actor, restricted, "verifier", verifier_pid,
                &process_rights[index])) ++passed;
    }
    return finish_probe(report, actor, "processes", tested, passed, 0, writes, 0, 0, 0,
        tested == CUSTODY_PROCESS_RIGHTS && tested == passed && writes == 1);
}
