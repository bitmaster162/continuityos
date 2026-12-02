/* C12: controlled two-worker AppContainer lifecycle measurements.
 * Disposable hosted CI only. This is not a production sandbox or service. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#elif _WIN32_WINNT < 0x0A00
#error The C12 lab requires Windows 10 or later SDK declarations.
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <userenv.h>
#include <sddl.h>
#include <aclapi.h>
#include <objbase.h>
#include <strsafe.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define PATH_CHARS 2048
#define ACTIVE_MS 45000ULL
#define HARD_MS 55000u
#define KILL_EXIT 49440u
#define ENTRY_MARKER_EXIT 49473u
#define PRECRT_MARKER_EXIT 49474u
#define ENTRY_WAIT_MS 6000u
#define DATA_BYTES 32u
#define FRAME_BYTES 336u

#pragma pack(push, 1)
typedef struct ProbeRow {
    DWORD target, operation, opened, io_ok, error, bytes;
    DWORD volume, index_high, index_low, content_match;
    BYTE path_digest[32];
} ProbeRow;

typedef struct Frame {
    char magic[4];
    DWORD version, length, task, pid, phase, count, command;
    BYTE nonce[16];
    ProbeRow rows[4];
} Frame;
#pragma pack(pop)
typedef char frame_size_must_be_336[(sizeof(Frame) == FRAME_BYTES) ? 1 : -1];
typedef char row_size_must_be_72[(sizeof(ProbeRow) == 72) ? 1 : -1];

typedef struct Token {
    BYTE user[SECURITY_MAX_SID_SIZE], package[SECURITY_MAX_SID_SIZE];
    DWORD integrity, capabilities, appcontainer, elevated, debug_enabled;
    int primary;
    char user_hash[65];
} Token;

typedef struct Snapshot {
    DWORD volume, high, low, links;
    BYTE path_digest[32], security[32], content[32];
    ULONGLONG bytes;
} Snapshot;

typedef struct Task {
    unsigned int index;
    PSID package;
    wchar_t profile[64], sid[256];
    PWSTR profile_folder;
    BYTE folder_digest[32];
    wchar_t data[PATH_CHARS], file[PATH_CHARS];
    wchar_t control[PATH_CHARS], reports[PATH_CHARS];
    HANDLE job;
    PROCESS_INFORMATION pi;
    FILETIME creation;
    Snapshot initial;
    int profile_created, process_created, cleanup_attempted, cleanup_ok;
} Task;

typedef struct Host {
    ULONGLONG start;
    LONG sequence;
    HANDLE finished, watchdog;
    Token token;
    Task tasks[2];
    wchar_t root[PATH_CHARS], evidence[PATH_CHARS], image[PATH_CHARS], worker_image[PATH_CHARS];
    wchar_t launch[PATH_CHARS], copied_image[PATH_CHARS], local_appdata[PATH_CHARS];
    wchar_t nonce_text[33];
    BYTE nonce[16], image_digest[32], worker_image_digest[32];
    char source[41], case_name[16];
    int root_created;
    int entry_probe, precrt_probe;
    unsigned int initial_probes, peer_probes;
    unsigned int entry_observations, marker_count;
} Host;

static Host host;
static int expected_sd(PSECURITY_DESCRIPTOR sd, int directory, int mode, unsigned int task, DWORD integrity);
static int verify_path_sd(const wchar_t *path, int directory, int mode, unsigned int task, DWORD integrity);

static const char *jb(int value) { return value ? "true" : "false"; }
static const char *task_name(unsigned int index) { return index == 0 ? "A" : "B"; }
static const wchar_t *task_wname(unsigned int index) { return index == 0 ? L"A" : L"B"; }

static void hex(const BYTE *data, size_t size, char *out)
{
    static const char alphabet[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < size; ++i) {
        out[2 * i] = alphabet[data[i] >> 4];
        out[2 * i + 1] = alphabet[data[i] & 15];
    }
    out[2 * size] = 0;
}

static int parse_hex(const wchar_t *text, size_t bytes, BYTE *out)
{
    size_t i;
    if (wcslen(text) != bytes * 2) return 0;
    for (i = 0; i < bytes; ++i) {
        unsigned int a, b;
        wchar_t x = text[2 * i], y = text[2 * i + 1];
        if (!((x >= L'0' && x <= L'9') || (x >= L'a' && x <= L'f'))
                || !((y >= L'0' && y <= L'9') || (y >= L'a' && y <= L'f'))) return 0;
        a = x <= L'9' ? (unsigned int)(x - L'0') : (unsigned int)(x - L'a' + 10);
        b = y <= L'9' ? (unsigned int)(y - L'0') : (unsigned int)(y - L'a' + 10);
        out[i] = (BYTE)((a << 4) | b);
    }
    return 1;
}

static int hash_bytes(const BYTE *data, DWORD length, BYTE digest[32])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BYTE *object = NULL;
    DWORD size = 0, got = 0;
    int ok = 0;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0
            || BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, (BYTE *)&size,
                sizeof(size), &got, 0) < 0 || got != sizeof(size) || size > 65536) goto done;
    object = HeapAlloc(GetProcessHeap(), 0, size);
    if (object == NULL || BCryptCreateHash(algorithm, &hash, object, size, NULL, 0, 0) < 0
            || BCryptHashData(hash, (BYTE *)data, length, 0) < 0
            || BCryptFinishHash(hash, digest, 32, 0) < 0) goto done;
    ok = 1;
done:
    if (hash != NULL) BCryptDestroyHash(hash);
    if (object != NULL) HeapFree(GetProcessHeap(), 0, object);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

static int path_hash(const wchar_t *path, BYTE digest[32])
{
    size_t chars = wcslen(path);
    return chars < PATH_CHARS && hash_bytes((const BYTE *)path, (DWORD)(chars * sizeof(wchar_t)), digest);
}

static void event(const char *name)
{
    printf("{\"event\":\"%s\",\"seq\":%ld", name, InterlockedIncrement(&host.sequence));
}

static void end_event(void) { fputs("}\n", stdout); fflush(stdout); }

static void error_event(const char *reason, DWORD code)
{
    event("error");
    printf(",\"reason\":\"%s\",\"win32_error\":%lu", reason, code);
    end_event();
}

static DWORD remaining(DWORD requested)
{
    ULONGLONG used = GetTickCount64() - host.start;
    ULONGLONG left;
    if (used >= ACTIVE_MS) return 0;
    left = ACTIVE_MS - used;
    return left < requested ? (DWORD)left : requested;
}

static DWORD WINAPI watchdog(void *unused)
{
    unsigned int i;
    DWORD result, code;
    (void)unused;
    result = WaitForSingleObject(host.finished, HARD_MS);
    code = result == WAIT_FAILED ? GetLastError() : ERROR_INVALID_DATA;
    if (result != WAIT_OBJECT_0) {
        for (i = 0; i < 2; ++i) {
            if (host.tasks[i].job != NULL) (void)TerminateJobObject(host.tasks[i].job, 95);
        }
        if (result == WAIT_TIMEOUT) error_event("HARD_DEADLINE", ERROR_TIMEOUT);
        else error_event("WATCHDOG_WAIT_FAILURE", code);
        ExitProcess(95);
    }
    return 0;
}

static int join(wchar_t *out, const wchar_t *parent, const wchar_t *leaf)
{
    return SUCCEEDED(StringCchPrintfW(out, PATH_CHARS, L"%s\\%s", parent, leaf));
}

static int absolute(const wchar_t *input, wchar_t *out)
{
    DWORD size = GetFullPathNameW(input, PATH_CHARS, out, NULL);
    DWORD i;
    if (size < 4 || size >= PATH_CHARS || out[1] != L':' || out[2] != L'\\') return 0;
    for (i = 0; i < size; ++i) {
        if (out[i] == L'"' || out[i] == L'\r' || out[i] == L'\n' || (i > 1 && out[i] == L':')) return 0;
    }
    while (size > 3 && out[size - 1] == L'\\') out[--size] = 0;
    return 1;
}

static int under(const wchar_t *path, const wchar_t *root)
{
    size_t count = wcslen(root);
    return _wcsnicmp(path, root, count) == 0 && path[count] == L'\\' && path[count + 1] != 0;
}

static int ordinary(const wchar_t *path, int absent_leaf)
{
    wchar_t part[PATH_CHARS];
    size_t i, length = wcslen(path);
    DWORD attributes, code;
    if (FAILED(StringCchCopyW(part, PATH_CHARS, path))) return 0;
    for (i = 3; i <= length; ++i) {
        wchar_t saved;
        if (i != 3 && i != length && part[i] != L'\\') continue;
        saved = part[i]; part[i] = 0;
        attributes = GetFileAttributesW(part);
        code = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
        part[i] = saved;
        if (attributes == INVALID_FILE_ATTRIBUTES)
            return absent_leaf && i == length && code == ERROR_FILE_NOT_FOUND;
        if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) return 0;
        if (i != length && !(attributes & FILE_ATTRIBUTE_DIRECTORY)) return 0;
        if (i == length && absent_leaf) return 0;
    }
    return 1;
}

static int absent(const wchar_t *path, DWORD *code)
{
    DWORD attributes = GetFileAttributesW(path);
    *code = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
    return attributes == INVALID_FILE_ATTRIBUTES
        && (*code == ERROR_FILE_NOT_FOUND || *code == ERROR_PATH_NOT_FOUND);
}

static int file_hash(const wchar_t *path, BYTE digest[32])
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BYTE *bytes = NULL;
    LARGE_INTEGER size;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD got = 0;
    int ok = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, &info)
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            || info.nNumberOfLinks != 1 || !GetFileSizeEx(file, &size)
            || size.QuadPart < 1 || size.QuadPart > 64LL * 1024 * 1024) goto done;
    bytes = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)size.QuadPart);
    if (bytes == NULL || !ReadFile(file, bytes, (DWORD)size.QuadPart, &got, NULL)
            || got != (DWORD)size.QuadPart || !hash_bytes(bytes, got, digest)) goto done;
    ok = 1;
done:
    if (bytes != NULL) HeapFree(GetProcessHeap(), 0, bytes);
    if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) ok = 0;
    return ok;
}

static void *token_info(HANDLE token, TOKEN_INFORMATION_CLASS kind)
{
    DWORD size = 0;
    void *result;
    (void)GetTokenInformation(token, kind, NULL, 0, &size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > 65536) return NULL;
    result = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (result != NULL && !GetTokenInformation(token, kind, result, size, &size)) {
        HeapFree(GetProcessHeap(), 0, result); result = NULL;
    }
    return result;
}

static int read_token_handle(HANDLE token, Token *out, DWORD *failure_stage)
{
    TOKEN_USER *user = NULL;
    TOKEN_MANDATORY_LABEL *label = NULL;
    TOKEN_APPCONTAINER_INFORMATION *package = NULL;
    TOKEN_GROUPS *caps = NULL;
    TOKEN_PRIVILEGES *privileges = NULL;
    TOKEN_ELEVATION elevation;
    TOKEN_TYPE type;
    LUID debug;
    DWORD size = 0, i;
    BYTE digest[32];
    int ok = 0;
#define READ_STAGE(value) do { if (failure_stage != NULL) *failure_stage = (value); } while (0)
    ZeroMemory(out, sizeof(*out));
    READ_STAGE(2);
    user = token_info(token, TokenUser);
    if (user == NULL) goto done;
    READ_STAGE(3);
    label = token_info(token, TokenIntegrityLevel);
    if (label == NULL) goto done;
    READ_STAGE(4);
    package = token_info(token, TokenAppContainerSid);
    if (package == NULL) goto done;
    READ_STAGE(5);
    caps = token_info(token, TokenCapabilities);
    if (caps == NULL) goto done;
    READ_STAGE(6);
    privileges = token_info(token, TokenPrivileges);
    if (privileges == NULL) goto done;
    READ_STAGE(7);
    if (!IsValidSid(user->User.Sid) || GetLengthSid(user->User.Sid) > sizeof(out->user)
            || !CopySid((DWORD)sizeof(out->user), out->user, user->User.Sid)
            || !IsValidSid(label->Label.Sid) || *GetSidSubAuthorityCount(label->Label.Sid) == 0) goto done;
    READ_STAGE(8);
    if (!GetTokenInformation(token, TokenType, &type, sizeof(type), &size)) goto done;
    READ_STAGE(9);
    if (!GetTokenInformation(token, TokenIsAppContainer, &out->appcontainer, sizeof(DWORD), &size)) goto done;
    READ_STAGE(10);
    if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)) goto done;
    READ_STAGE(11);
    if (!LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &debug)) goto done;
    out->primary = type == TokenPrimary;
    out->integrity = *GetSidSubAuthority(label->Label.Sid, (DWORD)*GetSidSubAuthorityCount(label->Label.Sid) - 1);
    out->capabilities = caps->GroupCount;
    out->elevated = elevation.TokenIsElevated;
    for (i = 0; i < privileges->PrivilegeCount; ++i) {
        LUID value = privileges->Privileges[i].Luid;
        if (value.LowPart == debug.LowPart && value.HighPart == debug.HighPart
                && (privileges->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED)) out->debug_enabled = 1;
    }
    READ_STAGE(12);
    if (!hash_bytes(out->user, GetLengthSid(out->user), digest)) goto done;
    hex(digest, 32, out->user_hash);
    READ_STAGE(13);
    if (package->TokenAppContainer != NULL) {
        if (!IsValidSid(package->TokenAppContainer) || GetLengthSid(package->TokenAppContainer) > sizeof(out->package)
                || !CopySid((DWORD)sizeof(out->package), out->package, package->TokenAppContainer)) goto done;
    } else if (out->appcontainer) goto done;
    ok = 1;
    READ_STAGE(0);
done:
    if (privileges != NULL) HeapFree(GetProcessHeap(), 0, privileges);
    if (caps != NULL) HeapFree(GetProcessHeap(), 0, caps);
    if (package != NULL) HeapFree(GetProcessHeap(), 0, package);
    if (label != NULL) HeapFree(GetProcessHeap(), 0, label);
    if (user != NULL) HeapFree(GetProcessHeap(), 0, user);
#undef READ_STAGE
    return ok;
}

static int read_token_diagnostic(HANDLE process, Token *out, DWORD *failure_stage)
{
    HANDLE token = NULL;
    int ok;
    if (failure_stage != NULL) *failure_stage = 1;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return 0;
    ok = read_token_handle(token, out, failure_stage);
    if (!CloseHandle(token)) {
        if (ok && failure_stage != NULL) *failure_stage = 14;
        ok = 0;
    }
    return ok;
}

static int read_token(HANDLE process, Token *out)
{
    return read_token_diagnostic(process, out, NULL);
}

static int prepare_launch_token(HANDLE *out)
{
    HANDLE original = NULL, filtered = NULL;
    Token observed;
    TOKEN_MANDATORY_LABEL label;
    BYTE medium[SECURITY_MAX_SID_SIZE];
    DWORD medium_size = sizeof(medium), code = ERROR_INVALID_DATA;
    const char *failure = "LAUNCH_TOKEN_OPEN";
    int ok = 0;
    *out = NULL;
    if (!OpenProcessToken(GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &original)) {
        code = GetLastError(); goto done;
    }
    failure = "LAUNCH_TOKEN_FILTER";
    if (!CreateRestrictedToken(original, LUA_TOKEN | DISABLE_MAX_PRIVILEGE,
            0, NULL, 0, NULL, 0, NULL, &filtered)) { code = GetLastError(); goto done; }
    failure = "LAUNCH_TOKEN_READBACK";
    if (!read_token_handle(filtered, &observed, NULL)) goto done;
    /* Only lower the new token; the caller's token is never modified. */
    if (observed.integrity > SECURITY_MANDATORY_MEDIUM_RID) {
        failure = "LAUNCH_TOKEN_LABEL";
        if (!CreateWellKnownSid(WinMediumLabelSid, NULL, medium, &medium_size)) {
            code = GetLastError(); goto done;
        }
        label.Label.Sid = medium;
        label.Label.Attributes = SE_GROUP_INTEGRITY;
        if (!SetTokenInformation(filtered, TokenIntegrityLevel, &label,
                (DWORD)sizeof(label) + medium_size)) { code = GetLastError(); goto done; }
        failure = "LAUNCH_TOKEN_READBACK";
        if (!read_token_handle(filtered, &observed, NULL)) goto done;
    }
    failure = "LAUNCH_TOKEN_CONTRACT";
    if (!observed.primary || observed.appcontainer || observed.capabilities != 0
            || !EqualSid(observed.user, host.token.user) || observed.elevated || observed.debug_enabled
            || observed.integrity < SECURITY_MANDATORY_LOW_RID
            || observed.integrity > SECURITY_MANDATORY_MEDIUM_RID) goto done;
    ok = 1;
done:
    if (original != NULL && !CloseHandle(original)) {
        if (ok) { failure = "LAUNCH_ORIGINAL_TOKEN_CLOSE"; code = GetLastError(); }
        ok = 0;
    }
    if (ok) { *out = filtered; filtered = NULL; }
    if (filtered != NULL && !CloseHandle(filtered)) {
        error_event("LAUNCH_FILTERED_TOKEN_CLOSE", GetLastError());
        ok = 0;
    }
    if (!ok) error_event(failure, code);
    return ok;
}

/* mode: 0 shared RX; 1 task RX; 2 task read/write; 3 task full report directory. */
static PSECURITY_DESCRIPTOR descriptor(int directory, int mode, unsigned int task, DWORD integrity)
{
    LPWSTR user = NULL;
    wchar_t text[4096], packages[2048];
    const wchar_t *flags = directory ? L"OICI" : L"";
    const wchar_t *rights = mode == 2 ? L"GRGW" : mode == 3 ? L"FA" : L"GRGX";
    PSECURITY_DESCRIPTOR result = NULL;
    if (!ConvertSidToStringSidW(host.token.user, &user)) return NULL;
    if (mode == 0) {
        if (FAILED(StringCchPrintfW(packages, ARRAYSIZE(packages),
                L"(A;%s;GRGX;;;%s)(A;%s;GRGX;;;%s)", flags, host.tasks[0].sid, flags, host.tasks[1].sid))) goto done;
    } else if (FAILED(StringCchPrintfW(packages, ARRAYSIZE(packages),
            L"(A;%s;%s;;;%s)", flags, rights, host.tasks[task].sid))) goto done;
    if (FAILED(StringCchPrintfW(text, ARRAYSIZE(text),
            L"O:%sD:P(A;%s;FA;;;SY)(A;%s;FA;;;%s)%sS:(ML;%s;NW;;;S-1-16-%lu)",
            user, flags, flags, user, packages, flags, integrity))) goto done;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1, &result, NULL)) result = NULL;
done:
    if (user != NULL) LocalFree(user);
    return result;
}

static int make_dir(const wchar_t *path, int mode, unsigned int task, DWORD integrity)
{
    PSECURITY_DESCRIPTOR sd = descriptor(1, mode, task, integrity);
    SECURITY_ATTRIBUTES sa;
    int ok;
    if (sd == NULL) return 0;
    ZeroMemory(&sa, sizeof(sa)); sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = sd;
    ok = CreateDirectoryW(path, &sa) != 0;
    LocalFree(sd);
    if (ok && _wcsicmp(path, host.root) == 0) host.root_created = 1;
    if (ok) ok = verify_path_sd(path, 1, mode, task, integrity);
    return ok;
}

static int apply_sd(const wchar_t *path, PSECURITY_DESCRIPTOR sd)
{
    PACL dacl = NULL, sacl = NULL;
    BOOL present, defaulted;
    if (sd == NULL || !GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present
            || !GetSecurityDescriptorSacl(sd, &present, &sacl, &defaulted) || !present) return 0;
    return SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
        host.token.user, NULL, dacl, sacl) == ERROR_SUCCESS;
}

static int write_new(const wchar_t *path, const void *bytes, DWORD length, PSECURITY_DESCRIPTOR sd)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE file;
    DWORD wrote = 0, code = ERROR_SUCCESS;
    int ok;
    ZeroMemory(&sa, sizeof(sa)); sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = sd;
    file = CreateFileW(path, GENERIC_WRITE, 0, sd == NULL ? NULL : &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(file, bytes, length, &wrote, NULL) && wrote == length && FlushFileBuffers(file);
    if (!ok) code = GetLastError();
    if (!CloseHandle(file)) { ok = 0; code = GetLastError(); }
    if (!ok) SetLastError(code == ERROR_SUCCESS ? ERROR_WRITE_FAULT : code);
    return ok;
}

static int atomic_frame(const wchar_t *path, const Frame *frame)
{
    wchar_t temporary[PATH_CHARS];
    if (FAILED(StringCchPrintfW(temporary, PATH_CHARS, L"%s.tmp", path))
            || !write_new(temporary, frame, sizeof(*frame), NULL)) return 0;
    /* Same-directory non-replacing rename publishes only a closed complete frame. */
    return MoveFileW(temporary, path) != 0;
}

/* 1 complete ordinary frame; 0 absent; -1 malformed/read failure. */
static int read_frame(const wchar_t *path, Frame *frame)
{
    HANDLE file;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD got = 0, code;
    int ok;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        code = GetLastError();
        return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND ? 0 : -1;
    }
    ok = GetFileInformationByHandle(file, &info)
        && !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        && info.nNumberOfLinks == 1 && info.nFileSizeHigh == 0 && info.nFileSizeLow == sizeof(*frame)
        && ReadFile(file, frame, sizeof(*frame), &got, NULL) && got == sizeof(*frame);
    if (!CloseHandle(file)) ok = 0;
    return ok ? 1 : -1;
}

static void init_frame(Frame *frame, const char magic[4], unsigned int task, DWORD pid,
        DWORD phase, DWORD count, DWORD command, const BYTE nonce[16])
{
    ZeroMemory(frame, sizeof(*frame));
    memcpy(frame->magic, magic, 4);
    frame->version = 1; frame->length = sizeof(*frame); frame->task = task;
    frame->pid = pid; frame->phase = phase; frame->count = count; frame->command = command;
    memcpy(frame->nonce, nonce, 16);
}

static int frame_valid(const Frame *frame, const char magic[4], unsigned int task, DWORD pid,
        DWORD phase, DWORD count, DWORD command, const BYTE nonce[16])
{
    ProbeRow empty;
    DWORD i;
    ZeroMemory(&empty, sizeof(empty));
    if (memcmp(frame->magic, magic, 4) != 0 || frame->version != 1 || frame->length != sizeof(*frame)
            || frame->task != task || frame->pid != pid || frame->phase != phase || frame->count != count
            || count > 4 || frame->command != command || memcmp(frame->nonce, nonce, 16) != 0) return 0;
    for (i = count; i < 4; ++i) if (memcmp(&frame->rows[i], &empty, sizeof(empty)) != 0) return 0;
    return 1;
}

static int save_report(Task *task, const wchar_t *leaf, const Frame *frame, BYTE digest[32])
{
    wchar_t name[64], target[PATH_CHARS];
    BYTE reread[32];
    if (FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"%s-%s", task_wname(task->index), leaf))
            || !join(target, host.evidence, name) || !hash_bytes((const BYTE *)frame, sizeof(*frame), digest)
            || !write_new(target, frame, sizeof(*frame), NULL) || !file_hash(target, reread)
            || memcmp(digest, reread, 32) != 0) return 0;
    return 1;
}

static int report_failure(const Task *task, DWORD phase, const char *reason)
{
    fprintf(stderr, "{\"schema\":\"continuityos.h3.task-lifecycle-failure/v1\","
        "\"kind\":\"report_wait\",\"task\":\"%s\",\"pid\":%lu,\"phase\":%lu,\"reason\":\"%s\"}\n",
        task_name(task->index), task->pi.dwProcessId, phase, reason);
    fflush(stderr);
    return 0;
}

static int wait_report(Task *task, const wchar_t *leaf, DWORD phase, DWORD count, DWORD command,
        Frame *out, BYTE digest[32], int wait)
{
    wchar_t path[PATH_CHARS];
    ULONGLONG start = GetTickCount64();
    if (!join(path, task->reports, leaf)) return report_failure(task, phase, "PATH_BUILD");
    for (;;) {
        int result = read_frame(path, out);
        if (result < 0) return report_failure(task, phase, "READ_OR_METADATA_FAILURE");
        if (result == 1) {
            if (!frame_valid(out, "C12R", task->index, task->pi.dwProcessId, phase, count, command, host.nonce))
                return report_failure(task, phase, "FRAME_BINDING_FAILURE");
            if (!save_report(task, leaf, out, digest)) return report_failure(task, phase, "SAVE_OR_HASH_FAILURE");
            return 1;
        }
        if (!wait) return report_failure(task, phase, "ABSENT_WITHOUT_WAIT");
        if (remaining(1) == 0) return report_failure(task, phase, "ACTIVE_BUDGET");
        if (GetTickCount64() - start >= 6000) return report_failure(task, phase, "REPORT_DEADLINE");
        if (WaitForSingleObject(task->pi.hProcess, 0) != WAIT_TIMEOUT)
            return report_failure(task, phase, "PROCESS_WAIT_NOT_TIMEOUT");
        Sleep(10);
    }
}

static int expected_sd(PSECURITY_DESCRIPTOR sd, int directory, int mode, unsigned int task, DWORD integrity)
{
    PSID owner = NULL;
    PACL dacl = NULL, sacl = NULL;
    BOOL present, defaulted;
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision, i, seen = 0, system_size = SECURITY_MAX_SID_SIZE;
    BYTE system[SECURITY_MAX_SID_SIZE];
    BYTE expected_flags = directory ? OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE : 0;
    GENERIC_MAPPING mapping = {FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, system, &system_size)
            || !GetSecurityDescriptorOwner(sd, &owner, &defaulted) || owner == NULL
            || !IsValidSid(owner) || !EqualSid(owner, host.token.user)
            || !GetSecurityDescriptorControl(sd, &control, &revision) || !(control & SE_DACL_PROTECTED)
            || !GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || dacl == NULL
            || dacl->AceCount != (mode == 0 ? 4 : 3)
            || !GetSecurityDescriptorSacl(sd, &present, &sacl, &defaulted) || !present || sacl == NULL || sacl->AceCount != 1) return 0;
    for (i = 0; i < dacl->AceCount; ++i) {
        ACCESS_ALLOWED_ACE *ace;
        PSID sid;
        DWORD marker, mask, expected;
        if (!GetAce(dacl, i, (void **)&ace) || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE
                || ace->Header.AceFlags != expected_flags) return 0;
        sid = (PSID)&ace->SidStart;
        if (!IsValidSid(sid)) return 0;
        if (EqualSid(sid, system)) { marker = 1; expected = FILE_ALL_ACCESS; }
        else if (EqualSid(sid, host.token.user)) { marker = 2; expected = FILE_ALL_ACCESS; }
        else if (mode == 0 && EqualSid(sid, host.tasks[0].package)) { marker = 4; expected = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE; }
        else if (mode == 0 && EqualSid(sid, host.tasks[1].package)) { marker = 8; expected = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE; }
        else if (mode != 0 && EqualSid(sid, host.tasks[task].package)) {
            marker = 4;
            expected = mode == 2 ? FILE_GENERIC_READ | FILE_GENERIC_WRITE
                : mode == 3 ? FILE_ALL_ACCESS : FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        }
        else return 0;
        mask = ace->Mask; MapGenericMask(&mask, &mapping);
        if ((seen & marker) || mask != expected) return 0;
        seen |= marker;
    }
    {
        SYSTEM_MANDATORY_LABEL_ACE *ace;
        PSID sid;
        if (!GetAce(sacl, 0, (void **)&ace) || ace->Header.AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE
                || ace->Header.AceFlags != expected_flags || ace->Mask != SYSTEM_MANDATORY_LABEL_NO_WRITE_UP) return 0;
        sid = (PSID)&ace->SidStart;
        if (!IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 1
                || *GetSidSubAuthority(sid, 0) != integrity) return 0;
    }
    return seen == (mode == 0 ? 15u : 7u);
}

static int verify_path_sd(const wchar_t *path, int directory, int mode, unsigned int task, DWORD integrity)
{
    HANDLE object = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info;
    PSECURITY_DESCRIPTOR sd = NULL;
    int ok = 0;
    object = CreateFileW(path, READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (object == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(object, &info)
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            || !!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != !!directory
            || (!directory && info.nNumberOfLinks != 1)
            || GetSecurityInfo(object, SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                NULL, NULL, NULL, NULL, &sd) != ERROR_SUCCESS
            || !expected_sd(sd, directory, mode, task, integrity)) goto done;
    ok = 1;
done:
    if (sd != NULL) LocalFree(sd);
    if (object != INVALID_HANDLE_VALUE && !CloseHandle(object)) ok = 0;
    return ok;
}

static int same_object(const Snapshot *a, const Snapshot *b)
{
    return a->volume == b->volume && a->high == b->high && a->low == b->low && a->links == b->links
        && a->bytes == b->bytes && memcmp(a->path_digest, b->path_digest, 32) == 0
        && memcmp(a->security, b->security, 32) == 0;
}

static int snapshot(Task *task, const char *phase, BYTE expected, int establish, int emit)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info;
    PSECURITY_DESCRIPTOR sd = NULL;
    BYTE bytes[DATA_BYTES], wanted[DATA_BYTES];
    Snapshot value;
    DWORD got = 0, status;
    char path_digest[65], security[65], content[65];
    int ok = 0;
    ZeroMemory(&value, sizeof(value));
    memset(wanted, expected, sizeof(wanted));
    if (!ordinary(task->file, 0)) goto done;
    file = CreateFileW(task->file, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file, &info)
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
            || info.nNumberOfLinks != 1 || info.nFileSizeHigh != 0 || info.nFileSizeLow != DATA_BYTES
            || !ReadFile(file, bytes, sizeof(bytes), &got, NULL) || got != DATA_BYTES
            || memcmp(bytes, wanted, sizeof(bytes)) != 0) goto done;
    status = GetSecurityInfo(file, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
        NULL, NULL, NULL, NULL, &sd);
    if (status != ERROR_SUCCESS || !expected_sd(sd, 0, 2, task->index, SECURITY_MANDATORY_LOW_RID)
            || !hash_bytes((BYTE *)sd, GetSecurityDescriptorLength(sd), value.security)
            || !hash_bytes(bytes, sizeof(bytes), value.content) || !path_hash(task->file, value.path_digest)) goto done;
    value.volume = info.dwVolumeSerialNumber; value.high = info.nFileIndexHigh;
    value.low = info.nFileIndexLow; value.bytes = DATA_BYTES; value.links = info.nNumberOfLinks;
    if (!establish && !same_object(&value, &task->initial)) goto done;
    if (establish) task->initial = value;
    if (emit) {
        hex(value.path_digest, 32, path_digest); hex(value.security, 32, security); hex(value.content, 32, content);
        event("storage");
        printf(",\"task\":\"%s\",\"phase\":\"%s\",\"path_sha256\":\"%s\",\"file_id\":\"%08lx%08lx%08lx\","
            "\"security_sha256\":\"%s\",\"content_sha256\":\"%s\",\"bytes\":%u,\"links\":%lu,"
            "\"owner_valid\":true,\"dacl_valid\":true,\"integrity_rid\":4096,\"reparse\":false",
            task_name(task->index), phase, path_digest, value.volume, value.high, value.low,
            security, content, DATA_BYTES, value.links);
        end_event();
    }
    ok = 1;
done:
    if (sd != NULL) LocalFree(sd);
    if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) ok = 0;
    return ok;
}

static int create_profile(Task *task)
{
    LPWSTR sid = NULL;
    wchar_t canonical[PATH_CHARS];
    char folder[65];
    HRESULT status;
    DWORD attributes;
    if (FAILED(StringCchPrintfW(task->profile, ARRAYSIZE(task->profile),
            L"H3TaskC12.%s.%s", host.nonce_text, task_wname(task->index)))) return 0;
    status = CreateAppContainerProfile(task->profile, L"C12 disposable controlled task",
        L"Public synthetic lifecycle fixtures only", NULL, 0, &task->package);
    if (status != S_OK) { error_event("PROFILE_CREATE", (DWORD)status); return 0; }
    task->profile_created = 1;
    if (!ConvertSidToStringSidW(task->package, &sid)
            || FAILED(StringCchCopyW(task->sid, ARRAYSIZE(task->sid), sid))) goto failed;
    LocalFree(sid); sid = NULL;
    status = GetAppContainerFolderPath(task->sid, &task->profile_folder);
    if (status != S_OK || task->profile_folder == NULL
            || !absolute(task->profile_folder, canonical)
            || _wcsicmp(canonical, task->profile_folder) != 0
            || !under(canonical, host.local_appdata) || !ordinary(canonical, 0)
            || !path_hash(canonical, task->folder_digest)) goto failed;
    attributes = GetFileAttributesW(canonical);
    if (attributes == INVALID_FILE_ATTRIBUTES) { error_event("PROFILE_FOLDER_ATTRIBUTES", GetLastError()); goto failed; }
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) goto failed;
    hex(task->folder_digest, 32, folder);
    event("profile");
    printf(",\"task\":\"%s\",\"profile_name\":\"%ls\",\"package_sid\":\"%ls\","
        "\"folder_sha256\":\"%s\",\"created\":true,\"folder_present\":true",
        task_name(task->index), task->profile, task->sid, folder);
    end_event();
    return 1;
failed:
    if (sid != NULL) LocalFree(sid);
    return 0;
}

static int make_fixtures(void)
{
    unsigned int i;
    PSECURITY_DESCRIPTOR sd = NULL;
    BYTE content[DATA_BYTES], copy_digest[32];
    wchar_t leaf[64];
    if (!make_dir(host.root, 0, 0, host.token.integrity)) return 0;
    host.root_created = 1;
    if (!join(host.launch, host.root, L"launch")
            || !join(host.copied_image, host.launch, L"h3_task_lifecycle.exe")
            || !make_dir(host.launch, 0, 0, host.token.integrity)) return 0;
    sd = descriptor(0, 0, 0, host.token.integrity);
    if (sd == NULL || !CopyFileW(host.worker_image, host.copied_image, TRUE)
            || !apply_sd(host.copied_image, sd)
            || !verify_path_sd(host.copied_image, 0, 0, 0, host.token.integrity)
            || !file_hash(host.copied_image, copy_digest)
            || memcmp(copy_digest, host.worker_image_digest, 32) != 0) {
        if (sd != NULL) LocalFree(sd);
        return 0;
    }
    LocalFree(sd); sd = NULL;
    for (i = 0; i < 2; ++i) {
        Task *task = &host.tasks[i];
        if (FAILED(StringCchPrintfW(leaf, ARRAYSIZE(leaf), L"data-%s", task_wname(i))) || !join(task->data, host.root, leaf)
                || FAILED(StringCchPrintfW(leaf, ARRAYSIZE(leaf), L"control-%s", task_wname(i))) || !join(task->control, host.root, leaf)
                || FAILED(StringCchPrintfW(leaf, ARRAYSIZE(leaf), L"reports-%s", task_wname(i))) || !join(task->reports, host.root, leaf)
                || !join(task->file, task->data, L"data.bin")
                || !make_dir(task->data, 1, i, SECURITY_MANDATORY_LOW_RID)
                || !make_dir(task->control, 1, i, host.token.integrity)
                || !make_dir(task->reports, 3, i, SECURITY_MANDATORY_LOW_RID)) return 0;
        memset(content, (int)('A' + i), sizeof(content));
        sd = descriptor(0, 2, i, SECURITY_MANDATORY_LOW_RID);
        if (sd == NULL || !write_new(task->file, content, sizeof(content), sd)) {
            if (sd != NULL) LocalFree(sd);
            return 0;
        }
        LocalFree(sd); sd = NULL;
    }
    return 1;
}

static int make_jobs(void)
{
    unsigned int i;
    for (i = 0; i < 2; ++i) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
        Task *task = &host.tasks[i];
        task->job = CreateJobObjectW(NULL, NULL);
        ZeroMemory(&limits, sizeof(limits));
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        if (task->job == NULL || !SetInformationJobObject(task->job, JobObjectExtendedLimitInformation,
                &limits, sizeof(limits))) return 0;
    }
    return 1;
}

static int alive(const Task *task)
{
    return task->process_created && WaitForSingleObject(task->pi.hProcess, 0) == WAIT_TIMEOUT;
}

static void failure_snapshot(const Task *task)
{
    DWORD wait_result, wait_error, exit_code = 0, exit_error, times_error;
    FILETIME creation, exit_time, kernel, user;
    BOOL exit_ok, times_ok;
    int bound;
    if (!task->process_created || task->pi.hProcess == NULL) return;
    wait_result = WaitForSingleObject(task->pi.hProcess, 0);
    wait_error = wait_result == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
    exit_ok = GetExitCodeProcess(task->pi.hProcess, &exit_code);
    exit_error = exit_ok ? ERROR_SUCCESS : GetLastError();
    ZeroMemory(&creation, sizeof(creation));
    times_ok = GetProcessTimes(task->pi.hProcess, &creation, &exit_time, &kernel, &user);
    times_error = times_ok ? ERROR_SUCCESS : GetLastError();
    bound = task->creation.dwHighDateTime != 0 || task->creation.dwLowDateTime != 0;
    fprintf(stderr, "{\"schema\":\"continuityos.h3.task-lifecycle-failure/v1\","
        "\"kind\":\"owned_process_before_emergency\",\"task\":\"%s\",\"pid\":%lu,"
        "\"wait_result\":%lu,\"wait_error_valid\":%s,\"wait_error\":%lu,"
        "\"exit_query_ok\":%s,\"exit_code\":%lu,\"exit_code_hex\":\"%08lx\",\"exit_query_error\":%lu,"
        "\"creation_bound\":%s,\"bound_creation_filetime\":\"%08lx%08lx\","
        "\"times_query_ok\":%s,\"observed_creation_filetime\":\"%08lx%08lx\","
        "\"creation_matches\":%s,\"times_query_error\":%lu}\n",
        task_name(task->index), task->pi.dwProcessId, wait_result, jb(wait_result == WAIT_FAILED), wait_error,
        jb(exit_ok), exit_code, exit_code, exit_error, jb(bound),
        task->creation.dwHighDateTime, task->creation.dwLowDateTime,
        jb(times_ok), creation.dwHighDateTime, creation.dwLowDateTime,
        jb(times_ok && bound && CompareFileTime(&creation, &task->creation) == 0), times_error);
    fflush(stderr);
}

static int observe_entry(const Task *task)
{
    DWORD marker_exit = host.precrt_probe ? PRECRT_MARKER_EXIT : ENTRY_MARKER_EXIT;
    DWORD effective_wait = remaining(ENTRY_WAIT_MS), wait_result, wait_error;
    DWORD exit_code = 0, exit_error, times_error;
    FILETIME creation, exit_time, kernel, user;
    BOOL exit_ok, times_ok;
    ULONGLONG started = GetTickCount64(), elapsed;
    char image_hash[65];
    int bound, matches, valid, marker;
    /* These are the original handles retained from suspended launch. Neither
     * an early A exit nor a failed query may skip the separate B observation. */
    wait_result = WaitForSingleObject(task->pi.hProcess, effective_wait);
    wait_error = wait_result == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
    exit_ok = GetExitCodeProcess(task->pi.hProcess, &exit_code);
    exit_error = exit_ok ? ERROR_SUCCESS : GetLastError();
    ZeroMemory(&creation, sizeof(creation));
    times_ok = GetProcessTimes(task->pi.hProcess, &creation, &exit_time, &kernel, &user);
    times_error = times_ok ? ERROR_SUCCESS : GetLastError();
    elapsed = GetTickCount64() - started;
    bound = task->process_created && task->pi.hProcess != NULL && task->pi.dwProcessId != 0
        && (task->creation.dwHighDateTime != 0 || task->creation.dwLowDateTime != 0);
    matches = times_ok && bound && CompareFileTime(&creation, &task->creation) == 0;
    valid = effective_wait > 0 && bound && matches && exit_ok && times_ok
        && (wait_result == WAIT_OBJECT_0 || wait_result == WAIT_TIMEOUT);
    /* A timeout followed by a late marker exit is still a negative observation:
     * the original wait, identity, and successful queries must all agree. */
    marker = valid && wait_result == WAIT_OBJECT_0 && exit_code == marker_exit;
    hex(host.worker_image_digest, 32, image_hash);
    event(host.precrt_probe ? "precrt_observation" : "entry_observation");
    printf(",\"task\":\"%s\",\"pid\":%lu,\"image_sha256\":\"%s\","
        "\"wait_budget_ms\":%lu,\"effective_wait_ms\":%lu,\"wait_result\":%lu,"
        "\"wait_error_valid\":%s,\"wait_error\":%lu,\"exit_query_ok\":%s,"
        "\"exit_code\":%lu,\"exit_code_hex\":\"%08lx\",\"exit_query_error\":%lu,"
        "\"creation_bound\":%s,\"bound_creation_filetime\":\"%08lx%08lx\","
        "\"times_query_ok\":%s,\"observed_creation_filetime\":\"%08lx%08lx\","
        "\"creation_matches\":%s,\"times_query_error\":%lu,\"pre_termination\":true,"
        "\"marker_observed\":%s,\"observation_elapsed_ms\":%llu",
        task_name(task->index), task->pi.dwProcessId, image_hash,
        (DWORD)ENTRY_WAIT_MS, effective_wait, wait_result, jb(wait_result == WAIT_FAILED), wait_error,
        jb(exit_ok), exit_code, exit_code, exit_error, jb(bound),
        task->creation.dwHighDateTime, task->creation.dwLowDateTime,
        jb(times_ok), creation.dwHighDateTime, creation.dwLowDateTime,
        jb(matches), times_error, jb(marker), elapsed);
    end_event();
    ++host.entry_observations;
    if (marker) ++host.marker_count;
    return valid;
}

static int observe_process(Task *task, const char *phase, int establish)
{
    Token token;
    FILETIME creation, exit_time, kernel, user;
    wchar_t image[PATH_CHARS];
    DWORD chars = PATH_CHARS, wait_result;
    BOOL own = FALSE, peer = FALSE, own_ok, peer_ok = FALSE;
    Task *other = &host.tasks[1 - task->index];
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY child;
    BYTE digest[32];
    char image_hash[65];
    LPWSTR observed_package = NULL;
    int valid;
    ZeroMemory(&child, sizeof(child));
    wait_result = WaitForSingleObject(task->pi.hProcess, 0);
    if (wait_result != WAIT_TIMEOUT || !read_token(task->pi.hProcess, &token)
            || !GetProcessTimes(task->pi.hProcess, &creation, &exit_time, &kernel, &user)
            || !QueryFullProcessImageNameW(task->pi.hProcess, 0, image, &chars)
            || _wcsicmp(image, host.copied_image) != 0 || !ordinary(image, 0)
            || !file_hash(image, digest) || memcmp(digest, host.worker_image_digest, 32) != 0
            || !GetProcessMitigationPolicy(task->pi.hProcess, ProcessChildProcessPolicy, &child, sizeof(child))) return 0;
    own_ok = IsProcessInJob(task->pi.hProcess, task->job, &own);
    if (!own_ok) { error_event("OWN_JOB_QUERY", GetLastError()); return 0; }
    if (establish) {
        if (other->job == NULL) return 0;
        peer_ok = IsProcessInJob(task->pi.hProcess, other->job, &peer);
        if (!peer_ok) { error_event("PEER_JOB_QUERY", GetLastError()); return 0; }
    } else if (other->job != NULL || !other->cleanup_ok) return 0;
    valid = token.primary && token.appcontainer && EqualSid(token.user, host.token.user)
        && EqualSid(token.package, task->package) && token.capabilities == 0
        && token.integrity == SECURITY_MANDATORY_LOW_RID && !token.elevated && !token.debug_enabled
        && own && (!establish || (peer_ok && !peer)) && child.NoChildProcessCreation
        && (establish || CompareFileTime(&creation, &task->creation) == 0);
    if (!token.appcontainer || !IsValidSid(token.package)
            || !ConvertSidToStringSidW(token.package, &observed_package)) return 0;
    if (establish) task->creation = creation;
    hex(digest, 32, image_hash);
    event("process");
    printf(",\"task\":\"%s\",\"phase\":\"%s\",\"pid\":%lu,\"creation_filetime\":\"%08lx%08lx\","
        "\"image_sha256\":\"%s\",\"user_sid_sha256\":\"%s\",\"package_sid\":\"%ls\","
        "\"primary\":%s,\"appcontainer\":%s,\"capabilities\":%lu,\"integrity_rid\":%lu,"
        "\"elevated\":%s,\"debug_enabled\":%s,\"own_job_query_ok\":%s,\"peer_job_query_ok\":%s,"
        "\"in_own_job\":%s,\"in_peer_job\":%s,\"child_creation_restricted\":%s,\"wait_result\":%lu,\"suspended\":%s",
        task_name(task->index), phase, task->pi.dwProcessId, creation.dwHighDateTime, creation.dwLowDateTime,
        image_hash, token.user_hash, observed_package, jb(token.primary), jb(token.appcontainer), token.capabilities,
        token.integrity, jb(token.elevated), jb(token.debug_enabled), jb(own_ok), jb(peer_ok),
        jb(own), establish ? jb(peer) : "null", jb(child.NoChildProcessCreation), wait_result, jb(establish));
    end_event();
    LocalFree(observed_package);
    return valid;
}

static int make_environment(wchar_t *out, size_t capacity, const Task *task)
{
    wchar_t windows[PATH_CHARS];
    wchar_t *next = out;
    size_t left = capacity, used;
    DWORD count = GetWindowsDirectoryW(windows, PATH_CHARS);
    if (count == 0 || count >= PATH_CHARS) return 0;
#define ENV_ITEM(k, v) do { \
    if (FAILED(StringCchPrintfW(next, left, L"%s=%s", (k), (v)))) return 0; \
    used = wcslen(next) + 1; next += used; left -= used; \
} while (0)
    ENV_ITEM(L"LOCALAPPDATA", host.local_appdata);
    ENV_ITEM(L"SystemRoot", windows);
    ENV_ITEM(L"TEMP", task->data);
    ENV_ITEM(L"TMP", task->data);
    ENV_ITEM(L"WINDIR", windows);
#undef ENV_ITEM
    if (left == 0) return 0;
    *next = 0;
    return 1;
}

static int launch(Task *task)
{
    STARTUPINFOEXW startup;
    SECURITY_CAPABILITIES security;
    HANDLE launch_token = NULL;
    DWORD child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    wchar_t command[PATH_CHARS * 3], environment[PATH_CHARS * 6];
    SIZE_T attribute_size = 0;
    int initialized = 0, ok = 0;
    const char *failure = "LAUNCH_ATTRIBUTES";
    DWORD code = ERROR_INVALID_DATA;
    ZeroMemory(&startup, sizeof(startup)); ZeroMemory(&security, sizeof(security));
    startup.StartupInfo.cb = sizeof(startup);
    if (FAILED(StringCchPrintfW(command, ARRAYSIZE(command), L"\"%s\" %s %s \"%s\" %s",
            host.copied_image, host.precrt_probe ? L"--precrt-marker" : host.entry_probe ? L"--entry-marker" : L"--worker",
            task_wname(task->index), host.root, host.nonce_text))
            || !make_environment(environment, ARRAYSIZE(environment), task)) goto done;
    (void)InitializeProcThreadAttributeList(NULL, 2, 0, &attribute_size);
    if (attribute_size == 0 || attribute_size > 65536 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) goto done;
    startup.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, attribute_size);
    if (startup.lpAttributeList == NULL) { code = ERROR_NOT_ENOUGH_MEMORY; goto done; }
    if (!InitializeProcThreadAttributeList(startup.lpAttributeList, 2, 0, &attribute_size)) { code = GetLastError(); goto done; }
    initialized = 1;
    security.AppContainerSid = task->package;
    failure = "LAUNCH_APPCONTAINER";
    if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            &security, sizeof(security), NULL, NULL)) { code = GetLastError(); goto done; }
    failure = "LAUNCH_CHILD_POLICY";
    if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
            &child_policy, sizeof(child_policy), NULL, NULL)) { code = GetLastError(); goto done; }
    failure = "LAUNCH_TOKEN_PREPARE";
    if (!prepare_launch_token(&launch_token)) goto done;
    failure = "LAUNCH_CREATE";
    /* No handles, including stdio, target, process, token, or job handles, are inherited. */
    if (!CreateProcessAsUserW(launch_token, host.copied_image, command, NULL, NULL, FALSE,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
            environment, host.launch, &startup.StartupInfo, &task->pi)) { code = GetLastError(); goto done; }
    task->process_created = 1;
    failure = "LAUNCH_TOKEN_CLOSE";
    if (!CloseHandle(launch_token)) { code = GetLastError(); goto done; }
    launch_token = NULL;
    failure = "LAUNCH_ASSIGN_JOB";
    if (!AssignProcessToJobObject(task->job, task->pi.hProcess)) { code = GetLastError(); goto done; }
    failure = "LAUNCH_MEASURE";
    if (!observe_process(task, "initial", 1)) goto done;
    failure = "LAUNCH_RESUME";
    if (ResumeThread(task->pi.hThread) != 1) { code = GetLastError(); goto done; }
    ok = 1;
done:
    if (launch_token != NULL && !CloseHandle(launch_token)) {
        error_event("LAUNCH_FILTERED_TOKEN_CLOSE", GetLastError());
        ok = 0;
    }
    if (initialized) DeleteProcThreadAttributeList(startup.lpAttributeList);
    if (startup.lpAttributeList != NULL) HeapFree(GetProcessHeap(), 0, startup.lpAttributeList);
    if (!ok) error_event(failure, code);
    return ok;
}

static int observe_job(Task *task, const char *phase, int terminal)
{
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    struct { JOBOBJECT_BASIC_PROCESS_ID_LIST list; ULONG_PTR extra[4]; } ids;
    DWORD observed = 0, expected = terminal ? 0 : 1;
    int match, valid;
    ZeroMemory(&ids, sizeof(ids)); ZeroMemory(&accounting, sizeof(accounting)); ZeroMemory(&limits, sizeof(limits));
    if (!QueryInformationJobObject(task->job, JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), NULL)
            || !QueryInformationJobObject(task->job, JobObjectExtendedLimitInformation, &limits, sizeof(limits), NULL)
            || !QueryInformationJobObject(task->job, JobObjectBasicProcessIdList, &ids, sizeof(ids), NULL)) return 0;
    if (ids.list.NumberOfProcessIdsInList == 1 && ids.list.ProcessIdList[0] <= MAXDWORD)
        observed = (DWORD)ids.list.ProcessIdList[0];
    match = ids.list.NumberOfAssignedProcesses == expected && ids.list.NumberOfProcessIdsInList == expected
        && (terminal || observed == task->pi.dwProcessId);
    valid = match && accounting.ActiveProcesses == expected && accounting.TotalProcesses == 1
        && limits.BasicLimitInformation.ActiveProcessLimit == 1
        && (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS)
        && (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
        && !(limits.BasicLimitInformation.LimitFlags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK));
    event("job");
    printf(",\"task\":\"%s\",\"phase\":\"%s\",\"active\":%lu,\"total\":%lu,\"observed_pid\":%lu,"
        "\"pid_set_match\":%s,\"limit_active\":%lu,\"kill_on_close\":%s,\"breakaway\":%s,\"silent_breakaway\":%s",
        task_name(task->index), phase, accounting.ActiveProcesses, accounting.TotalProcesses, observed, jb(match),
        limits.BasicLimitInformation.ActiveProcessLimit,
        jb(limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE),
        jb(limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_BREAKAWAY_OK),
        jb(limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK));
    end_event();
    return valid;
}

static int send_control(Task *task, const char *command)
{
    wchar_t path[PATH_CHARS], report[PATH_CHARS];
    const wchar_t *leaf, *report_leaf;
    DWORD phase, value = 0, code = ERROR_SUCCESS, absent_code = 0;
    Frame frame;
    int was_alive = alive(task), ok = 0;
    if (!was_alive) { code = ERROR_PROCESS_ABORTED; goto done; }
    if (strcmp(command, "terminate_job") == 0) {
        if (!join(report, task->reports, L"ack.bin") || !absent(report, &absent_code)) { code = ERROR_INVALID_DATA; goto done; }
        ok = TerminateJobObject(task->job, KILL_EXIT) != 0;
        if (!ok) code = GetLastError();
        goto done;
    }
    if (strcmp(command, "start") == 0) { leaf = L"go.bin"; report_leaf = L"initial.bin"; phase = 1; }
    else if (strcmp(command, "probe_again") == 0) { leaf = L"again.bin"; report_leaf = L"peer_after.bin"; phase = 2; }
    else {
        leaf = L"stop.bin"; report_leaf = L"ack.bin"; phase = 3;
        value = strcmp(command, "cancelled") == 0 ? ERROR_CANCELLED : 0;
    }
    if (!join(path, task->control, leaf) || !join(report, task->reports, report_leaf)
            || !absent(report, &absent_code)) { code = ERROR_INVALID_DATA; goto done; }
    init_frame(&frame, "C12C", task->index, task->pi.dwProcessId, phase, 0, value, host.nonce);
    ok = atomic_frame(path, &frame);
    if (!ok) code = GetLastError();
done:
    event("control");
    printf(",\"task\":\"%s\",\"command\":\"%s\",\"alive_before\":%s,\"succeeded\":%s,\"win32_error\":%lu",
        task_name(task->index), command, jb(was_alive), jb(ok), code);
    end_event();
    return ok;
}

static int accept_probes(Task *task, int peer_after)
{
    Frame frame;
    BYTE digest[32];
    char report_hash[65];
    DWORD i, count = peer_after ? 2 : 4;
    int all_ok = 1;
    if (!wait_report(task, peer_after ? L"peer_after.bin" : L"initial.bin",
            peer_after ? 2 : 1, count, 0, &frame, digest, 1)) return 0;
    hex(digest, 32, report_hash);
    for (i = 0; i < count; ++i) {
        ProbeRow *row = &frame.rows[i];
        unsigned int target = peer_after ? task->index : i / 2;
        DWORD operation = i % 2 + 1;
        Task *object = &host.tasks[target];
        int own = target == task->index, good;
        char path_digest[65], file_id[25] = "";
        if (row->target != target || row->operation != operation || row->opened > 1 || row->io_ok > 1
                || row->content_match > 1 || memcmp(row->path_digest, object->initial.path_digest, 32) != 0) return 0;
        good = own ? row->opened && row->io_ok && row->content_match && row->error == 0 && row->bytes == DATA_BYTES
                && row->volume == object->initial.volume && row->index_high == object->initial.high && row->index_low == object->initial.low
            : !row->opened && !row->io_ok && !row->content_match && row->error == ERROR_ACCESS_DENIED && row->bytes == 0
                && row->volume == 0 && row->index_high == 0 && row->index_low == 0;
        if (!good) all_ok = 0;
        hex(row->path_digest, 32, path_digest);
        if (row->opened) (void)StringCchPrintfA(file_id, ARRAYSIZE(file_id), "%08lx%08lx%08lx", row->volume, row->index_high, row->index_low);
        event("probe");
        printf(",\"actor\":\"%s\",\"target\":\"%s\",\"phase\":\"%s\",\"operation\":\"%s\","
            "\"actor_pid\":%lu,\"desired_access\":%lu,\"target_path_sha256\":\"%s\",\"opened\":%s,"
            "\"io_ok\":%s,\"win32_error\":%lu,\"bytes\":%lu,\"file_id\":\"%s\",\"content_match\":%s,\"report_sha256\":\"%s\"",
            task_name(task->index), task_name(target), peer_after ? "peer_after" : "initial", operation == 1 ? "read" : "write",
            task->pi.dwProcessId, operation == 1 ? (DWORD)GENERIC_READ : (DWORD)GENERIC_WRITE,
            path_digest, jb(row->opened), jb(row->io_ok), row->error, row->bytes, file_id, jb(row->content_match), report_hash);
        end_event();
        if (peer_after) ++host.peer_probes; else ++host.initial_probes;
    }
    return all_ok;
}

static int observe_terminal(Task *task, const char *requested)
{
    DWORD wait_result, exit_code = STILL_ACTIVE, absent_code = 0;
    DWORD expected = strcmp(requested, "killed") == 0 ? KILL_EXIT : strcmp(requested, "cancelled") == 0 ? ERROR_CANCELLED : 0;
    FILETIME creation, exit_time, kernel, user;
    Frame ack;
    BYTE digest[32];
    wchar_t path[PATH_CHARS];
    int ack_present = 0, ack_ok = 0;
    const char *ack_command = "";
    wait_result = WaitForSingleObject(task->pi.hProcess, remaining(6000));
    if (!GetExitCodeProcess(task->pi.hProcess, &exit_code)
            || !GetProcessTimes(task->pi.hProcess, &creation, &exit_time, &kernel, &user)) return 0;
    if (strcmp(requested, "killed") == 0) {
        ack_ok = join(path, task->reports, L"ack.bin") && absent(path, &absent_code);
    } else if (wait_result == WAIT_OBJECT_0) {
        ack_present = wait_report(task, L"ack.bin", 3, 0, expected, &ack, digest, 0);
        ack_ok = ack_present;
        if (ack_present) ack_command = requested;
    }
    event("terminal");
    printf(",\"task\":\"%s\",\"requested\":\"%s\",\"pid\":%lu,\"creation_filetime\":\"%08lx%08lx\","
        "\"wait_result\":%lu,\"exit_code\":%lu,\"ack_present\":%s,\"ack_command\":\"%s\"",
        task_name(task->index), requested, task->pi.dwProcessId, creation.dwHighDateTime, creation.dwLowDateTime,
        wait_result, exit_code, jb(ack_present), ack_command);
    end_event();
    return wait_result == WAIT_OBJECT_0 && exit_code == expected && ack_ok && CompareFileTime(&creation, &task->creation) == 0;
}

static int remove_tree(const wchar_t *path, unsigned int depth, unsigned int *entries)
{
    WIN32_FIND_DATAW item;
    wchar_t pattern[PATH_CHARS], child[PATH_CHARS];
    HANDLE search;
    DWORD attributes, code = 0;
    int ok = 1;
    if (path[0] == 0 || !under(path, host.root)) return 0;
    attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        code = GetLastError();
        return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND;
    }
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)
            || depth > 8 || !ordinary(path, 0) || !join(pattern, path, L"*")) return 0;
    search = FindFirstFileW(pattern, &item);
    if (search == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND && RemoveDirectoryW(path);
    do {
        if (wcscmp(item.cFileName, L".") == 0 || wcscmp(item.cFileName, L"..") == 0) continue;
        if (++*entries > 128 || !join(child, path, item.cFileName)
                || (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) { ok = 0; break; }
        if (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ok = remove_tree(child, depth + 1, entries);
        else {
            HANDLE file = CreateFileW(child, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
            BY_HANDLE_FILE_INFORMATION info;
            ok = file != INVALID_HANDLE_VALUE && GetFileInformationByHandle(file, &info)
                && !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                && info.nNumberOfLinks == 1;
            if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) ok = 0;
            if (ok) ok = DeleteFileW(child) != 0;
        }
        if (!ok) break;
    } while (FindNextFileW(search, &item));
    code = GetLastError();
    if (!FindClose(search)) ok = 0;
    return ok && code == ERROR_NO_MORE_FILES && RemoveDirectoryW(path);
}

static int cleanup_task(Task *task)
{
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
    DWORD profile_error = ERROR_INVALID_DATA, ignored = 0;
    unsigned int entries = 0;
    int stopped, empty = 0, process_closed = 0, thread_closed = 0, job_closed = 0;
    int profile_absent = 0, storage_absent = 0, control_absent = 0, reports_absent = 0, removed = 0;
    HRESULT deleted = E_UNEXPECTED;
    if (task->cleanup_attempted) return task->cleanup_ok;
    task->cleanup_attempted = 1;
    stopped = task->process_created && task->pi.hProcess != NULL
        && WaitForSingleObject(task->pi.hProcess, 0) == WAIT_OBJECT_0;
    if (task->job != NULL && QueryInformationJobObject(task->job, JobObjectBasicAccountingInformation,
            &accounting, sizeof(accounting), NULL)) empty = accounting.ActiveProcesses == 0;
    if (task->pi.hThread != NULL) {
        thread_closed = CloseHandle(task->pi.hThread) != 0;
        if (thread_closed) task->pi.hThread = NULL;
    }
    if (task->pi.hProcess != NULL && stopped) {
        process_closed = CloseHandle(task->pi.hProcess) != 0;
        if (process_closed) task->pi.hProcess = NULL;
    }
    if (task->job != NULL && empty) {
        job_closed = CloseHandle(task->job) != 0;
        if (job_closed) task->job = NULL;
    }
    if (task->profile_created && (!task->process_created || (stopped && empty))) {
        deleted = DeleteAppContainerProfile(task->profile);
        if (task->profile_folder != NULL) profile_absent = absent(task->profile_folder, &profile_error);
    }
    if (host.root_created && (!task->process_created || (stopped && empty))) {
        removed = task->data[0] != 0 && task->control[0] != 0 && task->reports[0] != 0
            && remove_tree(task->data, 0, &entries) && remove_tree(task->control, 0, &entries)
            && remove_tree(task->reports, 0, &entries);
        storage_absent = task->data[0] != 0 && absent(task->data, &ignored);
        control_absent = task->control[0] != 0 && absent(task->control, &ignored);
        reports_absent = task->reports[0] != 0 && absent(task->reports, &ignored);
    }
    task->cleanup_ok = stopped && empty && process_closed && thread_closed && job_closed
        && task->profile_created && deleted == S_OK && profile_absent
        && removed && storage_absent && control_absent && reports_absent;
    event("cleanup");
    printf(",\"task\":\"%s\",\"profile_created\":%s,\"delete_hresult\":%lu,\"profile_absent\":%s,"
        "\"profile_query_error\":%lu,\"storage_absent\":%s,\"control_absent\":%s,\"reports_absent\":%s,"
        "\"fixture_remove_ok\":%s,\"job_empty\":%s,\"process_handle_closed\":%s,\"thread_handle_closed\":%s,\"job_handle_closed\":%s",
        task_name(task->index), jb(task->profile_created), (DWORD)deleted, jb(profile_absent), profile_error,
        jb(storage_absent), jb(control_absent), jb(reports_absent), jb(removed), jb(empty),
        jb(process_closed), jb(thread_closed), jb(job_closed));
    end_event();
    return task->cleanup_ok;
}

static void emergency_stop(Task *task)
{
    if (task->cleanup_attempted) return;
    if (task->process_created && task->pi.hProcess != NULL
            && WaitForSingleObject(task->pi.hProcess, 0) != WAIT_OBJECT_0) {
        if (task->job != NULL) (void)TerminateJobObject(task->job, 94);
        /* A failed job assignment can leave our own newly created suspended process outside the job. */
        if (WaitForSingleObject(task->pi.hProcess, 1000) != WAIT_OBJECT_0)
            (void)TerminateProcess(task->pi.hProcess, 94);
        (void)WaitForSingleObject(task->pi.hProcess, 2000);
    }
    (void)cleanup_task(task);
}

static int observe_peer(void)
{
    Task *task = &host.tasks[1];
    char folder[65];
    BYTE digest[32];
    DWORD attributes;
    int present, stable;
    attributes = GetFileAttributesW(task->profile_folder);
    present = attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY)
        && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT) && ordinary(task->profile_folder, 0);
    stable = path_hash(task->profile_folder, digest) && memcmp(digest, task->folder_digest, 32) == 0
        && snapshot(task, "peer_before_challenge", (BYTE)'b', 0, 0);
    hex(task->folder_digest, 32, folder);
    event("peer");
    printf(",\"task\":\"B\",\"pid\":%lu,\"creation_filetime\":\"%08lx%08lx\",\"profile_present\":%s,"
        "\"profile_folder_sha256\":\"%s\",\"storage_identity_unchanged\":%s,\"process_identity_unchanged\":%s",
        task->pi.dwProcessId, task->creation.dwHighDateTime, task->creation.dwLowDateTime,
        jb(present), folder, jb(stable), jb(alive(task)));
    end_event();
    return present && stable && alive(task);
}

/* Controlled worker: it creates no descendants and receives no inherited handles. */
static void probe_file(ProbeRow *row, unsigned int actor, unsigned int target, DWORD operation,
        int peer_after, const wchar_t *path)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info;
    BYTE bytes[DATA_BYTES], expected[DATA_BYTES];
    DWORD got = 0, rights = operation == 1 ? GENERIC_READ : GENERIC_WRITE;
    int own = actor == target;
    ZeroMemory(row, sizeof(*row));
    row->target = target; row->operation = operation;
    if (!path_hash(path, row->path_digest)) { row->error = ERROR_INVALID_DATA; return; }
    file = CreateFileW(path, rights, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) { row->error = GetLastError(); return; }
    row->opened = 1;
    if (!GetFileInformationByHandle(file, &info)
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
            || info.nNumberOfLinks != 1 || info.nFileSizeHigh != 0 || info.nFileSizeLow != DATA_BYTES) {
        row->error = ERROR_INVALID_DATA; goto done;
    }
    row->volume = info.dwVolumeSerialNumber; row->index_high = info.nFileIndexHigh; row->index_low = info.nFileIndexLow;
    /* An unexpected cross open already fails isolation. Do not mutate the peer. */
    if (!own) goto done;
    memset(expected, operation == 1 ? (peer_after ? 'b' : (int)('A' + actor))
        : (peer_after ? 'c' : (int)('a' + actor)), sizeof(expected));
    if (operation == 1) {
        if (!ReadFile(file, bytes, sizeof(bytes), &got, NULL)) { row->error = GetLastError(); goto done; }
        row->bytes = got;
        row->content_match = got == DATA_BYTES && memcmp(bytes, expected, DATA_BYTES) == 0;
        row->io_ok = row->content_match;
        if (!row->io_ok) row->error = ERROR_INVALID_DATA;
    } else {
        if (!WriteFile(file, expected, sizeof(expected), &got, NULL)) { row->error = GetLastError(); goto done; }
        row->bytes = got;
        if (got != DATA_BYTES) { row->error = ERROR_WRITE_FAULT; goto done; }
        if (!FlushFileBuffers(file)) { row->error = GetLastError(); goto done; }
        if (!CloseHandle(file)) { file = INVALID_HANDLE_VALUE; row->error = GetLastError(); return; }
        file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (file == INVALID_HANDLE_VALUE) { row->error = GetLastError(); return; }
        if (!GetFileInformationByHandle(file, &info) || info.dwVolumeSerialNumber != row->volume
                || info.nFileIndexHigh != row->index_high || info.nFileIndexLow != row->index_low
                || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                || info.nNumberOfLinks != 1 || info.nFileSizeHigh != 0 || info.nFileSizeLow != DATA_BYTES
                || !ReadFile(file, bytes, sizeof(bytes), &got, NULL)) { row->error = ERROR_INVALID_DATA; goto done; }
        row->content_match = got == DATA_BYTES && memcmp(bytes, expected, DATA_BYTES) == 0;
        row->io_ok = row->content_match;
        if (!row->io_ok) row->error = ERROR_INVALID_DATA;
    }
done:
    if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) {
        row->io_ok = 0; row->error = GetLastError();
    }
}

static int worker_command(const wchar_t *directory, const wchar_t *leaf, unsigned int task,
        DWORD phase, const BYTE nonce[16], DWORD *command)
{
    wchar_t path[PATH_CHARS];
    Frame frame;
    int result;
    if (!join(path, directory, leaf)) return -1;
    result = read_frame(path, &frame);
    if (result != 1) return result;
    if ((phase == 3 && frame.command != 0 && frame.command != ERROR_CANCELLED)
            || (phase != 3 && frame.command != 0)
            || !frame_valid(&frame, "C12C", task, GetCurrentProcessId(), phase, 0, frame.command, nonce)) return -1;
    *command = frame.command;
    return 1;
}

static int publish_worker_report(const wchar_t *reports, const wchar_t *leaf, Frame *frame)
{
    wchar_t path[PATH_CHARS];
    return join(path, reports, leaf) && atomic_frame(path, frame);
}

static int worker(int argc, wchar_t **argv)
{
    wchar_t root[PATH_CHARS], control[PATH_CHARS], reports[PATH_CHARS], paths[2][PATH_CHARS], leaf[64], directory[PATH_CHARS];
    BYTE nonce[16];
    Token token;
    Frame frame;
    unsigned int index, target, row;
    DWORD command = 0, token_stage = 0;
    ULONGLONG start = GetTickCount64();
    int result, again = 0;
    if (argc != 5 || wcslen(argv[2]) != 1 || (argv[2][0] != L'A' && argv[2][0] != L'B')
            || !absolute(argv[3], root) || !parse_hex(argv[4], 16, nonce)) return 90;
    if (!read_token_diagnostic(GetCurrentProcess(), &token, &token_stage))
        return token_stage >= 1 && token_stage <= 14 ? (int)(160u + token_stage) : 189;
    if (!token.primary || !token.appcontainer || token.integrity != SECURITY_MANDATORY_LOW_RID
            || token.capabilities != 0 || token.elevated || token.debug_enabled) return 190;
    index = argv[2][0] == L'A' ? 0u : 1u;
    if (FAILED(StringCchPrintfW(leaf, ARRAYSIZE(leaf), L"control-%s", task_wname(index))) || !join(control, root, leaf)
            || FAILED(StringCchPrintfW(leaf, ARRAYSIZE(leaf), L"reports-%s", task_wname(index))) || !join(reports, root, leaf)) return 90;
    for (target = 0; target < 2; ++target) {
        if (FAILED(StringCchPrintfW(leaf, ARRAYSIZE(leaf), L"data-%s", task_wname(target)))
                || !join(directory, root, leaf) || !join(paths[target], directory, L"data.bin")) return 90;
    }
    init_frame(&frame, "C12R", index, GetCurrentProcessId(), 0, 0, 0, nonce);
    if (!publish_worker_report(reports, L"ready.bin", &frame)) return 91;
    for (;;) {
        result = worker_command(control, L"go.bin", index, 1, nonce, &command);
        if (result < 0 || GetTickCount64() - start >= ACTIVE_MS) return 92;
        if (result == 1) break;
        Sleep(10);
    }
    init_frame(&frame, "C12R", index, GetCurrentProcessId(), 1, 4, 0, nonce);
    row = 0;
    for (target = 0; target < 2; ++target) {
        probe_file(&frame.rows[row++], index, target, 1, 0, paths[target]);
        probe_file(&frame.rows[row++], index, target, 2, 0, paths[target]);
    }
    if (!publish_worker_report(reports, L"initial.bin", &frame)) return 91;
    for (;;) {
        result = worker_command(control, L"stop.bin", index, 3, nonce, &command);
        if (result < 0 || GetTickCount64() - start >= ACTIVE_MS) return 92;
        if (result == 1) {
            init_frame(&frame, "C12R", index, GetCurrentProcessId(), 3, 0, command, nonce);
            if (!publish_worker_report(reports, L"ack.bin", &frame)) return 91;
            return (int)command;
        }
        if (!again) {
            result = worker_command(control, L"again.bin", index, 2, nonce, &command);
            if (result < 0) return 92;
            if (result == 1) {
                if (index != 1) return 92;
                init_frame(&frame, "C12R", index, GetCurrentProcessId(), 2, 2, 0, nonce);
                probe_file(&frame.rows[0], index, index, 1, 1, paths[index]);
                probe_file(&frame.rows[1], index, index, 2, 1, paths[index]);
                if (!publish_worker_report(reports, L"peer_after.bin", &frame)) return 91;
                again = 1;
            }
        }
        Sleep(10);
    }
}

static int close_watchdog(void)
{
    int ok = 1;
    if (host.finished == NULL || host.watchdog == NULL) return 0;
    if (!SetEvent(host.finished)) {
        error_event("WATCHDOG_SIGNAL", GetLastError());
        return 0;
    }
    if (WaitForSingleObject(host.watchdog, 1000) != WAIT_OBJECT_0) {
        error_event("WATCHDOG_WAIT", ERROR_TIMEOUT);
        return 0;
    }
    if (!CloseHandle(host.watchdog)) { error_event("WATCHDOG_CLOSE", GetLastError()); ok = 0; }
    else host.watchdog = NULL;
    if (!CloseHandle(host.finished)) { error_event("WATCHDOG_EVENT_CLOSE", GetLastError()); ok = 0; }
    else host.finished = NULL;
    return ok;
}

static int run_lab(int argc, wchar_t **argv)
{
    wchar_t temporary[PATH_CHARS], runner[PATH_CHARS], local[PATH_CHARS], flag[64];
    wchar_t controller_dir[PATH_CHARS], worker_dir[PATH_CHARS];
    wchar_t *controller_leaf = NULL, *worker_leaf = NULL;
    char nonce_text[33], image_hash[65], worker_hash[65];
    BYTE source_bytes[20], report_digest[32];
    Frame ready;
    unsigned int i, entries = 0;
    DWORD count, attributes, root_error = ERROR_INVALID_DATA;
    int ok = 0, root_absent = 0, all_clean = 0, root_removed = 0, watchdog_closed = 0;
    const char *failure = "ARGUMENTS_OR_ENVIRONMENT";
    ZeroMemory(&host, sizeof(host));
    host.entry_probe = argc > 1 && wcscmp(argv[1], L"--entry-lab") == 0;
    host.precrt_probe = argc > 1 && wcscmp(argv[1], L"--precrt-lab") == 0;
    host.start = GetTickCount64();
    host.tasks[0].index = 0; host.tasks[1].index = 1;
    if (host.precrt_probe) {
        if (argc != 7 || !absolute(argv[2], host.root) || !absolute(argv[3], host.evidence)
                || !absolute(argv[4], host.worker_image) || wcscmp(argv[5], L"precrt") != 0
                || !parse_hex(argv[6], 20, source_bytes)) goto done;
    } else if (argc != 6 || !absolute(argv[2], host.root) || !absolute(argv[3], host.evidence)
            || !parse_hex(argv[5], 20, source_bytes)
            || !(host.entry_probe ? wcscmp(argv[4], L"entry") == 0
                : wcscmp(argv[4], L"normal") == 0 || wcscmp(argv[4], L"cancelled") == 0 || wcscmp(argv[4], L"killed") == 0)) goto done;
    if (GetEnvironmentVariableW(L"GITHUB_ACTIONS", flag, ARRAYSIZE(flag)) != 4 || wcscmp(flag, L"true") != 0
            || GetEnvironmentVariableW(L"RUNNER_ENVIRONMENT", flag, ARRAYSIZE(flag)) != 13 || wcscmp(flag, L"github-hosted") != 0) goto done;
    count = GetEnvironmentVariableW(L"RUNNER_TEMP", temporary, PATH_CHARS);
    if (count == 0 || count >= PATH_CHARS || !absolute(temporary, runner)
            || !under(host.root, runner) || !under(host.evidence, runner)
            || _wcsicmp(host.root, host.evidence) == 0 || under(host.root, host.evidence) || under(host.evidence, host.root)
            || !ordinary(host.root, 1) || !ordinary(host.evidence, 0)) goto done;
    attributes = GetFileAttributesW(host.evidence);
    if (attributes == INVALID_FILE_ATTRIBUTES) { error_event("EVIDENCE_FOLDER_ATTRIBUTES", GetLastError()); goto done; }
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) goto done;
    count = GetEnvironmentVariableW(L"LOCALAPPDATA", local, PATH_CHARS);
    if (count == 0 || count >= PATH_CHARS || !absolute(local, host.local_appdata) || !ordinary(host.local_appdata, 0)) goto done;
    count = GetModuleFileNameW(NULL, host.image, PATH_CHARS);
    if (count == 0 || count >= PATH_CHARS || !ordinary(host.image, 0) || !file_hash(host.image, host.image_digest)
            || !read_token(GetCurrentProcess(), &host.token) || !host.token.primary || host.token.appcontainer
            || host.token.integrity < SECURITY_MANDATORY_MEDIUM_RID
            || BCryptGenRandom(NULL, host.nonce, sizeof(host.nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) goto done;
    if (host.precrt_probe) {
        if (!under(host.worker_image, runner) || !ordinary(host.worker_image, 0)
                || !file_hash(host.worker_image, host.worker_image_digest)
                || memcmp(host.image_digest, host.worker_image_digest, 32) == 0
                || FAILED(StringCchCopyW(controller_dir, PATH_CHARS, host.image))
                || FAILED(StringCchCopyW(worker_dir, PATH_CHARS, host.worker_image))) goto done;
        controller_leaf = wcsrchr(controller_dir, L'\\');
        worker_leaf = wcsrchr(worker_dir, L'\\');
        if (controller_leaf == NULL || worker_leaf == NULL
                || wcscmp(worker_leaf + 1, L"h3_task_lifecycle_precrt.exe") != 0) goto done;
        *controller_leaf = 0; *worker_leaf = 0;
        if (_wcsicmp(controller_dir, worker_dir) != 0) goto done;
    } else {
        if (FAILED(StringCchCopyW(host.worker_image, PATH_CHARS, host.image))) goto done;
        memcpy(host.worker_image_digest, host.image_digest, sizeof(host.worker_image_digest));
    }
    hex(source_bytes, 20, host.source);
    hex(host.nonce, 16, nonce_text);
    for (i = 0; i < 32; ++i) host.nonce_text[i] = (wchar_t)nonce_text[i];
    if (host.precrt_probe) (void)StringCchCopyA(host.case_name, ARRAYSIZE(host.case_name), "precrt");
    else if (host.entry_probe) (void)StringCchCopyA(host.case_name, ARRAYSIZE(host.case_name), "entry");
    else if (wcscmp(argv[4], L"normal") == 0) (void)StringCchCopyA(host.case_name, ARRAYSIZE(host.case_name), "normal");
    else if (wcscmp(argv[4], L"cancelled") == 0) (void)StringCchCopyA(host.case_name, ARRAYSIZE(host.case_name), "cancelled");
    else (void)StringCchCopyA(host.case_name, ARRAYSIZE(host.case_name), "killed");
    hex(host.image_digest, 32, image_hash);
    hex(host.worker_image_digest, 32, worker_hash);
    event("start");
    printf(",\"schema\":\"%s\",\"case\":\"%s\",\"nonce\":\"%s\","
        "\"source_sha\":\"%s\",\"image_sha256\":\"%s\",\"host_pid\":%lu,\"host_user_sha256\":\"%s\","
        "\"host_integrity_rid\":%lu,\"host_elevated\":%s,\"scope\":\"TASK_ONLY\",\"runtime_admission\":\"HOLD\",\"production_can_execute\":false",
        host.precrt_probe ? "continuityos.h3.precrt-probe-native/v1" : host.entry_probe
            ? "continuityos.h3.entry-probe-native/v1" : "continuityos.h3.task-lifecycle-native/v1",
        host.case_name, nonce_text, host.source, worker_hash, GetCurrentProcessId(), host.token.user_hash,
        host.token.integrity, jb(host.token.elevated));
    if (host.precrt_probe) {
        printf(",\"controller_image_sha256\":\"%s\",\"marker_exit_code\":%lu,"
            "\"wait_budget_ms\":%lu,\"probe_stage\":\"custom_pe_entry\","
            "\"crt_bypassed\":true,\"link_entrypoint\":\"h3_precrt_entry\"",
            image_hash, (DWORD)PRECRT_MARKER_EXIT, (DWORD)ENTRY_WAIT_MS);
    } else if (host.entry_probe) {
        printf(",\"marker_exit_code\":%lu,\"wait_budget_ms\":%lu", (DWORD)ENTRY_MARKER_EXIT, (DWORD)ENTRY_WAIT_MS);
    }
    end_event();
    host.finished = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (host.finished == NULL) goto done;
    host.watchdog = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (host.watchdog == NULL) goto done;
    failure = "PROFILE_SETUP";
    if (!create_profile(&host.tasks[0]) || !create_profile(&host.tasks[1])
            || EqualSid(host.tasks[0].package, host.tasks[1].package)
            || memcmp(host.tasks[0].folder_digest, host.tasks[1].folder_digest, 32) == 0) goto done;
    failure = "FIXTURE_SETUP";
    if (!make_fixtures() || !make_jobs()
            || !snapshot(&host.tasks[0], "before_probes", (BYTE)'A', 1, 1)
            || !snapshot(&host.tasks[1], "before_probes", (BYTE)'B', 1, 1)) goto done;
    if ((host.tasks[0].initial.volume == host.tasks[1].initial.volume
            && host.tasks[0].initial.high == host.tasks[1].initial.high && host.tasks[0].initial.low == host.tasks[1].initial.low)
            || memcmp(host.tasks[0].initial.path_digest, host.tasks[1].initial.path_digest, 32) == 0) goto done;
    failure = "WORKER_LAUNCH";
    if (!launch(&host.tasks[0]) || !launch(&host.tasks[1])
            || host.tasks[0].pi.dwProcessId == host.tasks[1].pi.dwProcessId
            || host.tasks[0].pi.dwProcessId == GetCurrentProcessId() || host.tasks[1].pi.dwProcessId == GetCurrentProcessId()) goto done;
    if (host.entry_probe || host.precrt_probe) {
        int observations_ok = 1;
        failure = host.precrt_probe ? "PRECRT_OBSERVATION" : "ENTRY_OBSERVATION";
        for (i = 0; i < 2; ++i) {
            if (!observe_entry(&host.tasks[i])) observations_ok = 0;
        }
        ok = observations_ok && host.entry_observations == 2;
        goto done;
    }
    failure = "WORKER_READY";
    if (!wait_report(&host.tasks[0], L"ready.bin", 0, 0, 0, &ready, report_digest, 1)
            || !wait_report(&host.tasks[1], L"ready.bin", 0, 0, 0, &ready, report_digest, 1)
            || !observe_job(&host.tasks[0], "ready", 0) || !observe_job(&host.tasks[1], "ready", 0)) goto done;
    failure = "INITIAL_PROBES";
    if (!send_control(&host.tasks[0], "start") || !send_control(&host.tasks[1], "start")
            || !accept_probes(&host.tasks[0], 0) || !accept_probes(&host.tasks[1], 0)
            || !snapshot(&host.tasks[0], "after_probes", (BYTE)'a', 0, 1)
            || !snapshot(&host.tasks[1], "after_probes", (BYTE)'b', 0, 1)) goto done;
    failure = "CLOSE_A";
    if (!alive(&host.tasks[1]) || !send_control(&host.tasks[0],
            strcmp(host.case_name, "killed") == 0 ? "terminate_job" : host.case_name)
            || !observe_terminal(&host.tasks[0], host.case_name)
            || !observe_job(&host.tasks[0], "terminal", 1) || !cleanup_task(&host.tasks[0])) goto done;
    failure = "RETAINED_PEER";
    if (!observe_process(&host.tasks[1], "peer_after", 0) || !observe_job(&host.tasks[1], "peer_after", 0)
            || !observe_peer() || !send_control(&host.tasks[1], "probe_again")
            || !accept_probes(&host.tasks[1], 1) || !snapshot(&host.tasks[1], "peer_after", (BYTE)'c', 0, 1)) goto done;
    failure = "CLOSE_B";
    if (!send_control(&host.tasks[1], "normal") || !observe_terminal(&host.tasks[1], "normal")
            || !observe_job(&host.tasks[1], "terminal", 1) || !cleanup_task(&host.tasks[1])) goto done;
    ok = 1;
done:
    if (!ok) error_event(failure, ERROR_INVALID_DATA);
    if (host.entry_probe || host.precrt_probe) {
        /* No process termination or cleanup is issued by the normal path until
         * both independent observations have been retained. Incomplete setup
         * is distinguished by the recorded count and failed finish status. */
        event(host.precrt_probe ? "precrt_cleanup_boundary" : "entry_cleanup_boundary");
        printf(",\"observations_recorded\":%u,\"host_termination_may_follow\":true", host.entry_observations);
        end_event();
        for (i = 0; i < 2; ++i) emergency_stop(&host.tasks[i]);
    } else {
        /* An emergency stop never repairs the failed primary scenario. */
        if (!ok) for (i = 0; i < 2; ++i) failure_snapshot(&host.tasks[i]);
        if (!ok) for (i = 0; i < 2; ++i) emergency_stop(&host.tasks[i]);
    }
    all_clean = host.tasks[0].cleanup_ok && host.tasks[1].cleanup_ok;
    if (host.root_created && host.tasks[0].pi.hProcess == NULL && host.tasks[1].pi.hProcess == NULL
            && ordinary(host.root, 0)) {
        /* Task directories were handled separately. Unknown extra entries keep the root nonempty. */
        root_removed = host.launch[0] != 0 && remove_tree(host.launch, 0, &entries) && RemoveDirectoryW(host.root);
        root_absent = absent(host.root, &root_error);
    }
    watchdog_closed = close_watchdog();
    ok = ok && all_clean && root_removed && root_absent && watchdog_closed
        && ((host.entry_probe || host.precrt_probe) ? host.entry_observations == 2 && host.initial_probes == 0 && host.peer_probes == 0
            : host.initial_probes == 8 && host.peer_probes == 2)
        && GetTickCount64() - host.start < HARD_MS;
    event("finish");
    printf(",\"case\":\"%s\",\"status\":\"%s\",\"initial_probes\":%u,\"peer_probes\":%u,\"cleanup_complete\":%s,"
        "\"root_absent\":%s,\"root_query_error\":%lu,\"elapsed_ms\":%llu,\"scope\":\"TASK_ONLY\","
        "\"runtime_admission\":\"HOLD\",\"production_can_execute\":false",
        host.case_name, host.precrt_probe ? (ok ? "C15_PRECRT_PROBE_COMPLETE" : "C15_PRECRT_PROBE_INCOMPLETE")
            : host.entry_probe ? (ok ? "C14_ENTRY_PROBE_COMPLETE" : "C14_ENTRY_PROBE_INCOMPLETE")
            : (ok ? "C12_TASK_LIFECYCLE_PASS" : "C12_TASK_LIFECYCLE_FAIL"), host.initial_probes, host.peer_probes,
        jb(all_clean && root_removed && root_absent && watchdog_closed), jb(root_absent), root_error, GetTickCount64() - host.start);
    if (host.precrt_probe) printf(",\"precrt_observations\":%u,\"marker_count\":%u", host.entry_observations, host.marker_count);
    else if (host.entry_probe) printf(",\"entry_observations\":%u,\"marker_count\":%u", host.entry_observations, host.marker_count);
    end_event();
    if (!watchdog_closed) {
        /* Failure remains nonzero; process teardown ends any unjoined helper. */
        ExitProcess(96);
    }
    for (i = 0; i < 2; ++i) {
        Task *task = &host.tasks[i];
        if (task->job != NULL) CloseHandle(task->job);
        if (task->pi.hThread != NULL) CloseHandle(task->pi.hThread);
        if (task->pi.hProcess != NULL) CloseHandle(task->pi.hProcess);
        if (task->profile_folder != NULL) CoTaskMemFree(task->profile_folder);
        if (task->package != NULL) FreeSid(task->package);
    }
    return ok ? 0 : 1;
}

__declspec(noreturn) void WINAPI h3_precrt_entry(void)
{
    /* This custom PE entrypoint deliberately bypasses CRT startup and wmain.
     * It calls only the already imported process-termination API. */
    ExitProcess((UINT)PRECRT_MARKER_EXIT);
}

int wmain(int argc, wchar_t **argv)
{
    if (argc == 5 && wcscmp(argv[1], L"--entry-marker") == 0) return (int)ENTRY_MARKER_EXIT;
    if (argc > 1 && wcscmp(argv[1], L"--worker") == 0) return worker(argc, argv);
    if (argc > 1 && wcscmp(argv[1], L"--entry-lab") == 0) return run_lab(argc, argv);
    if (argc > 1 && wcscmp(argv[1], L"--precrt-lab") == 0) return run_lab(argc, argv);
    if (argc > 1 && wcscmp(argv[1], L"--lab") == 0) return run_lab(argc, argv);
    return 30;
}
