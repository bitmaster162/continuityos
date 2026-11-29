/* Shared bounded I/O for one disposable service-custody experiment. */
#include "h3_service_custody.h"
#include <strsafe.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

static HANDLE output_handle;

void h3s_set_log(HANDLE log) { output_handle = log; }
const char *h3s_bool(int value) { return value ? "true" : "false"; }

int h3s_json_wide(const wchar_t *value, char *out, size_t capacity)
{
    size_t index, position = 0;
    if (value == NULL || capacity < 3) return 0;
    out[position++] = '"';
    for (index = 0; value[index] != L'\0'; ++index) {
        unsigned int character = (unsigned int)value[index];
        if (character == '"' || character == '\\') {
            if (position + 4 > capacity) return 0;
            out[position++] = '\\'; out[position++] = (char)character;
        } else if (character >= 32 && character <= 126) {
            if (position + 3 > capacity) return 0;
            out[position++] = (char)character;
        } else {
            if (position + 8 > capacity || FAILED(StringCchPrintfA(out + position, capacity - position, "\\u%04x", character))) return 0;
            position += 6;
        }
    }
    out[position++] = '"'; out[position] = '\0';
    return 1;
}

void h3s_emit(const char *format, ...)
{
    char line[4096];
    DWORD written;
    int length;
    va_list args;
    va_start(args, format);
    length = _vsnprintf_s(line, sizeof(line), _TRUNCATE, format, args);
    va_end(args);
    if (length < 0) return;
    if (output_handle == NULL) output_handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (output_handle != NULL && output_handle != INVALID_HANDLE_VALUE)
        (void)WriteFile(output_handle, line, (DWORD)length, &written, NULL);
}

void h3s_error(const char *role, const char *stage, DWORD error)
{
    h3s_emit("{\"event\":\"h3s_error\",\"role\":\"%s\",\"stage\":\"%s\",\"win32_error\":%lu}\n", role, stage, error);
}

int h3s_join(wchar_t out[H3S_PATH_CHARS], const wchar_t *base, const wchar_t *name)
{
    return SUCCEEDED(StringCchPrintfW(out, H3S_PATH_CHARS, L"%s\\%s", base, name));
}

int h3s_absolute(const wchar_t *input, wchar_t out[H3S_PATH_CHARS])
{
    size_t index;
    DWORD length = GetFullPathNameW(input, H3S_PATH_CHARS, out, NULL);
    if (length < 3 || length >= H3S_PATH_CHARS || out[1] != L':' || out[2] != L'\\'
            || !((out[0] >= L'A' && out[0] <= L'Z') || (out[0] >= L'a' && out[0] <= L'z'))) return 0;
    for (index = 3; index < length; ++index)
        if (out[index] == L'"' || out[index] == L':' || out[index] == L'\r' || out[index] == L'\n') return 0;
    while (length > 3 && out[length - 1] == L'\\') out[--length] = L'\0';
    return 1;
}

int h3s_under(const wchar_t *child, const wchar_t *parent)
{
    size_t length = wcslen(parent);
    return _wcsnicmp(child, parent, length) == 0 && child[length] == L'\\' && child[length + 1] != L'\0';
}

int h3s_ordinary(const wchar_t *path, int missing_leaf)
{
    wchar_t part[H3S_PATH_CHARS];
    size_t index, length = wcslen(path);
    DWORD attributes, error;
    if (length < 3 || FAILED(StringCchCopyW(part, ARRAYSIZE(part), path))) return 0;
    part[3] = L'\0';
    attributes = GetFileAttributesW(part);
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)
            || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
    if (FAILED(StringCchCopyW(part, ARRAYSIZE(part), path))) return 0;
    for (index = 3; index <= length; ++index) {
        wchar_t saved;
        if (index != length && part[index] != L'\\') continue;
        if (index == 3 && length == 3) return !missing_leaf;
        saved = part[index]; part[index] = L'\0';
        attributes = GetFileAttributesW(part); error = GetLastError(); part[index] = saved;
        if (attributes == INVALID_FILE_ATTRIBUTES)
            return missing_leaf && index == length && error == ERROR_FILE_NOT_FOUND;
        if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) return 0;
        if (index != length && !(attributes & FILE_ATTRIBUTE_DIRECTORY)) return 0;
        if (index == length && missing_leaf) return 0;
    }
    return 1;
}

int h3s_command(wchar_t *out, size_t capacity, const wchar_t *image, const wchar_t **args, size_t count)
{
    size_t index;
    if (wcschr(image, L'"') != NULL || FAILED(StringCchPrintfW(out, capacity, L"\"%s\"", image))) return 0;
    for (index = 0; index < count; ++index) {
        size_t length = wcslen(args[index]);
        if (wcschr(args[index], L'"') != NULL || (length && args[index][length - 1] == L'\\')
                || FAILED(StringCchCatW(out, capacity, L" \""))
                || FAILED(StringCchCatW(out, capacity, args[index]))
                || FAILED(StringCchCatW(out, capacity, L"\""))) return 0;
    }
    return 1;
}

int h3s_environment(wchar_t *out, size_t capacity, const wchar_t *temporary)
{
    wchar_t windows[H3S_PATH_CHARS];
    wchar_t *next = out;
    size_t left = capacity, used;
    DWORD count = GetWindowsDirectoryW(windows, ARRAYSIZE(windows));
    if (count == 0 || count >= ARRAYSIZE(windows)) return 0;
#define ENV(key, value) do { \
    if (FAILED(StringCchPrintfW(next, left, L"%s=%s", (key), (value)))) return 0; \
    used = wcslen(next) + 1; next += used; left -= used; \
} while (0)
    ENV(L"SystemRoot", windows);
    ENV(L"TEMP", temporary);
    ENV(L"TMP", temporary);
    ENV(L"WINDIR", windows);
#undef ENV
    if (left == 0) return 0;
    *next = L'\0';
    return 1;
}

BYTE *h3s_read(const wchar_t *path, DWORD limit, DWORD *length)
{
    HANDLE file;
    BY_HANDLE_FILE_INFORMATION info;
    LARGE_INTEGER size;
    DWORD copied;
    BYTE *data = NULL;
    *length = 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return NULL;
    if (!GetFileInformationByHandle(file, &info) || info.nNumberOfLinks != 1
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
            || !GetFileSizeEx(file, &size) || size.QuadPart < 0 || size.QuadPart > limit) goto done;
    data = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)size.QuadPart + 1);
    if (data == NULL || !ReadFile(file, data, (DWORD)size.QuadPart, &copied, NULL) || copied != size.QuadPart) {
        if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
        data = NULL; goto done;
    }
    *length = copied;
done:
    CloseHandle(file);
    return data;
}

int h3s_write_new(const wchar_t *path, const void *data, DWORD length, PSECURITY_DESCRIPTOR descriptor)
{
    SECURITY_ATTRIBUTES attributes;
    HANDLE file;
    DWORD written, error = ERROR_SUCCESS;
    int ok;
    ZeroMemory(&attributes, sizeof(attributes));
    attributes.nLength = sizeof(attributes); attributes.lpSecurityDescriptor = descriptor;
    file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(file, data, length, &written, NULL) && written == length && FlushFileBuffers(file);
    if (!ok) error = GetLastError();
    CloseHandle(file);
    if (!ok) SetLastError(error);
    return ok;
}

int h3s_valid_ledger(const H3sLedger *ledger)
{
    size_t index;
    wchar_t expected[H3S_NAME_CHARS], root[H3S_PATH_CHARS], *base;
    if (ledger->magic != H3S_LEDGER_MAGIC || ledger->version != H3S_LEDGER_VERSION
            || ledger->bytes != sizeof(*ledger) || ledger->nonce[32] != '\0'
            || ledger->root[H3S_PATH_CHARS - 1] || ledger->evidence[H3S_PATH_CHARS - 1]
            || ledger->control[H3S_PATH_CHARS - 1] || ledger->service[H3S_NAME_CHARS - 1]
            || ledger->user[20] || ledger->pipe[159] || ledger->endpoint[LAB_MAX_ENDPOINT_CHARS - 1]) return 0;
    for (index = 0; index < 32; ++index)
        if (!((ledger->nonce[index] >= '0' && ledger->nonce[index] <= '9')
                || (ledger->nonce[index] >= 'a' && ledger->nonce[index] <= 'f'))) return 0;
    if (!h3s_absolute(ledger->root, root) || _wcsicmp(root, ledger->root) != 0
            || FAILED(StringCchPrintfW(expected, ARRAYSIZE(expected), L"cos_h3b_%S", ledger->nonce))
            || wcscmp(expected, ledger->service) != 0
            || FAILED(StringCchPrintfW(expected, ARRAYSIZE(expected), L"h3b_%.16S", ledger->nonce))
            || wcscmp(expected, ledger->user) != 0) return 0;
    base = wcsrchr(root, L'\\');
    if (base == NULL || FAILED(StringCchPrintfW(expected, ARRAYSIZE(expected), L"ContinuityOS_H3_ServiceLab_%S", ledger->nonce))
            || wcscmp(base + 1, expected) != 0 || !IsValidSid((PSID)ledger->controller_sid)) return 0;
    if ((ledger->user_sid_known && !IsValidSid((PSID)ledger->user_sid))
            || (ledger->service_sid_known && !IsValidSid((PSID)ledger->service_sid))) return 0;
    return lab_endpoint_valid(ledger->endpoint);
}

int h3s_read_ledger(const wchar_t *path, H3sLedger *ledger)
{
    DWORD length;
    BYTE *data = h3s_read(path, sizeof(*ledger), &length);
    int valid = data != NULL && length == sizeof(*ledger);
    if (valid) { memcpy(ledger, data, sizeof(*ledger)); valid = h3s_valid_ledger(ledger); }
    if (data != NULL) HeapFree(GetProcessHeap(), 0, data);
    return valid;
}

void h3s_frame(H3sFrame *frame, DWORD type, const H3sLedger *ledger)
{
    ZeroMemory(frame, sizeof(*frame));
    frame->magic = H3S_LEDGER_MAGIC; frame->type = type;
    memcpy(frame->nonce, ledger->nonce, sizeof(frame->nonce));
}

int h3s_frame_valid(const H3sFrame *frame, const H3sLedger *ledger)
{
    return frame->magic == H3S_LEDGER_MAGIC && memcmp(frame->nonce, ledger->nonce, sizeof(frame->nonce)) == 0;
}

int h3s_pipe_transfer(HANDLE pipe, H3sFrame *frame, int writing, DWORD timeout)
{
    OVERLAPPED operation;
    DWORD transferred = 0, error, wait;
    BOOL immediate;
    int ok = 0;
    ZeroMemory(&operation, sizeof(operation));
    operation.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (operation.hEvent == NULL) return 0;
    immediate = writing ? WriteFile(pipe, frame, sizeof(*frame), &transferred, &operation)
        : ReadFile(pipe, frame, sizeof(*frame), &transferred, &operation);
    error = immediate ? ERROR_SUCCESS : GetLastError();
    if (!immediate && error == ERROR_IO_PENDING) {
        wait = WaitForSingleObject(operation.hEvent, timeout);
        if (wait == WAIT_OBJECT_0) {
            immediate = GetOverlappedResult(pipe, &operation, &transferred, FALSE);
            error = immediate ? ERROR_SUCCESS : GetLastError();
        } else {
            error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
            (void)CancelIoEx(pipe, &operation);
            (void)GetOverlappedResult(pipe, &operation, &transferred, TRUE);
        }
    }
    if (error == ERROR_SUCCESS && transferred == sizeof(*frame)) ok = 1;
    else if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
    CloseHandle(operation.hEvent);
    if (!ok) SetLastError(error);
    return ok;
}

int h3s_remove_tree(const wchar_t *path, unsigned int depth, unsigned int *entries)
{
    WIN32_FIND_DATAW item;
    wchar_t pattern[H3S_PATH_CHARS], child[H3S_PATH_CHARS];
    HANDLE search;
    DWORD attributes = GetFileAttributesW(path), error = GetLastError();
    int ok = 1;
    if (attributes == INVALID_FILE_ATTRIBUTES) return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)
            || depth > 8 || !h3s_join(pattern, path, L"*")) return 0;
    search = FindFirstFileW(pattern, &item);
    if (search == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND && RemoveDirectoryW(path);
    do {
        if (wcscmp(item.cFileName, L".") == 0 || wcscmp(item.cFileName, L"..") == 0) continue;
        if (++*entries > 256 || !h3s_join(child, path, item.cFileName)) { ok = 0; break; }
        if (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { ok = 0; break; }
            ok = h3s_remove_tree(child, depth + 1, entries);
        } else if (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { ok = 0; break; }
        else ok = DeleteFileW(child) != 0;
        if (!ok) break;
    } while (FindNextFileW(search, &item));
    error = GetLastError();
    FindClose(search);
    return ok && error == ERROR_NO_MORE_FILES && RemoveDirectoryW(path);
}
