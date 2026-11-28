/* Real SCM wrapper. Its only executable targets are the staged, unchanged B0s. */
#include "h3_service_custody.h"
#include <sddl.h>
#include <strsafe.h>
#include <string.h>

static H3sLedger config;
static SERVICE_STATUS_HANDLE service_status_handle;
static SERVICE_STATUS service_status;
static HANDLE stop_event, service_job, service_pipe = INVALID_HANDLE_VALUE, service_log = INVALID_HANDLE_VALUE;
static PROCESS_INFORMATION broker, verifier, wrongpin;
static wchar_t service_run[H3S_PATH_CHARS];
static wchar_t service_environment[H3S_PATH_CHARS * 4u];
static DWORD wrapper_result = ERROR_SERVICE_SPECIFIC_ERROR;
static int unconfirmed_child;

static int report_status(DWORD value, DWORD error)
{
    service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    service_status.dwCurrentState = value;
    service_status.dwControlsAccepted = value == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0;
    service_status.dwWin32ExitCode = error;
    service_status.dwCheckPoint = value == SERVICE_START_PENDING ? 1 : 0;
    service_status.dwWaitHint = value == SERVICE_START_PENDING ? 10000 : 0;
    return SetServiceStatus(service_status_handle, &service_status) != 0;
}

static DWORD WINAPI control_handler(DWORD control, DWORD type, void *data, void *context)
{
    (void)type; (void)data; (void)context;
    if (control == SERVICE_CONTROL_STOP) {
        if (stop_event != NULL) (void)SetEvent(stop_event);
        return NO_ERROR;
    }
    if (control == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static int launch_b0(PROCESS_INFORMATION *process, const wchar_t *relative_image,
        const wchar_t *relative_pin, const wchar_t *mode, const wchar_t *label)
{
    STARTUPINFOEXW startup;
    SECURITY_ATTRIBUTES attributes;
    HANDLE handles[3] = {INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE};
    wchar_t image[H3S_PATH_CHARS], pin[H3S_PATH_CHARS], command[H3S_COMMAND_CHARS];
    wchar_t stdout_path[H3S_PATH_CHARS], stderr_path[H3S_PATH_CHARS], name[80];
    const wchar_t *arguments[4];
    SIZE_T bytes = 0;
    DWORD error = ERROR_INVALID_DATA, index;
    const char *stage = "B0_PATHS";
    int ok = 0, initialized = 0;
    ZeroMemory(process, sizeof(*process)); ZeroMemory(&startup, sizeof(startup)); ZeroMemory(&attributes, sizeof(attributes));
    startup.StartupInfo.cb = sizeof(startup); attributes.nLength = sizeof(attributes); attributes.bInheritHandle = TRUE;
    if (!h3s_join(image, config.root, relative_image) || !h3s_join(pin, config.root, relative_pin)
            || !h3s_ordinary(image, 0) || !h3s_ordinary(service_run, 0)
            || FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"%s.stdout.log", label))
            || !h3s_join(stdout_path, service_run, name)
            || FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"%s.stderr.log", label))
            || !h3s_join(stderr_path, service_run, name)) goto done;
    arguments[0] = L"--lab"; arguments[1] = config.endpoint; arguments[2] = pin; arguments[3] = mode;
    stage = "B0_COMMAND";
    if (!h3s_command(command, ARRAYSIZE(command), image, arguments, ARRAYSIZE(arguments))) goto done;
    stage = "B0_ATTRIBUTE_SIZE";
    if (InitializeProcThreadAttributeList(NULL, 1, 0, &bytes)) goto done;
    error = GetLastError();
    if (error != ERROR_INSUFFICIENT_BUFFER || bytes == 0) goto done;
    stage = "B0_ATTRIBUTE_ALLOC";
    startup.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, bytes);
    if (startup.lpAttributeList == NULL) { error = ERROR_NOT_ENOUGH_MEMORY; goto done; }
    stage = "B0_ATTRIBUTE_INIT";
    if (!InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &bytes)) { error = GetLastError(); goto done; }
    initialized = 1;
    stage = "B0_STDIN";
    handles[0] = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (handles[0] == INVALID_HANDLE_VALUE) { error = GetLastError(); goto done; }
    stage = "B0_STDOUT";
    handles[1] = CreateFileW(stdout_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (handles[1] == INVALID_HANDLE_VALUE) { error = GetLastError(); goto done; }
    stage = "B0_STDERR";
    handles[2] = CreateFileW(stderr_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (handles[2] == INVALID_HANDLE_VALUE) { error = GetLastError(); goto done; }
    stage = "B0_HANDLE_LIST";
    if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles, sizeof(handles), NULL, NULL)) { error = GetLastError(); goto done; }
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0]; startup.StartupInfo.hStdOutput = handles[1]; startup.StartupInfo.hStdError = handles[2];
    stage = "B0_CREATE_PROCESS";
    if (!CreateProcessW(image, command, NULL, NULL, TRUE,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            service_environment, service_run, &startup.StartupInfo, process)) { error = GetLastError(); goto done; }
    stage = "B0_ASSIGN_JOB";
    if (!AssignProcessToJobObject(service_job, process->hProcess)) { error = GetLastError(); goto done; }
    ok = 1;
done:
    if (!ok) {
        h3s_error("service", stage, error);
        if (process->hProcess != NULL) {
            (void)TerminateProcess(process->hProcess, 92);
            if (WaitForSingleObject(process->hProcess, 2000) != WAIT_OBJECT_0) unconfirmed_child = 1;
            /* Retain handles for stop_children, including an unassigned child. */
        }
    }
    for (index = 0; index < ARRAYSIZE(handles); ++index) if (handles[index] != INVALID_HANDLE_VALUE) CloseHandle(handles[index]);
    if (initialized) DeleteProcThreadAttributeList(startup.lpAttributeList);
    if (startup.lpAttributeList != NULL) HeapFree(GetProcessHeap(), 0, startup.lpAttributeList);
    if (!ok) SetLastError(error);
    return ok;
}

static void handles_frame(H3sFrame *reply, DWORD type, const PROCESS_INFORMATION *process)
{
    h3s_frame(reply, type, &config);
    reply->pid = process->dwProcessId; reply->tid = process->dwThreadId;
    reply->process_handle = (ULONGLONG)(ULONG_PTR)process->hProcess;
    reply->thread_handle = (ULONGLONG)(ULONG_PTR)process->hThread;
}

static int run_client(PROCESS_INFORMATION *process, DWORD *exit_code)
{
    HANDLE waits[2];
    DWORD wait;
    if (ResumeThread(process->hThread) != 1) { SetLastError(ERROR_INVALID_STATE); return 0; }
    waits[0] = stop_event; waits[1] = process->hProcess;
    wait = WaitForMultipleObjects(2, waits, FALSE, 12000);
    if (wait != WAIT_OBJECT_0 + 1) { SetLastError(wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_OPERATION_ABORTED); return 0; }
    return GetExitCodeProcess(process->hProcess, exit_code) != 0;
}

static int stop_children(void)
{
    PROCESS_INFORMATION *children[] = {&wrongpin, &verifier, &broker};
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
    size_t index;
    int valid = !unconfirmed_child;
    if (service_job != NULL && !TerminateJobObject(service_job, 0)) valid = 0;
    for (index = 0; index < ARRAYSIZE(children); ++index) {
        PROCESS_INFORMATION *child = children[index];
        if (child->hProcess == NULL) continue;
        if (WaitForSingleObject(child->hProcess, 0) == WAIT_TIMEOUT) (void)TerminateProcess(child->hProcess, 92);
        if (WaitForSingleObject(child->hProcess, 2000) != WAIT_OBJECT_0) valid = 0;
        CloseHandle(child->hThread); CloseHandle(child->hProcess); ZeroMemory(child, sizeof(*child));
    }
    if (service_job != NULL) {
        if (!QueryInformationJobObject(service_job, JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), NULL)
                || accounting.ActiveProcesses != 0) valid = 0;
        CloseHandle(service_job); service_job = NULL;
    }
    return valid;
}

static void diagnostic_dword(char out[32], DWORD value, int observed)
{
    if (observed) (void)StringCchPrintfA(out, 32, "%lu", value);
    else (void)StringCchCopyA(out, 32, "null");
}

/* Self-observation only. The controller must still bind the SCM process/token. */
static void preconnect_token(const FILETIME *creation)
{
    union { TOKEN_USER user; BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } user_info;
    union { TOKEN_MANDATORY_LABEL label; BYTE bytes[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE]; } label_info;
    TOKEN_ELEVATION elevation;
    TOKEN_TYPE type;
    HANDLE token = NULL;
    LPWSTR sid_text = NULL;
    DWORD saved_error = GetLastError(), open_error = ERROR_SUCCESS, close_error = ERROR_SUCCESS, bytes;
    DWORD user_error = ERROR_SUCCESS, user_decode = ERROR_SUCCESS, sid_error = ERROR_SUCCESS, sid_json_error = ERROR_SUCCESS;
    DWORD integrity_error = ERROR_SUCCESS, integrity_decode = ERROR_SUCCESS, elevation_error = ERROR_SUCCESS, type_error = ERROR_SUCCESS;
    DWORD integrity = 0;
    BYTE digest[32];
    char sid_json[256] = "null", sid_hash[65], sid_hash_json[68] = "null";
    char user_status[32], decode_status[32], sid_status[32], sid_json_status[32], integrity_status[32], integrity_decode_status[32];
    char elevation_status[32], type_status[32], close_status[32], integrity_json[32], elevated_json[32], type_json[32];
    const char *hash_ok = "null", *primary = "null", *expected_sid_match = "null";
    int queried = 0, user_decoded = 0, sid_converted = 0;
    ZeroMemory(&user_info, sizeof(user_info)); ZeroMemory(&label_info, sizeof(label_info));
    ZeroMemory(&elevation, sizeof(elevation)); type = TokenPrimary;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) open_error = GetLastError();
    else {
        queried = 1;
        if (!GetTokenInformation(token, TokenUser, &user_info, (DWORD)sizeof(user_info), &bytes)) user_error = GetLastError();
        else if (!IsValidSid(user_info.user.User.Sid)) user_decode = ERROR_INVALID_SID;
        else {
            user_decoded = 1;
            expected_sid_match = h3s_bool(EqualSid(user_info.user.User.Sid, config.service_sid));
            if (!ConvertSidToStringSidW(user_info.user.User.Sid, &sid_text)) sid_error = GetLastError();
            else {
                sid_converted = 1;
                if (!h3s_json_wide(sid_text, sid_json, ARRAYSIZE(sid_json))) {
                    sid_json_error = ERROR_INSUFFICIENT_BUFFER; (void)StringCchCopyA(sid_json, ARRAYSIZE(sid_json), "null");
                }
            }
            hash_ok = h3s_bool(lab_sha256(user_info.user.User.Sid, GetLengthSid(user_info.user.User.Sid), digest));
            if (strcmp(hash_ok, "true") == 0) {
                lab_hex(digest, 32, sid_hash);
                (void)StringCchPrintfA(sid_hash_json, ARRAYSIZE(sid_hash_json), "\"%s\"", sid_hash);
            }
        }
        if (!GetTokenInformation(token, TokenIntegrityLevel, &label_info, (DWORD)sizeof(label_info), &bytes)) integrity_error = GetLastError();
        else if (!IsValidSid(label_info.label.Label.Sid) || *GetSidSubAuthorityCount(label_info.label.Label.Sid) == 0)
            integrity_decode = ERROR_INVALID_SID;
        else integrity = *GetSidSubAuthority(label_info.label.Label.Sid, (DWORD)*GetSidSubAuthorityCount(label_info.label.Label.Sid) - 1);
        if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes)) elevation_error = GetLastError();
        if (!GetTokenInformation(token, TokenType, &type, sizeof(type), &bytes)) type_error = GetLastError();
        else primary = h3s_bool(type == TokenPrimary);
        if (!CloseHandle(token)) close_error = GetLastError();
        token = NULL;
    }
    diagnostic_dword(user_status, user_error, queried);
    diagnostic_dword(decode_status, user_decode, queried && user_error == ERROR_SUCCESS);
    diagnostic_dword(sid_status, sid_error, user_decoded);
    diagnostic_dword(sid_json_status, sid_json_error, sid_converted);
    diagnostic_dword(integrity_status, integrity_error, queried);
    diagnostic_dword(integrity_decode_status, integrity_decode, queried && integrity_error == ERROR_SUCCESS);
    diagnostic_dword(elevation_status, elevation_error, queried);
    diagnostic_dword(type_status, type_error, queried);
    diagnostic_dword(close_status, close_error, queried);
    diagnostic_dword(integrity_json, integrity, queried && integrity_error == ERROR_SUCCESS && integrity_decode == ERROR_SUCCESS);
    diagnostic_dword(elevated_json, elevation.TokenIsElevated, queried && elevation_error == ERROR_SUCCESS);
    diagnostic_dword(type_json, (DWORD)type, queried && type_error == ERROR_SUCCESS);
    h3s_emit("{\"event\":\"h3s_service_preconnect_token\",\"role\":\"service\",\"pid\":%lu,\"creation_time\":\"%08lx:%08lx\",\"client_access\":%lu,"
        "\"token_open_error\":%lu,\"user_query_error\":%s,\"user_sid_decode_error\":%s,\"user_sid_error\":%s,\"user_sid_json_error\":%s,"
        "\"user_sid_hash_ok\":%s,\"user_sid\":%s,\"user_sid_sha256\":%s,\"integrity_query_error\":%s,\"integrity_decode_error\":%s,"
        "\"integrity_rid\":%s,\"elevation_query_error\":%s,\"elevated\":%s,\"type_query_error\":%s,\"token_type\":%s,\"primary\":%s,"
        "\"expected_sid_match\":%s,\"token_close_error\":%s,\"controller_bound\":false,\"diagnostic_only\":true}\n",
        GetCurrentProcessId(), creation->dwHighDateTime, creation->dwLowDateTime, (DWORD)H3S_PIPE_CLIENT_ACCESS,
        open_error, user_status, decode_status, sid_status, sid_json_status, hash_ok, sid_json, sid_hash_json,
        integrity_status, integrity_decode_status, integrity_json, elevation_status, elevated_json, type_status, type_json,
        primary, expected_sid_match, close_status);
    if (sid_text != NULL) LocalFree(sid_text);
    SetLastError(saved_error);
}

static void WINAPI service_entry(DWORD argc, wchar_t **argv)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    H3sFrame request, reply;
    wchar_t path[H3S_PATH_CHARS];
    ULONGLONG deadline = GetTickCount64() + 90000;
    DWORD error = ERROR_INVALID_DATA;
    FILETIME creation, exited, kernel, user;
    const char *stage = "SERVICE_REGISTER";
    int ok = 0, broker_resumed = 0, verifier_resumed = 0, wrong_resumed = 0, children_stopped;
    (void)argc; (void)argv;
    service_status_handle = RegisterServiceCtrlHandlerExW(config.service, control_handler, NULL);
    if (service_status_handle == NULL) { wrapper_result = GetLastError(); return; }
    if (!report_status(SERVICE_START_PENDING, NO_ERROR)) { error = GetLastError(); goto done; }
    stage = "SERVICE_STOP_EVENT";
    stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (stop_event == NULL) { error = GetLastError(); goto done; }
    stage = "SERVICE_LOG";
    if (!h3s_join(service_run, config.root, L"run") || !h3s_join(path, service_run, L"service.ndjson")) goto done;
    service_log = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (service_log == INVALID_HANDLE_VALUE) { error = GetLastError(); goto done; }
    h3s_set_log(service_log);
    stage = "SERVICE_PROCESS_IDENTITY";
    if (!GetProcessTimes(GetCurrentProcess(), &creation, &exited, &kernel, &user)) { error = GetLastError(); goto done; }
    h3s_emit("{\"event\":\"h3s_service_identity\",\"pid\":%lu,\"creation_time\":\"%08lx:%08lx\"}\n",
        GetCurrentProcessId(), creation.dwHighDateTime, creation.dwLowDateTime);
    stage = "SERVICE_ENVIRONMENT";
    if (!h3s_environment(service_environment, ARRAYSIZE(service_environment), service_run)) goto done;
    stage = "SERVICE_JOB";
    service_job = CreateJobObjectW(NULL, NULL);
    if (service_job == NULL) { error = GetLastError(); goto done; }
    ZeroMemory(&limits, sizeof(limits)); limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(service_job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) { error = GetLastError(); goto done; }
    preconnect_token(&creation);
    stage = "SERVICE_PIPE_OPEN";
    service_pipe = CreateFileW(config.pipe, H3S_PIPE_CLIENT_ACCESS, 0, NULL,
        OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (service_pipe == INVALID_HANDLE_VALUE) { error = GetLastError(); goto done; }
    stage = "SERVICE_RUNNING";
    if (!report_status(SERVICE_RUNNING, NO_ERROR)) { error = GetLastError(); goto done; }
    h3s_frame(&reply, H3S_HELLO, &config); reply.pid = GetCurrentProcessId();
    stage = "SERVICE_HELLO";
    if (!h3s_pipe_transfer(service_pipe, &reply, 1, 5000)) { error = GetLastError(); goto done; }
    h3s_emit("{\"event\":\"h3s_service_started\",\"pid\":%lu,\"scm_dispatcher\":true}\n", GetCurrentProcessId());
    for (;;) {
        if (WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) { ok = 1; break; }
        if (GetTickCount64() >= deadline) { stage = "SERVICE_DEADLINE"; error = ERROR_TIMEOUT; goto done; }
        stage = "SERVICE_COMMAND_READ";
        if (!h3s_pipe_transfer(service_pipe, &request, 0, 1000)) {
            error = GetLastError(); if (error == ERROR_TIMEOUT) continue; goto done;
        }
        stage = "SERVICE_COMMAND_CONTRACT"; error = ERROR_INVALID_DATA;
        if (!h3s_frame_valid(&request, &config)) goto done;
        h3s_frame(&reply, H3S_DONE, &config);
        if (request.type == H3S_START_BROKER && broker.hProcess == NULL) {
            if (!launch_b0(&broker, L"bin\\broker.exe", L"data\\pin.bin", L"good", L"broker")) { error = GetLastError(); goto done; }
            handles_frame(&reply, H3S_BROKER, &broker);
        } else if (request.type == H3S_RESUME_BROKER && broker.hProcess != NULL && !broker_resumed) {
            if (ResumeThread(broker.hThread) != 1) { error = GetLastError(); goto done; }
            broker_resumed = 1;
        } else if (request.type == H3S_CREATE_VERIFIER && broker_resumed && verifier.hProcess == NULL) {
            if (!launch_b0(&verifier, L"bin\\verifier.exe", L"data\\pin.bin", L"verify", L"verifier")) { error = GetLastError(); goto done; }
            handles_frame(&reply, H3S_VERIFIER, &verifier);
        } else if (request.type == H3S_RESUME_VERIFIER && verifier.hProcess != NULL && !verifier_resumed) {
            if (!run_client(&verifier, &reply.exit_code)) { error = GetLastError(); goto done; }
            verifier_resumed = 1;
        } else if (request.type == H3S_WRONG_PIN && verifier_resumed && wrongpin.hProcess == NULL) {
            if (!launch_b0(&wrongpin, L"bin\\verifier.exe", L"data\\wrong-pin.bin", L"verify", L"wrongpin")) { error = GetLastError(); goto done; }
            handles_frame(&reply, H3S_WRONG_PIN, &wrongpin);
        } else if (request.type == H3S_RUN_WRONG_PIN && wrongpin.hProcess != NULL && !wrong_resumed) {
            if (!run_client(&wrongpin, &reply.exit_code)) { error = GetLastError(); goto done; }
            wrong_resumed = 1;
        } else if (request.type == H3S_STOP) {
            ok = 1; break;
        } else goto done;
        stage = "SERVICE_REPLY";
        if (!h3s_pipe_transfer(service_pipe, &reply, 1, 5000)) { error = GetLastError(); goto done; }
    }
done:
    if (!ok) h3s_error("service", stage, error);
    if (service_status_handle != NULL) (void)report_status(SERVICE_STOP_PENDING, NO_ERROR);
    children_stopped = stop_children();
    h3s_emit("{\"event\":\"h3s_service_cleanup\",\"pid\":%lu,\"children_stopped\":%s,\"valid\":%s}\n",
        GetCurrentProcessId(), h3s_bool(children_stopped), h3s_bool(ok && children_stopped));
    if (service_pipe != INVALID_HANDLE_VALUE) { CloseHandle(service_pipe); service_pipe = INVALID_HANDLE_VALUE; }
    if (service_log != INVALID_HANDLE_VALUE) { CloseHandle(service_log); service_log = INVALID_HANDLE_VALUE; }
    if (stop_event != NULL) { CloseHandle(stop_event); stop_event = NULL; }
    wrapper_result = ok && children_stopped ? ERROR_SUCCESS : error;
    if (service_status_handle != NULL) (void)report_status(SERVICE_STOPPED, wrapper_result);
}

int h3s_service_main(int argc, wchar_t **argv)
{
    SERVICE_TABLE_ENTRYW table[2];
    wchar_t expected[H3S_PATH_CHARS];
    if (argc != 3 || !h3s_ordinary(argv[2], 0) || !h3s_read_ledger(argv[2], &config)
            || !config.service_created || !config.service_sid_known || !config.account_created
            || !h3s_join(expected, config.root, L"ownership.bin") || _wcsicmp(expected, argv[2]) != 0) return 90;
    ZeroMemory(table, sizeof(table)); table[0].lpServiceName = config.service; table[0].lpServiceProc = service_entry;
    if (!StartServiceCtrlDispatcherW(table)) return (int)GetLastError();
    return wrapper_result == ERROR_SUCCESS ? 0 : 1;
}
