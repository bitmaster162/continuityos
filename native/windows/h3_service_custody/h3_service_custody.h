#ifndef H3_SERVICE_CUSTODY_H
#define H3_SERVICE_CUSTODY_H

/* R7B1-b: owned service/account experiment on a disposable Windows CI VM. */
#include "../h3_probe/h3_probe_common.h"

#define H3S_PATH_CHARS 512u
#define H3S_COMMAND_CHARS 1024u
#define H3S_CONTROL_BYTES 32u
#define H3S_MAX_FILE_BYTES (64ULL * 1024ULL * 1024ULL)
#define H3S_MAX_ANCESTORS 32u
#define H3S_ARTIFACT_RIGHTS 35u
#define H3S_PIN_RIGHTS 5u
#define H3S_PROCESS_RIGHTS 36u
#define H3S_SERVICE_RIGHTS 8u
#define H3S_SCM_RIGHTS 1u

extern const BYTE h3s_control[H3S_CONTROL_BYTES];
int h3s_hash_file(const wchar_t *path, BYTE digest[32], ULONGLONG *bytes);

/* Exact argv contract (argc == 11):
 * --probe artifacts|pin|processes root control service report
 *         controller_pid service_pid broker_pid verifier_pid
 * artifacts: protected bin images are not loaded yet; service/broker/verifier=0.
 * pin: actual broker pin exists, verifier=0.
 * processes: all four target processes exist, verifier is suspended.
 * Caller uses a separate protected probe\\probe.exe copy, never bin\\service.exe.
 * Each invocation writes one CREATE_NEW report and a phase-named control file.
 */
int h3s_probe_main(int argc, wchar_t **argv);

/* Native host and SCM service entry points are implemented separately. */
int h3s_host_main(int argc, wchar_t **argv);
int h3s_service_main(int argc, wchar_t **argv);
/* Read-only exact-LUID observation; never establishes profile cleanup. */
int h3s_observe_logon_main(int argc, wchar_t **argv);

#define H3S_LEDGER_MAGIC 0x48335342u
#define H3S_LEDGER_VERSION 1u
#define H3S_REPORT_LIMIT (128u * 1024u)
#define H3S_LOG_LIMIT (1024u * 1024u)
#define H3S_ACTIVE_MS 120000u
#define H3S_CLEANUP_MS 25000u
#define H3S_NAME_CHARS 64u
#define H3S_SID_CHARS 192u
/* Individual trusted-client rights; never FILE_CREATE_PIPE_INSTANCE. */
#define H3S_PIPE_CLIENT_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE)

typedef struct H3sLedger {
    DWORD magic, version, bytes;
    char nonce[33];
    wchar_t service[H3S_NAME_CHARS], user[21];
    wchar_t root[H3S_PATH_CHARS], evidence[H3S_PATH_CHARS], control[H3S_PATH_CHARS];
    wchar_t pipe[160], endpoint[LAB_MAX_ENDPOINT_CHARS];
    BYTE controller_sid[SECURITY_MAX_SID_SIZE];
    BYTE user_sid[SECURITY_MAX_SID_SIZE], service_sid[SECURITY_MAX_SID_SIZE];
    BYTE host_sha256[32], broker_sha256[32], verifier_sha256[32];
    DWORD account_created, service_created, user_sid_known, service_sid_known;
    DWORD user_profile_absent_before, service_profile_absent_before;
    DWORD service_start_attempted;
    DWORD names_absent_before;
    DWORD standard_launch_in_progress;
} H3sLedger;

typedef struct H3sFrame {
    DWORD magic, type, status, pid, tid, exit_code;
    ULONGLONG process_handle, thread_handle;
    char nonce[33];
} H3sFrame;

enum H3sMessage {
    H3S_HELLO = 1, H3S_BROKER = 2, H3S_VERIFIER = 3, H3S_DONE = 4,
    H3S_START_BROKER = 10, H3S_RESUME_BROKER = 11,
    H3S_CREATE_VERIFIER = 12, H3S_RESUME_VERIFIER = 13,
    H3S_WRONG_PIN = 14, H3S_STOP = 15, H3S_RUN_WRONG_PIN = 16
};

void h3s_set_log(HANDLE log);
void h3s_emit(const char *format, ...);
void h3s_error(const char *role, const char *stage, DWORD error);
const char *h3s_bool(int value);
/* Produces a complete quoted JSON string token, without changing the input. */
int h3s_json_wide(const wchar_t *value, char *out, size_t capacity);
int h3s_join(wchar_t out[H3S_PATH_CHARS], const wchar_t *base, const wchar_t *name);
int h3s_absolute(const wchar_t *input, wchar_t out[H3S_PATH_CHARS]);
int h3s_under(const wchar_t *child, const wchar_t *parent);
int h3s_ordinary(const wchar_t *path, int missing_leaf);
int h3s_command(wchar_t *out, size_t capacity, const wchar_t *image, const wchar_t **args, size_t count);
int h3s_environment(wchar_t *out, size_t capacity, const wchar_t *temporary);
BYTE *h3s_read(const wchar_t *path, DWORD limit, DWORD *length);
int h3s_write_new(const wchar_t *path, const void *data, DWORD length, PSECURITY_DESCRIPTOR descriptor);
int h3s_read_ledger(const wchar_t *path, H3sLedger *ledger);
int h3s_valid_ledger(const H3sLedger *ledger);
int h3s_pipe_transfer(HANDLE pipe, H3sFrame *frame, int writing, DWORD timeout);
void h3s_frame(H3sFrame *frame, DWORD type, const H3sLedger *ledger);
int h3s_frame_valid(const H3sFrame *frame, const H3sLedger *ledger);
int h3s_remove_tree(const wchar_t *path, unsigned int depth, unsigned int *entries);

#endif
