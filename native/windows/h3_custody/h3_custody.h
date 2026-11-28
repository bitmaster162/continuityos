#ifndef H3_CUSTODY_H
#define H3_CUSTODY_H

/* R7B1-a: disposable AppContainer access-primitives experiment only. */
#include "../h3_probe/h3_probe_common.h"

#define CUSTODY_PATH_CHARS 2048u
#define CUSTODY_CONTROL_BYTES 32u
#define CUSTODY_MAX_FILE_BYTES (64ULL * 1024ULL * 1024ULL)
#define CUSTODY_FILE_RIGHTS 20u
#define CUSTODY_PROCESS_RIGHTS 18u
#define CUSTODY_MAX_ANCESTORS 32u

extern const BYTE custody_control[CUSTODY_CONTROL_BYTES];

/* Bounded read of an ordinary, non-reparse file; closes its handle before return.
 * This computes content evidence, not a production trust anchor. */
int custody_hash_file(const wchar_t *path, BYTE digest[32], ULONGLONG *bytes);

/* Host dispatches these modes with the original argc/argv, without any inherited
 * handles. Each writes a new bounded report under the allowed control directory.
 * --files ordinary|appcontainer pin verifier trusted fixture control report
 * --processes ordinary|appcontainer broker_pid verifier_pid control report
 */
int custody_probe_files(int argc, wchar_t **argv);
int custody_probe_processes(int argc, wchar_t **argv);

#endif
