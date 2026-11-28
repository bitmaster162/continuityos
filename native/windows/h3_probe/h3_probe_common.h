#ifndef H3_PROBE_COMMON_H
#define H3_PROBE_COMMON_H

/* Disposable native feasibility lab. These helpers confer no H3 authority. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#elif _WIN32_WINNT < 0x0A00
#error The H3 native feasibility lab requires a Windows 10 or later SDK target.
#endif

#include <stddef.h>
#include <windows.h>
#include <rpc.h>
#include <rpcasync.h>
#include <bcrypt.h>
#include "h3_probe.h"

#define LAB_CANARY_BYTES 32u
#define LAB_PUBLIC_BYTES 72u
#define LAB_PROOF_VERSION 1u
#define LAB_EXPECTED_EPOCH 1ULL
#define LAB_MAX_ALLOCATION (64u * 1024u)
#define LAB_MAX_ENDPOINT_CHARS 120u

extern const BYTE lab_installation[16];
extern const BYTE lab_session[16];
extern const BYTE lab_canary[LAB_CANARY_BYTES];

int lab_sha256(const BYTE *data, ULONG length, BYTE out[32]);
/* The caller supplies at least 2 * length + 1 output bytes. */
void lab_hex(const BYTE *data, size_t length, char *out);
int lab_random(BYTE *out, ULONG length);
/* Domain + explicit LE integers + fixed arrays; excludes signature and padding. */
int lab_proof_digest(const H3LabProof *proof, BYTE out[32]);

/* Copies the process TokenUser SID into caller-owned storage; no fallback. */
int lab_current_sid(BYTE *buffer, DWORD capacity, PSID *out);
int lab_endpoint_valid(const wchar_t *endpoint);

/* Returns only a successfully bound, exclusively owned fast handle.
 * The pin is the current lab user's SID, not a production service identity.
 * Local RPC ignores RPC_C_OPT_CALL_TIMEOUT: an external watchdog is required.
 */
RPC_STATUS lab_fast_bind(
    const wchar_t *endpoint,
    int wrong_sid,
    RPC_BINDING_HANDLE *out
);
/* Accepts only a handle returned successfully by lab_fast_bind, or NULL.
 * No other thread may be making a call on the handle during cleanup.
 */
void lab_close_binding(RPC_BINDING_HANDLE *binding);

/* Current-call Windows evidence; the caller must require a true return value. */
int lab_call_attributes(
    RPC_BINDING_HANDLE binding,
    RPC_CALL_ATTRIBUTES_V2_W *attributes
);

void *__RPC_USER midl_user_allocate(size_t size);
void __RPC_USER midl_user_free(void *pointer);

#endif
