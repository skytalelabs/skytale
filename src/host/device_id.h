/* The `--setup` device fingerprint: a stable per-machine identifier.
 * `--setup` prints it so the user can give it when registering an
 * install; this file only computes it. The machine id and the username
 * are both handed in, so the computation pulls nothing from the process it
 * runs in. */
#ifndef DEVICE_ID_H
#define DEVICE_ID_H

#include <stddef.h>

/* Writes the machine's own identifier into `out`; returns 0 on success. */
typedef int (*DeviceIdMachineIdFn)(char *out, size_t out_len);

/* Who the fingerprint belongs to: $USER when the host sets it, $LOGNAME
 * otherwise, NULL when neither is set. */
const char *device_id_username(const char *user, const char *logname);

/* Writes 64 hex chars plus a NUL: HMAC-SHA256 over "<machine-id>:<user>".
 * A machine-id source that fails contributes nothing, leaving an identity
 * that still depends on the username; a NULL username drops the separator
 * too, which is the value a host with neither USER nor LOGNAME prints. */
void device_id_compute(char out[65], DeviceIdMachineIdFn machine_id_fn,
                       const char *username);

#endif
