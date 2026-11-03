/* This host's stable identifier, the machine-id half of the `--setup`
 * fingerprint (device_id.h). Read in-process on both platforms: no shell,
 * no subprocess, nothing of the environment. */
#ifndef SKYTALE_MACHINE_ID_H
#define SKYTALE_MACHINE_ID_H

#include <stddef.h>

/* The first line of the file at `path` into out, its newline dropped; 0, or
 * -1 when the file is missing or empty. What the Linux read of
 * /etc/machine-id is, and the seam the tests drive on every platform. */
int machine_id_from_file(const char *path, char *out, size_t out_len);

/* This host's id: the IOPlatformUUID on macOS, the first line of
 * /etc/machine-id elsewhere. Matches DeviceIdMachineIdFn, so it is what
 * device_id_compute is handed. Returns 0, or -1 when the host has none. */
int machine_id_read(char *out, size_t out_len);

#endif /* SKYTALE_MACHINE_ID_H */
