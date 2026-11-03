/* See machine_id.h. */
#include "machine_id.h"

#include <stdio.h>
#include <string.h>

#ifdef __APPLE__
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>
#endif

int machine_id_from_file(const char *path, char *out, size_t out_len) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    int ok = fgets(out, (int)out_len, fp) != NULL;
    (void)fclose(fp);
    if (!ok) return -1;
    char *nl = strchr(out, '\n');
    if (nl) *nl = '\0';
    return 0;
}

#ifdef __APPLE__
/* gethostuuid reads the same IOPlatformUUID that `ioreg -rd1 -c
 * IOPlatformExpertDevice` prints, so the fingerprint is unchanged. The
 * wait is gethostuuid's own argument, not a tunable: it bounds the one
 * call, and 36 chars plus a NUL is the uuid_unparse_upper output size. */
int machine_id_read(char *out, size_t out_len) {
    uuid_t id;
    const struct timespec wait = {5, 0};
    if (out_len < 37 || gethostuuid(id, &wait) != 0) return -1;
    uuid_unparse_upper(id, out);
    return 0;
}
#else
int machine_id_read(char *out, size_t out_len) {
    return machine_id_from_file("/etc/machine-id", out, out_len);
}
#endif
