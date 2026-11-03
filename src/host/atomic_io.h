/*
 * Atomic file write: tmp + fsync + rename. A power loss or kill -9
 * mid-write cannot leave a half-truncated state file for the next launch
 * to read back as junk (corrupt
 * keys_hash_cache -> redundant /cache POST; corrupt keys_failed_at ->
 * reset backoff = retry storm; corrupt protocol marker -> bogus key
 * regeneration).
 *
 * No network symbols here.
 */
#ifndef SKYTALE_ATOMIC_IO_H
#define SKYTALE_ATOMIC_IO_H

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* Returns 0 on success, -1 otherwise with the tmp file unlinked and the
 * previous file at path (if any) untouched. The tmp name is unique, so two
 * processes writing one path cannot write into each other's tmp. */
static inline int atomic_write(const char *path, const void *data, size_t len) {
    char tmp[640];
    snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
    int fd = mkstemp(tmp);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "wb");
    if (fwrite(data, 1, len, f) != len) { fclose(f); unlink(tmp); return -1; }
    /* fflush failure (e.g. ENOSPC) drops buffered bytes: renaming after it
     * would publish a truncated file over the good one. fsync failure means
     * the bytes have no durability guarantee, which defeats the point. */
    if (fflush(f) != 0) { fclose(f); unlink(tmp); return -1; }
    if (fsync(fileno(f)) != 0) { fclose(f); unlink(tmp); return -1; }
    fclose(f);
    if (rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

#endif /* SKYTALE_ATOMIC_IO_H */
