/*
 * The protocol major this install last ran under, persisted between runs.
 *
 * ensure_keys compares it against the compiled-in major to decide whether
 * the cached private_ctx.bin was built under different crypto parameters.
 * Kept out of the keys_hash_cache because it is a property of the BINARY,
 * not of what the server holds.
 */
#ifndef SKYTALE_PROTOCOL_MARKER_H
#define SKYTALE_PROTOCOL_MARKER_H

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "atomic_io.h"
#include "version.h"

/* Protocol-major marker: persists the client/server protocol major
 * between runs so ensure_keys can detect that the binary now speaks a
 * different one and that the on-disk private_ctx.bin is no longer
 * usable. The BFV parameters (ring_dim, depth, scaling_mod_size) are part
 * of that contract, so changing any of them is a major bump. Kept out of
 * the keys hash cache because it is a property of the binary, not of what
 * the server holds. */
static inline int read_stored_protocol(const char *data_dir, int *out_major) {
    char path[600];
    snprintf(path, sizeof(path), "%s/protocol", data_dir);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int got = fscanf(f, "%d", out_major);
    fclose(f);
    return got == 1;
}

/* The protocol major this install last ran, or 0 when there is nothing to
 * compare against.
 *
 * With a protocol marker, its major. With no marker the answer is 0, and
 * skytale_crypto_ensure generates a key anyway. */
static inline int last_seen_protocol_major(const char *data_dir) {
    int stored = 0;
    if (read_stored_protocol(data_dir, &stored)) return stored;
    return stored;
}

static inline void write_stored_protocol(const char *data_dir) {
    char text[16];
    int n = snprintf(text, sizeof(text), "%d", SKYTALE_PROTOCOL_FMT_MAJOR);
    char path[600];
    snprintf(path, sizeof(path), "%s/protocol", data_dir);
    atomic_write(path, text, (size_t)n);
}

#endif /* SKYTALE_PROTOCOL_MARKER_H */
