/* The server's current index snapshot as the client last fetched it: the
 * 64-hex snapshot hash (its first 16 hex key every local cache file), the
 * warmup's sha256 and byte count, the snapshot id, the provenance of the
 * data behind the index,
 * and the AES key that decrypts that same warmup. The key lives in memory
 * only. One writer (warmup_fetch_snapshot, at cold start and on /hop 409
 * recovery) and readers on the hop path, so copies go through the lock to
 * avoid a torn hash. */
#ifndef SNAPSHOT_STATE_H
#define SNAPSHOT_STATE_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "snapshot_body.h"

#define SNAPSHOT_SHORT_LEN 16
#define SNAPSHOT_KEY_LEN 32

typedef struct {
    char hash[SNAPSHOT_HASH_LEN + 1];
    char warmup_sha256[SNAPSHOT_HASH_LEN + 1];
    /* Bytes of that same warmup blob, as the server published them. The
     * download resumes only within it: the egress allowlist refuses a
     * Range offset above the published size, and a refusal aborts the
     * process, so a longer partial restarts rather than asking. 0 when
     * the server published none, and then no ceiling applies. */
    long long warmup_size;
    char id[SNAPSHOT_ID_CAP];
    uint8_t warmup_key[SNAPSHOT_KEY_LEN];
    int has_warmup_key;
    char source_digest[SNAPSHOT_SOURCE_CAP];
    char source_pulled_at[SNAPSHOT_SOURCE_CAP];
} SnapshotInfo;

/* What the server said about the data behind the index it serves: the
 * snapshot's id, the content digest of the data pull it was built from and
 * when that pull fetched its feeds. Each field is "" when the server
 * published none, which is what a bundle built before provenance existed
 * reads as. Shown by the info tool so a user can name the advisory data an
 * audit ran against. */
typedef struct {
    char id[SNAPSHOT_ID_CAP];
    char digest[SNAPSHOT_SOURCE_CAP];
    char pulled_at[SNAPSHOT_SOURCE_CAP];
} SnapshotProvenance;

/* Parses a /snapshot JSON body of `len` bytes through snapshot_body.h, the
 * one accept decision the egress pin shares. Returns 0 with both hashes
 * filled, or -1 when either is missing or not 64 hex chars. The id is
 * empty when absent or 48 chars or longer; has_warmup_key is 0 unless
 * warmup_key is 64 hex chars; warmup_size is 0 unless the body carries it
 * as a run of at most 18 digits. */
int snapshot_info_parse(const char *body, size_t len, SnapshotInfo *out);

typedef struct {
    pthread_mutex_t lock;
    SnapshotInfo info;
} SnapshotState;

#define SNAPSHOT_STATE_INIT \
    { PTHREAD_MUTEX_INITIALIZER, { {0}, {0}, 0, {0}, {0}, 0, {0}, {0} } }

void snapshot_state_set(SnapshotState *s, const SnapshotInfo *info);

/* Each copy returns 1 when a snapshot has been fetched, 0 when empty. */
int snapshot_state_short_copy(SnapshotState *s, char out[SNAPSHOT_SHORT_LEN + 1]);
int snapshot_state_hash_copy(SnapshotState *s, char out[SNAPSHOT_HASH_LEN + 1]);
int snapshot_state_id_copy(SnapshotState *s, char *out, size_t out_len);
void snapshot_state_warmup_sha256_copy(SnapshotState *s, char out[SNAPSHOT_HASH_LEN + 1]);
/* The published warmup byte count, 0 when no snapshot published one. */
long long snapshot_state_warmup_size(SnapshotState *s);
/* 1 with the key copied out when the last /snapshot carried one, else 0. */
int snapshot_state_warmup_key_copy(SnapshotState *s, uint8_t out[SNAPSHOT_KEY_LEN]);
/* The data behind the served index, 1 when a snapshot has been fetched. */
int snapshot_state_provenance_copy(SnapshotState *s, SnapshotProvenance *out);

/* <data_dir>/warmup_<short>.bin; with no snapshot the short hash is empty
 * and callers reject the path. */
void snapshot_state_warmup_path(SnapshotState *s, const char *data_dir,
                                char *out, size_t out_len);

#endif
