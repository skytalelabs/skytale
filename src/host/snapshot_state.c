#include "snapshot_state.h"

#include <string.h>

static uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
    if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
    return (uint8_t)(c - 'A' + 10);
}

static int key_field(const char *hex, uint8_t out[SNAPSHOT_KEY_LEN]) {
    if (!hex) return 0;
    for (int i = 0; i < SNAPSHOT_KEY_LEN; i++)
        out[i] = (uint8_t)(hex_nibble(hex[2 * i]) << 4 | hex_nibble(hex[2 * i + 1]));
    return 1;
}

int snapshot_info_parse(const char *body, size_t len, SnapshotInfo *out) {
    SnapshotBody parsed;
    if (snapshot_body_parse(body, len, &parsed) != 0) return -1;
    memcpy(out->hash, parsed.hash, SNAPSHOT_HASH_LEN);
    out->hash[SNAPSHOT_HASH_LEN] = '\0';
    memcpy(out->warmup_sha256, parsed.warmup_sha256, SNAPSHOT_HASH_LEN);
    out->warmup_sha256[SNAPSHOT_HASH_LEN] = '\0';
    out->warmup_size = parsed.warmup_size;
    memcpy(out->id, parsed.id, SNAPSHOT_ID_CAP);
    memcpy(out->source_digest, parsed.source_digest, SNAPSHOT_SOURCE_CAP);
    memcpy(out->source_pulled_at, parsed.source_pulled_at, SNAPSHOT_SOURCE_CAP);
    out->has_warmup_key = key_field(parsed.warmup_key, out->warmup_key);
    return 0;
}

void snapshot_state_set(SnapshotState *s, const SnapshotInfo *info) {
    pthread_mutex_lock(&s->lock);
    s->info = *info;
    pthread_mutex_unlock(&s->lock);
}

int snapshot_state_short_copy(SnapshotState *s, char out[SNAPSHOT_SHORT_LEN + 1]) {
    pthread_mutex_lock(&s->lock);
    memcpy(out, s->info.hash, SNAPSHOT_SHORT_LEN);
    pthread_mutex_unlock(&s->lock);
    out[SNAPSHOT_SHORT_LEN] = '\0';
    return out[0] != '\0';
}

int snapshot_state_hash_copy(SnapshotState *s, char out[SNAPSHOT_HASH_LEN + 1]) {
    pthread_mutex_lock(&s->lock);
    memcpy(out, s->info.hash, SNAPSHOT_HASH_LEN + 1);
    pthread_mutex_unlock(&s->lock);
    return out[0] != '\0';
}

int snapshot_state_id_copy(SnapshotState *s, char *out, size_t out_len) {
    pthread_mutex_lock(&s->lock);
    size_t n = strlen(s->info.id);
    if (n >= out_len) n = out_len - 1;
    memcpy(out, s->info.id, n);
    pthread_mutex_unlock(&s->lock);
    out[n] = '\0';
    return out[0] != '\0';
}

void snapshot_state_warmup_sha256_copy(SnapshotState *s, char out[SNAPSHOT_HASH_LEN + 1]) {
    pthread_mutex_lock(&s->lock);
    memcpy(out, s->info.warmup_sha256, SNAPSHOT_HASH_LEN + 1);
    pthread_mutex_unlock(&s->lock);
}

long long snapshot_state_warmup_size(SnapshotState *s) {
    pthread_mutex_lock(&s->lock);
    long long size = s->info.warmup_size;
    pthread_mutex_unlock(&s->lock);
    return size;
}

int snapshot_state_warmup_key_copy(SnapshotState *s, uint8_t out[SNAPSHOT_KEY_LEN]) {
    pthread_mutex_lock(&s->lock);
    memcpy(out, s->info.warmup_key, SNAPSHOT_KEY_LEN);
    int has = s->info.has_warmup_key;
    pthread_mutex_unlock(&s->lock);
    return has;
}

int snapshot_state_provenance_copy(SnapshotState *s, SnapshotProvenance *out) {
    pthread_mutex_lock(&s->lock);
    memcpy(out->id, s->info.id, SNAPSHOT_ID_CAP);
    memcpy(out->digest, s->info.source_digest, SNAPSHOT_SOURCE_CAP);
    memcpy(out->pulled_at, s->info.source_pulled_at, SNAPSHOT_SOURCE_CAP);
    pthread_mutex_unlock(&s->lock);
    return out->id[0] != '\0';
}

void snapshot_state_warmup_path(SnapshotState *s, const char *data_dir,
                                char *out, size_t out_len) {
    char short_hash[SNAPSHOT_SHORT_LEN + 1];
    snapshot_state_short_copy(s, short_hash);
    snprintf(out, out_len, "%s/warmup_%s.bin", data_dir, short_hash);
}

