/* Persistent cooldown for the /cache key upload, so repeated failures do
 * not re-POST the full key bundle on every request. The marker lives in
 * the install's data dir so a fresh process
 * honours the cooldown; the caller supplies the clock. */
#ifndef KEYS_BACKOFF_H
#define KEYS_BACKOFF_H

#include <stdint.h>

typedef struct {
    char marker_path[600];
} KeysBackoff;

/* What the marker says at one `now`. */
typedef struct {
    uint64_t remaining;   /* seconds the upload must still wait; 0 = may proceed */
    uint32_t fail_count;  /* recorded consecutive failures; 0 when no readable marker */
    int server_named;     /* the wait is one the server asked for, not the table's */
} KeysBackoffState;

void keys_backoff_init(KeysBackoff *b, const char *data_dir);

/* Cooldown after `fail_count` consecutive failures: 30s, 60s, 2m, 5m, 15m,
 * then a 1h cap. Zero failures means no cooldown. */
long keys_backoff_seconds(uint32_t fail_count);

KeysBackoffState keys_backoff_state(const KeysBackoff *b, uint64_t now);

void keys_backoff_record_failure(const KeysBackoff *b, uint64_t now);

/* A failure whose cooldown the server named -- a 429's Retry-After, which
 * is the one 4xx that waiting cures. `wait_s` replaces the table above for
 * this marker; 0 falls back to it. */
void keys_backoff_record_wait(const KeysBackoff *b, uint64_t now, long wait_s);

void keys_backoff_clear(const KeysBackoff *b);

#endif
