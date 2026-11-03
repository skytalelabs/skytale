#include "keys_backoff.h"
#include "atomic_io.h"

#include <inttypes.h>
#include <stdio.h>
#include <unistd.h>

/* On-disk format is "<unix_ts> <fail_count>[ <wait_s>]", no newline. The
 * third field is a cooldown the server named; absent or 0 means the
 * schedule in keys_backoff_seconds. */
static const char MARKER_NAME[] = "keys_failed_at";

void keys_backoff_init(KeysBackoff *b, const char *data_dir) {
    snprintf(b->marker_path, sizeof(b->marker_path), "%s/%s", data_dir, MARKER_NAME);
}

long keys_backoff_seconds(uint32_t fail_count) {
    static const long table[] = {30, 60, 120, 300, 900, 3600};
    static const size_t last = sizeof(table) / sizeof(table[0]) - 1;
    if (fail_count == 0) return 0;
    size_t idx = fail_count - 1;
    return table[idx > last ? last : idx];
}

static int read_marker(const KeysBackoff *b, uint64_t *ts, uint32_t *count,
                       long *wait) {
    *ts = 0;
    *count = 0;
    *wait = 0;
    FILE *f = fopen(b->marker_path, "r");
    if (!f) return 0;
    int got = fscanf(f, "%" SCNu64 " %u %ld", ts, count, wait);
    fclose(f);
    if (got < 3) *wait = 0;
    return got >= 2;
}

KeysBackoffState keys_backoff_state(const KeysBackoff *b, uint64_t now) {
    uint64_t failed_at;
    uint32_t count;
    long wait;
    if (!read_marker(b, &failed_at, &count, &wait)) {
        count = 0;
        wait = 0;
    }
    KeysBackoffState s = {0, count, 0};
    if (count == 0) return s;
    s.server_named = wait > 0;
    uint64_t allowed_at =
        failed_at + (uint64_t)(wait > 0 ? wait : keys_backoff_seconds(count));
    s.remaining = now < allowed_at ? allowed_at - now : 0;
    return s;
}

void keys_backoff_record_failure(const KeysBackoff *b, uint64_t now) {
    keys_backoff_record_wait(b, now, 0);
}

void keys_backoff_record_wait(const KeysBackoff *b, uint64_t now, long wait_s) {
    uint64_t prev_ts;
    uint32_t prev_count;
    long prev_wait;
    if (!read_marker(b, &prev_ts, &prev_count, &prev_wait)) prev_count = 0;
    char buf[64];
    int n = wait_s > 0
                ? snprintf(buf, sizeof(buf), "%" PRIu64 " %u %ld", now, prev_count + 1, wait_s)
                : snprintf(buf, sizeof(buf), "%" PRIu64 " %u", now, prev_count + 1);
    if (n > 0) atomic_write(b->marker_path, buf, (size_t)n);
}

void keys_backoff_clear(const KeysBackoff *b) {
    unlink(b->marker_path);
}
