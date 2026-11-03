#include "snapshot_handshake.h"

/* A ladder needs a wait and more than one try; without either the single
 * attempt IS the handshake. */
int snapshot_handshake_cap(const SnapshotHandshake *h) {
    if (!h->retry.sleep_ms || !h->retry.delay || h->retry.attempts < 2) return 1;
    return h->retry.attempts;
}

/* The reason an attempt left behind, or a line saying it left none: an
 * unexplained failure is what made this bug unreadable, and an attempt
 * that reported nothing must not print as an empty pair of brackets. The
 * retry narration below and the caller's own give-up line (warmup_load.c)
 * report through this one place. */
const char *snapshot_handshake_reason(const char *reason) {
    return reason && reason[0] ? reason : "no reason reported";
}

/* A silent retry is indistinguishable from a hang: every wait names the
 * reason the attempt before it failed. */
static void snapshot_handshake_note_retry(const SnapshotHandshake *h, int attempt,
                                          int cap, int delay_ms) {
    if (!h->err) return;
    (void)fprintf(h->err, "/snapshot attempt %d/%d failed (%s); retrying in %dms\n",
            attempt, cap, snapshot_handshake_reason(h->reason), delay_ms);
}

/* Attempt until one succeeds or the tries run out: 0 on success, -1 when
 * every attempt failed. The caller's own report of the give-up is what the
 * user sees; this only narrates the retries. */
int snapshot_handshake_run(const SnapshotHandshake *h) {
    const int cap = snapshot_handshake_cap(h);
    /* The last failure is not followed by a wait nobody uses, and the loop
     * ends on its own count rather than a break: a `break` on the final
     * attempt leaves the loop's own exit unreachable. */
    for (int attempt = 1; attempt <= cap; attempt++) {
        const int rc = h->attempt(h->attempt_ctx);
        if (rc == 0) return 0;
        /* A refused credential is the server's decision, not a lost
         * request: stop rather than send it three more times. */
        if (rc == SNAPSHOT_HANDSHAKE_FATAL) return -1;
        if (attempt < cap) {
            const int ms = backoff_delay_ms(h->retry.delay, attempt - 1);
            snapshot_handshake_note_retry(h, attempt, cap, ms);
            h->retry.sleep_ms(h->retry.sleep_ctx, ms);
        }
    }
    return -1;
}

