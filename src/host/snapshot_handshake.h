/* The retry ladder above one GET /snapshot: how many tries a handshake
 * gets, what it waits between them, and the line that says why a try lost.
 *
 * WHY IT IS A MODULE: /snapshot was a single 5-second GET whose only
 * failure report was "unreachable", and the handshake is where an audit
 * gets the warmup key -- so one dropped request errored every pin of the
 * run. Measured over 248 serial svs audits on 2026-10-27, 8 lost that GET
 * and all 8 succeeded on the next try (project-eeprgc). The download below
 * it has had its own bounded ladder all along (warmup_part.h); this is the
 * same shape for the handshake above it.
 *
 * Out of line (snapshot_handshake.c) so every includer does not compile
 * its own uncovered copy. Nothing here reads a global, opens a socket or
 * sleeps by itself: the
 * attempt, the wait and the jitter state arrive in the value, so the
 * schedule and the narration are driven by a test with a fake attempt and
 * no wait at all. A caller that injects no sleep gets exactly one attempt,
 * which is what a caller gets until it opts into the ladder.
 */
#ifndef SKYTALE_SNAPSHOT_HANDSHAKE_H
#define SKYTALE_SNAPSHOT_HANDSHAKE_H

#include <stdio.h>

#include "backoff_delay.h"

/* Four tries, so the waits are 200ms, 400ms and 800ms plus jitter: one
 * retry covers every failure the two measured rounds saw, and the rest is
 * the margin for a server that is restarting rather than dropping a
 * single request. Still well inside an audit's patience. */
#define SNAPSHOT_HANDSHAKE_ATTEMPTS 4

/* The attempt verdict that ends the ladder at once: the server refused the
 * request itself, so every further try sends the same refused credential
 * and only feeds the server's per-IP failed-auth limiter. Any other
 * non-zero return is a lost attempt the ladder may retry. */
#define SNAPSHOT_HANDSHAKE_FATAL 1

/* What a composition root grants the ladder. A zero value is one attempt:
 * no sleep to inject means no waiting, hence no retrying. */
typedef struct {
    int attempts;                         /* total tries; under 2 disables the ladder */
    BackoffDelay *delay;                  /* jitter state, shared with the root's other ladders */
    void (*sleep_ms)(void *ctx, int ms);  /* the wait itself; NULL disables the ladder */
    void *sleep_ctx;
} SnapshotRetry;

typedef struct {
    /* One handshake: 0 on success, SNAPSHOT_HANDSHAKE_FATAL when no retry
     * can change the answer, any other non-zero for a lost attempt. */
    int (*attempt)(void *ctx);
    void *attempt_ctx;
    const char *reason;         /* buffer the attempt leaves its failure reason in; may be NULL */
    FILE *err;                  /* retry narration; NULL is silent */
    SnapshotRetry retry;
} SnapshotHandshake;

/* How many tries the ladder makes: 1 unless a wait, its jitter state and
 * at least two attempts were all granted. */
int snapshot_handshake_cap(const SnapshotHandshake *h);

/* The reason an attempt left behind, or a line saying it left none: an
 * attempt that reported nothing must not print as an empty pair of
 * brackets. The retry narration and warmup_load.c's give-up line both use it. */
const char *snapshot_handshake_reason(const char *reason);

/* Attempt until one succeeds or the tries run out: 0 on success, -1 when
 * every attempt failed. Only the retries are narrated; the give-up line is
 * the caller's. */
int snapshot_handshake_run(const SnapshotHandshake *h);

#endif /* SKYTALE_SNAPSHOT_HANDSHAKE_H */
