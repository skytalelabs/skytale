/* Slow-link policy for the client's large transfers.
 *
 * The warmup download and the eval-key upload are the
 * only transfers big enough for link speed to decide whether they finish
 * at all. This header holds the three decisions those transfers share --
 * where a retry resumes from, when to abort a wedged connection, and what
 * the user is told while the bytes move -- so both directions state the
 * policy once.
 *
 * Header-only and dependency-free (libc): no libcurl. The sink FILE* is
 * injected: NULL is a silent transfer.
 */
#ifndef SLOW_TRANSFER_H
#define SLOW_TRANSFER_H

#include <stdio.h>

/* Transfers above this size get stall-based abort and progress lines. A
 * request/response pair below it fits comfortably inside a wall-clock
 * timeout, which gives a sharper failure than waiting out a stall. */
#define SLOW_TRANSFER_MIN_BYTES (1024 * 1024)

/* A connection under 1 KB/s for 30 s is wedged, not slow. Everything
 * above it is allowed to take as long as the link needs -- a wall-clock
 * cap on the whole transfer would fail slow links that are still making
 * progress. */
#define SLOW_TRANSFER_STALL_BPS 1024L
#define SLOW_TRANSFER_STALL_SECS 30L

/* One progress line per 4 MB: enough that a long download looks alive
 * without flooding the log. */
#define SLOW_TRANSFER_REPORT_STEP (4LL * 1024 * 1024)

typedef struct {
    FILE *sink;              /* injected; NULL reports nothing */
    const char *label;       /* "warmup download", "key upload" */
    long long resume_from;   /* bytes already on disk from a prior attempt */
    long long report_step;
    long long last_reported; /* bytes moved when the last line was written */
} SlowTransfer;

static inline void slow_transfer_init(SlowTransfer *t, const char *label,
                                      long long resume_from,
                                      long long report_step, FILE *sink) {
    t->sink = sink;
    t->label = label;
    t->resume_from = resume_from > 0 ? resume_from : 0;
    t->report_step = report_step > 0 ? report_step : SLOW_TRANSFER_REPORT_STEP;
    t->last_reported = 0;
}

/* Bytes as "12.3 MB". One decimal is the resolution a human reads at. */
static inline void slow_transfer_format_mb(char *out, size_t out_len,
                                           long long bytes) {
    long long tenths = (bytes * 10 + 524288) / 1048576;
    snprintf(out, out_len, "%lld.%lld MB", tenths / 10, tenths % 10);
}

/* Range header resuming at resume_from. Returns 1 when there is
 * something to resume, 0 when the transfer starts at byte zero (and out
 * is left empty). */
static inline int slow_transfer_range_header(const SlowTransfer *t, char *out,
                                             size_t out_len) {
    if (t->resume_from <= 0) {
        out[0] = '\0';
        return 0;
    }
    snprintf(out, out_len, "Range: bytes=%lld-", t->resume_from);
    return 1;
}

/* Where the response body belongs in the part file. A resumed request
 * answered 206 continues at resume_from; any other status carries the
 * whole object again (a cache or proxy that ignored the Range header),
 * so it must overwrite from byte zero rather than append to a prefix. */
static inline long long slow_transfer_write_offset(const SlowTransfer *t,
                                                   long http_code) {
    return (t->resume_from > 0 && http_code == 206) ? t->resume_from : 0;
}

/* Emit at most one line per report_step bytes. moved counts bytes this
 * attempt has transferred; announced is the size the peer declared for
 * this attempt (0 when unknown). Returns 1 if a line was written. */
static inline int slow_transfer_tick(SlowTransfer *t, long long moved,
                                     long long announced) {
    if (!t->sink || moved <= 0) return 0;
    if (moved - t->last_reported < t->report_step) return 0;
    t->last_reported = moved;
    char done[32];
    slow_transfer_format_mb(done, sizeof(done), t->resume_from + moved);
    if (announced > 0) {
        char total[32];
        long long total_bytes = t->resume_from + announced;
        slow_transfer_format_mb(total, sizeof(total), total_bytes);
        fprintf(t->sink, "skytale: %s %s / %s (%lld%%)\n", t->label, done, total,
                ((t->resume_from + moved) * 100) / total_bytes);
    } else {
        fprintf(t->sink, "skytale: %s %s\n", t->label, done);
    }
    /* Unflushed, a progress line can sit in the stdio buffer for the whole
     * transfer -- exactly the silence these lines exist to break. */
    fflush(t->sink);
    return 1;
}

static inline void slow_transfer_finish(const SlowTransfer *t,
                                        long long moved) {
    if (!t->sink) return;
    char done[32];
    slow_transfer_format_mb(done, sizeof(done), t->resume_from + moved);
    fprintf(t->sink, "skytale: %s complete (%s)\n", t->label, done);
    fflush(t->sink);
}

/* A failed attempt, named, so a retry is not indistinguishable from a
 * hang. kept is what survives on disk for the next attempt to resume;
 * 0 for a transfer that has nothing to resume from. */
static inline void slow_transfer_report_retry(FILE *sink, const char *label,
                                              int attempt, int attempts,
                                              const char *reason,
                                              long long kept) {
    if (!sink) return;
    if (kept > 0) {
        char have[32];
        slow_transfer_format_mb(have, sizeof(have), kept);
        fprintf(sink, "skytale: %s attempt %d/%d failed (%s); %s kept, resuming\n",
                label, attempt, attempts, reason, have);
    } else {
        fprintf(sink, "skytale: %s attempt %d/%d failed (%s); retrying\n",
                label, attempt, attempts, reason);
    }
    fflush(sink);
}

static inline void slow_transfer_report_failed(FILE *sink, const char *label,
                                               int attempts,
                                               const char *reason) {
    if (!sink) return;
    fprintf(sink, "skytale: %s failed after %d attempts: %s\n", label, attempts,
            reason);
    fflush(sink);
}

#endif /* SLOW_TRANSFER_H */
