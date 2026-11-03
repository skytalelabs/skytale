/* The host's end of the planner pipe: start the planner, hand it its
 * settings and the warmup, and keep the little it asks the host to remember.
 *
 * What the host sends first, in order: INIT (switches, the result-handle
 * key, 32 fresh random bytes), then one WARMUP per snapshot. The
 * planner answers READY and, for each WARMUP, WARMUP_DONE with the two
 * selectors the key check needs; the host keeps those because only the
 * planner knows how to build them.
 *
 * A WARMUP is sent only between calls: the planner's sessions point into
 * its tables, so a snapshot that changes mid-call ends the call and the
 * restart loads the new one (planner_call.c). A HOP that is already on the
 * wire when a WARMUP goes out is queued here and served after WARMUP_DONE.
 */
#ifndef SKYTALE_PLANNER_LINK_H
#define SKYTALE_PLANNER_LINK_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "planner_exit.h"
#include "planner_pipe.h"
#include "planner_sandbox.h"

/* Hops the planner may have outstanding while the host is busy loading a
 * warmup: every one the protocol lets it have in flight. A shorter queue
 * drops the link over a hop the planner was entitled to ask for. */
#define PLANNER_LINK_QUEUE PLANNER_HOPS_IN_FLIGHT

/* Frames the reader thread may hold before the planner is judged to be
 * flooding the host. */
#define PLANNER_INBOX_CAP 64

typedef struct {
    uint32_t hop_id;
    uint32_t sel_len;
    int64_t *sel;               /* malloc'd; the consumer frees it */
} QueuedHop;

/* The calls the link makes on the system, so a caller may supply its own.
 * planner_link_start uses PLANNER_LINK_SYSTEM. */
typedef struct {
    void *(*alloc)(size_t n);
    int (*dup_fd)(int fd);
    int (*start_thread)(pthread_t *t, void *(*main)(void *), void *arg);
    int (*spawn)(const char *path, PlannerProc *out);
    int (*reap)(PlannerProc *p);
} PlannerLinkOps;

extern const PlannerLinkOps PLANNER_LINK_SYSTEM;

typedef struct {
    PlannerLinkOps ops;
    PlannerProc proc;
    int alive;
    char path[1024];
    PlannerInit init;           /* mint_key is replaced by a fresh one on a restart */
    int (*entropy)(uint8_t *out, size_t len);
    /* Run after a restart's INIT: reload the warmup into the new planner.
     * 0 on success. */
    int (*reload)(void *ctx);
    void *reload_ctx;
    uint32_t sel_len;           /* entries in each verify selector; 0 until a load succeeded */
    int64_t *keys_check_sel, *hop_check_sel;
    QueuedHop queue[PLANNER_LINK_QUEUE];
    int queued;
    /* Everything the planner writes is read by one thread into this inbox,
     * so the planner is never stuck on a full pipe while the host is itself
     * stuck writing to it (a hop's selector and its answer are each
     * 65536 bytes [k:hop.vector.plaintext_bytes], more than a pipe holds). */
    pthread_t reader;
    int reader_running;
    int reader_fd;
    pthread_mutex_t lock;
    pthread_cond_t arrived;
    PlannerFrame inbox[PLANNER_INBOX_CAP];
    int inbox_head, inbox_n;
    int inbox_closed;           /* EOF, a bad frame stream, or an overflow */
    /* Why the planner last went away: the reader thread records what
     * closed the pipe and the last frame it handed over, planner_link_stop
     * the status it was reaped with. A restart leaves it standing, so the
     * caller can still read it once the new planner is up. */
    PlannerExit last_exit;
} PlannerLink;

/* Start `path` sandboxed and send INIT; 0 once it answers READY, -1 on any
 * failure (the planner is then not running). Ignores SIGPIPE for the
 * process: a planner that died must fail a write, not kill the host. */
int planner_link_start(PlannerLink *l, const char *path, const PlannerInit *init,
                       int (*entropy)(uint8_t *out, size_t len));

/* planner_link_start over `ops`. */
int planner_link_start_with(PlannerLink *l, const char *path, const PlannerInit *init,
                            int (*entropy)(uint8_t *out, size_t len), const PlannerLinkOps *ops);

/* Send the encrypted warmup and wait for the planner's verdict. Returns
 * its rc (>= 0 when loaded, or < 0), or -1 when the planner is gone or
 * answered out of turn. Refreshes the verify selectors on success. */
int planner_link_load_warmup(PlannerLink *l, const uint8_t key[PLANNER_KEY_LEN],
                             const uint8_t *blob, uint32_t len);

/* The next frame the planner sent, waiting up to timeout_ms (< 0: as long
 * as it takes). 1 with *f filled (the caller frees it), 0 on timeout, -1
 * once the planner is gone and nothing is left to read. */
int planner_link_next_frame(PlannerLink *l, PlannerFrame *f, int timeout_ms);

/* Next queued hop into *out (the caller frees out->sel); 1 if there was one. */
int planner_link_take_queued(PlannerLink *l, QueuedHop *out);

/* Reap the planner, leaving the status it died with on `last_exit`. */
void planner_link_stop(PlannerLink *l);

/* Reap, start again with a fresh handle key, and reload the warmup through
 * `reload`. 0 when the new planner is up and loaded. */
int planner_link_restart(PlannerLink *l);

#endif /* SKYTALE_PLANNER_LINK_H */
