/* The host's hop service: one selector in, one decrypted page out, and every
 * recovery between them.
 *
 * The planner (planner_pipe.h) names selectors and nothing else. For each
 * one the host seals it under your key, sends it through the egress, judges
 * the reply and answers with the page or the reason there is none. That
 * judgement is the ladder:
 *
 *   410 keys not recognised         resend them once for everyone, repost
 *   409 the snapshot drifted        reported at once: the planner's tables
 *                                   were built for the old snapshot, and
 *                                   they cannot be swapped under a running
 *                                   call (planner_call.c ends it)
 *   0 / 502 / 503 / 504             wait and repost, bounded by the whole
 *                                   time this hop has waited
 *                                   (hop_transient.h)
 *   2xx that will not decrypt       one more attempt
 *   429                             wait out the refusal and repost, and
 *                                   keep fewer hops on the wire from then
 *                                   on (hop_rate_limit.h)
 *
 * A hop that is still failing after its single recovery is reported with the
 * status code it ended on; whether that kills the call or only degrades it
 * is the planner's decision.
 *
 * Hops run concurrently and finish in any order, keyed by hop_id. Every
 * collaborator arrives in HopLadderDeps, so a caller may supply its own
 * transport.
 */
#ifndef SKYTALE_HOP_LADDER_H
#define SKYTALE_HOP_LADDER_H

#include <stddef.h>
#include <stdint.h>

#include "http_egress.h"
#include "planner_pipe.h"
#include "wire_shape.h"

#define HOP_LADDER_SLOTS PLANNER_HOPS_IN_FLIGHT
#define HOP_LADDER_ERR_CAP 512

/* A hop that has not settled this long after it was submitted is not
 * retried again. */
#define HOP_LADDER_DEADLINE_MS 120000L

/* The status a hop settles with when the server's snapshot is no longer
 * the one the planner's tables were built for; the call ends on it. */
#define HOP_LADDER_SNAPSHOT_CHANGED 409

/* The status that says the server no longer holds this client's keys:
 * re-upload them once for every hop in flight, then repost. */
#define HOP_LADDER_KEYS_STALE 410

/* A failed reply, with the words to use when it carries none. */
typedef struct {
    const uint8_t *body;
    size_t len;
    long http_code;
    const char *fallback;
} HopReply;

typedef struct {
    /* Start `body` on `slot`, restamping the hop identity first; its reply
     * lands in `resp`. The body outlives the transfer. 0 when on the wire. */
    int (*post)(void *ctx, int slot, const uint8_t *body, size_t len, CurlBuf *resp);
    /* 1 with *slot set when a transfer completed within about wait_ms. */
    int (*next)(void *ctx, int *slot, long wait_ms);
    int (*inflight)(void *ctx);
    /* Drop every transfer still in flight; reply bodies stay the ladder's. */
    void (*abandon)(void *ctx);
    /* Seal a selector under your key; NULL when it cannot be sealed. */
    uint8_t *(*seal)(void *ctx, const int64_t *sel, size_t len, size_t *out_len);
    void (*free_sealed)(void *ctx, uint8_t *ct);
    /* 0 with VEC_LEN values in vec; nonzero when the reply does not decrypt. */
    int (*open)(void *ctx, const uint8_t *ct, size_t len, int64_t *vec);
    /* 0 when the local keys are ready and uploaded; the user-facing
     * reason in err otherwise. */
    int (*ensure_keys)(void *ctx, char *err, size_t cap);
    /* 0 once the server holds the keys again. A refusal nothing retries
     * out of -- a uuid another key claimed -- is the server's own line,
     * and it goes in `err`: it names what the user must change, which the
     * 410 that triggered the resend cannot. "" when the upload failed
     * without a line of its own. */
    int (*resend_keys)(void *ctx, char *err, size_t cap);
    void (*backoff)(void *ctx, int attempt);
    /* Sleep exactly this long: the wait a Retry-After named, which the
     * jittered schedule behind `backoff` cannot express. */
    void (*sleep_ms)(void *ctx, int ms);
    long (*now_ms)(void *ctx);
    /* The user-facing line for a failed reply (server_error_message). */
    void (*describe)(void *ctx, const HopReply *reply, char *out, size_t cap);
    void *ctx;
} HopLadderDeps;

/* One settled hop, ready to become a PLANNER_HOP_DONE. */
typedef struct {
    uint32_t hop_id;
    uint8_t status;                 /* PlannerHopStatus */
    int32_t http_code;
    uint32_t attempts;              /* requests spent, retries included */
    char err[HOP_LADDER_ERR_CAP];
    int64_t vec[VEC_LEN];           /* valid when status is PLANNER_HOP_OK */
} HopLadderDone;

typedef struct HopLadder HopLadder;

HopLadder *hop_ladder_new(const HopLadderDeps *deps);

/* Take a selector of `sel_len` values (VEC_LEN, or it settles failed) and
 * start its hop. 0 when accepted -- its answer comes from hop_ladder_poll,
 * even when it failed at once -- -1 when every slot is busy and -2 when the
 * hop id is already in flight. */
int hop_ladder_submit(HopLadder *l, uint32_t hop_id, const int64_t *sel, uint32_t sel_len);

/* Hops submitted and not yet handed back. */
int hop_ladder_pending(const HopLadder *l);

/* Advance the transfers for up to about wait_ms and hand back one settled
 * hop in *out. 1 when *out is filled, else 0. */
int hop_ladder_poll(HopLadder *l, HopLadderDone *out, long wait_ms);

/* Forget every hop in flight: the call that wanted them is over. */
void hop_ladder_drop_all(HopLadder *l);

#endif /* SKYTALE_HOP_LADDER_H */
