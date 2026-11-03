/*
 * What a /hop answered 429 costs, in one place.
 *
 * The server sheds a burst above a per-key ceiling on requests a second
 * that one audit posts well past, so a large lockfile meets it within
 * seconds. A refused hop is not a failed one: the selector is still good
 * and the server named when to send it again. The hop loops (hop_ladder.h,
 * parallel_search.h) therefore wait and repost rather than ending the pin,
 * and keep fewer transfers on the wire for the rest of the run once one
 * hop has been refused -- a
 * client that answers a refusal by resending at the same rate is the reason
 * the ceiling was reached.
 *
 * Two bounds stop that becoming an unbounded stall: how many times one hop
 * may be refused, and the whole time it may spend waiting. Past either it
 * ends with its 429 exactly as it did before. The bounds are this
 * policy's; the arithmetic that applies them is hop_retry_wait.h's, shared
 * with the transient policy.
 *
 * A spent allowance shares the status and is NOT a burst: nothing reopens
 * before the window does, so it is reported at once with the plan's own
 * refusal rather than waited out per pin. Telling the two apart is a scan
 * of the reply for the code the server names, which is why this header is
 * dependency-free: both hop loops decide a 429 with it, and only one of
 * them has a JSON reader to hand.
 */
#ifndef SKYTALE_HOP_RATE_LIMIT_H
#define SKYTALE_HOP_RATE_LIMIT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hop_retry_wait.h"

/* 429s one hop may wait out before it ends with the refusal. */
#define HOP_RATE_LIMIT_MAX_RETRIES 6

/* The whole wait one hop may spend on them. A Retry-After longer than what
 * is left of it is not waited at all: the server has said it will not serve
 * this hop in time, so the pin is better off erroring now. */
#define HOP_RATE_LIMIT_TOTAL_WAIT_MS 30000L

/* Transfers a throttled loop keeps on the wire. Two rather than one so a
 * reply still overlaps the next request. */
#define HOP_RATE_LIMIT_SLOTS 2

/* The error code a spent-allowance 429 names, and the one definition of it:
 * usage_notice.c parses the same body for the words it answers with. */
#define HOP_RATE_LIMIT_SPENT_CODE "usage_limit_reached"

/* 1 when `body` is that refusal rather than a burst, which names no code. */
static inline int hop_rate_limit_is_spent(const uint8_t *body, size_t len) {
    const size_t n = sizeof(HOP_RATE_LIMIT_SPENT_CODE) - 1;
    if (!body) return 0;
    for (size_t i = 0; i + n <= len; i++)
        if (memcmp(body + i, HOP_RATE_LIMIT_SPENT_CODE, n) == 0) return 1;
    return 0;
}

/* One refused hop: what it has already spent, and what the reply said. */
typedef struct {
    int retries;          /* 429s this hop has already waited out */
    long waited_ms;       /* what those waits cost it */
    long retry_after_s;   /* the Retry-After the reply carried, 0 for none */
    const uint8_t *body;  /* the reply body, to tell the two 429s apart */
    size_t len;
} HopRateLimitAsk;

/* What to do about it: the shared verdict, under this policy's name. */
typedef HopWaitPlan HopRateLimitPlan;

static inline HopRateLimitPlan hop_rate_limit_plan(const HopRateLimitAsk *ask) {
    HopRateLimitPlan spent = {0, 0};
    if (hop_rate_limit_is_spent(ask->body, ask->len)) return spent;
    const HopWaitAsk wait = {ask->retries, ask->waited_ms, ask->retry_after_s,
                             HOP_RATE_LIMIT_MAX_RETRIES, HOP_RATE_LIMIT_TOTAL_WAIT_MS};
    return hop_wait_plan(&wait);
}

/* Transfers a hop loop may keep on the wire: all `slots` of them until a
 * hop was refused for rate, few afterwards. */
static inline int hop_rate_limit_slots(int slots, int throttled) {
    if (!throttled || slots < HOP_RATE_LIMIT_SLOTS) return slots;
    return HOP_RATE_LIMIT_SLOTS;
}

#endif /* SKYTALE_HOP_RATE_LIMIT_H */
