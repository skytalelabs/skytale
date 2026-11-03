/*
 * What one refused /hop may spend waiting, in one place.
 *
 * Two kinds of reply are a refusal rather than a failure: the 429 the
 * server sheds a burst with (hop_rate_limit.h), and the 0/502/503/504 it
 * answers with while it is busy (hop_transient.h). In both the
 * selector is still good, so the hop loops wait and repost; and in both
 * two bounds stop that becoming an unbounded stall -- how many times one
 * hop may be refused, and the whole time it may spend waiting. Past either
 * the hop ends with the status it last saw.
 *
 * That arithmetic is here so the two policies cannot drift apart. The
 * bounds themselves live with each policy, because they differ.
 */
#ifndef SKYTALE_HOP_RETRY_WAIT_H
#define SKYTALE_HOP_RETRY_WAIT_H

/* Retry-After is in seconds; every bound here is in milliseconds. */
#define HOP_RETRY_WAIT_MS_PER_S 1000L

/* One refused hop: what it has already spent, what the reply named, and
 * the two bounds its policy sets. */
typedef struct {
    int retries;          /* refusals this hop has already waited out */
    long waited_ms;       /* what those waits cost it */
    long retry_after_s;   /* the Retry-After the reply carried, 0 for none */
    int max_retries;      /* refusals the policy allows one hop */
    long total_wait_ms;   /* the whole wait the policy allows it */
} HopWaitAsk;

/* What to do about it. */
typedef struct {
    int retry;     /* 0: a bound is spent -- end the hop with its status */
    long wait_ms;  /* 0 with retry set: use the caller's jittered backoff */
} HopWaitPlan;

/* A Retry-After longer than what is left of the total wait is not waited
 * at all: the server has said it will not serve this hop in time, so the
 * caller is better off failing now. */
static inline HopWaitPlan hop_wait_plan(const HopWaitAsk *ask) {
    HopWaitPlan plan = {0, 0};
    long left = ask->total_wait_ms - ask->waited_ms;
    if (ask->retries >= ask->max_retries || left <= 0) return plan;
    if (ask->retry_after_s > 0) {
        long named = ask->retry_after_s * HOP_RETRY_WAIT_MS_PER_S;
        if (named > left) return plan;
        plan.wait_ms = named;
    }
    plan.retry = 1;
    return plan;
}

#endif /* SKYTALE_HOP_RETRY_WAIT_H */
