/*
 * The /hop statuses another attempt can still serve, and what waiting for
 * one costs.
 *
 * The server answers 503 when a backend failed under concurrent load and
 * 504 when one timed out, both marked retryable on its side; the edge
 * answers 502 for an upstream it could not reach; and a transfer that got
 * no reply at all carries no status. None of these says the selector was
 * wrong, so a hop loop waits and reposts rather than ending the request.
 *
 * It used to spend two quick tries and then fail. Three audits overlapping
 * on 2026-10-28 met that 503 that way: one of them errored 139 of
 * 2539 pins and hid 87 advisories, and the same lockfile audited alone
 * minutes later errored none of them. So a transient refusal is now
 * bounded the way a 429 is (hop_retry_wait.h) -- by the whole time the hop
 * has waited, with the server's Retry-After honoured where it named one --
 * rather than by a count of two.
 */
#ifndef SKYTALE_HOP_TRANSIENT_H
#define SKYTALE_HOP_TRANSIENT_H

#include "hop_retry_wait.h"

/* Transient refusals one hop may wait out before it ends with the status. */
#define HOP_TRANSIENT_MAX_RETRIES 6

/* The whole wait one hop may spend on them. */
#define HOP_TRANSIENT_TOTAL_WAIT_MS 30000L

/* The busy statuses: the edge's unreachable upstream, and the server's
 * failed and timed-out backends. */
#define HOP_STATUS_BAD_GATEWAY 502
#define HOP_STATUS_UNAVAILABLE 503
#define HOP_STATUS_GATEWAY_TIMEOUT 504

/* 1 when `code` is a refusal to wait out rather than an answer about the
 * request. 0 is a transfer that never answered. */
static inline int hop_transient_is_code(long code) {
    return code == 0 || code == HOP_STATUS_BAD_GATEWAY ||
           code == HOP_STATUS_UNAVAILABLE || code == HOP_STATUS_GATEWAY_TIMEOUT;
}

/* What a hop refused that way should do, given what it has already spent
 * and the Retry-After the reply carried (0 for none). */
static inline HopWaitPlan hop_transient_plan(int retries, long waited_ms,
                                             long retry_after_s) {
    const HopWaitAsk ask = {retries, waited_ms, retry_after_s,
                            HOP_TRANSIENT_MAX_RETRIES, HOP_TRANSIENT_TOTAL_WAIT_MS};
    return hop_wait_plan(&ask);
}

#endif /* SKYTALE_HOP_TRANSIENT_H */
