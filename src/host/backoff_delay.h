/* Exponential retry backoff with jitter, for the /cache key upload and request
 * retries. The jitter is what stops many clients
 * that all failed against the same unhealthy server from retrying in step.
 *
 * The delay is computed from a caller-owned xorshift32 state rather than
 * libc rand(), so the module reads nothing from the process: the seed is
 * mixed once at the composition root and handed over as a value. Only the
 * sleep duration depends on it -- never a byte on the wire -- so a fixed
 * seed makes the schedule reproducible without changing any observable
 * protocol behaviour.
 */
#ifndef BACKOFF_DELAY_H
#define BACKOFF_DELAY_H

#include <stdint.h>

typedef struct {
    uint32_t state;
} BackoffDelay;

/* A zero seed is folded away: xorshift32 is stuck at zero forever. */
void backoff_delay_init(BackoffDelay *b, uint32_t seed);

/* Delay for `attempt`: 200ms doubled per attempt, plus 0-199ms of jitter.
 * The doubling saturates at attempt 4, so the schedule tops out in
 * [3200, 3400)ms. Advances *b. */
int backoff_delay_ms(BackoffDelay *b, int attempt);

/* backoff_delay_ms, then sleep that long. */
void backoff_delay_sleep(BackoffDelay *b, int attempt);

/* Sleep `ms` milliseconds: the real wait behind an injected sleep_ms
 * dependency. ctx is unused. */
void backoff_delay_usleep(void *ctx, int ms);

#endif
