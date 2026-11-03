#include "backoff_delay.h"

#include <unistd.h>

static const int BASE_MS = 200;
/* Saturating the shift is what bounds the schedule: 200 << 4 plus a
 * sub-200ms jitter is 3399ms at most. */
static const int MAX_SHIFT = 4;

void backoff_delay_init(BackoffDelay *b, uint32_t seed) {
    b->state = seed ? seed : 1u;
}

static uint32_t next(BackoffDelay *b) {
    uint32_t x = b->state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    b->state = x;
    return x;
}

int backoff_delay_ms(BackoffDelay *b, int attempt) {
    int shift = attempt > MAX_SHIFT ? MAX_SHIFT : attempt;
    return BASE_MS * (1 << shift) + (int)(next(b) % (uint32_t)BASE_MS);
}

void backoff_delay_usleep(void *ctx, int ms) {
    (void)ctx;
    usleep((useconds_t)ms * 1000);
}

void backoff_delay_sleep(BackoffDelay *b, int attempt) {
    backoff_delay_usleep(NULL, backoff_delay_ms(b, attempt));
}
