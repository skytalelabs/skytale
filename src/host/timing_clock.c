#include "timing_clock.h"

#include <stdio.h>

void timing_clock_init(TimingClock *tc, int enabled) {
    tc->enabled = enabled;
    tc->log = NULL;
    clock_gettime(CLOCK_MONOTONIC, &tc->start);
}

void timing_clock_mark(const TimingClock *tc, const char *what) {
    if (!tc->enabled || !tc->log) return;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long ms = (now.tv_sec - tc->start.tv_sec) * 1000
              + (now.tv_nsec - tc->start.tv_nsec) / 1000000;
    (void)fprintf(tc->log, "timing: %s at %ld ms\n", what, ms);
}

