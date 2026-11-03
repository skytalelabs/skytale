/* Phase timestamps on stderr when timing is turned on.
 *
 * Whether timing is on is a value the caller hands over, not something this
 * module reads: SKYTALE_TIMING is read once at startup (egress_policy_env.c)
 * and passed in.
 */
#ifndef TIMING_CLOCK_H
#define TIMING_CLOCK_H

#include <stdio.h>
#include <time.h>

typedef struct {
    int enabled;
    struct timespec start;
    FILE *log;                  /* where marks go; NULL prints nothing */
} TimingClock;

/* A clock nobody initialised is off, so a mark before init prints nothing
 * rather than measuring from an unset baseline. */
#define TIMING_CLOCK_INIT {0, {0, 0}, NULL}

/* Takes the baseline every later mark is measured against. */
void timing_clock_init(TimingClock *tc, int enabled);

/* "timing: <what> at <ms> ms" on tc->log; nothing when disabled or unlogged.
 * The caller sets tc->log after init (timing_clock_init clears it). */
void timing_clock_mark(const TimingClock *tc, const char *what);


#endif /* TIMING_CLOCK_H */
