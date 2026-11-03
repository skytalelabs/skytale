/* The process-derived half of the egress policy, as one value.
 *
 * The environment is read once, in egress_policy_env_from_process, which
 * the program's entry point calls before handing the value on to the code
 * that applies it. What a string MEANS is decided by
 * egress_policy_env_parse, which touches no process state at all, so a
 * caller may supply its own values.
 */
#ifndef SKYTALE_EGRESS_POLICY_ENV_H
#define SKYTALE_EGRESS_POLICY_ENV_H

#include <stdint.h>



/* The strings the process offers, before any of them mean anything. A
 * member is NULL when its variable is unset. */
typedef struct {
    const char *trace_states;     /* SKYTALE_TRACE_STATES */
    const char *hop_timeout;      /* SKYTALE_HOP_TIMEOUT */
    const char *timing;           /* SKYTALE_TIMING */
} EgressPolicyEnvRaw;

typedef struct {
    /* Parsed here and passed on unchanged to the code that applies them. */
    int trace_states;
    int timing_enabled;
    long hop_timeout_s;
    uint32_t jitter_seed;
} EgressPolicyEnv;

/* Strings in, meanings out. The hop timeout goes through the parser that
 * owns its default (hop_channel.h). */
EgressPolicyEnv egress_policy_env_parse(const EgressPolicyEnvRaw *raw,
                                        uint32_t jitter_seed);

/* egress_policy_env_parse over the real environment: the one read site for
 * each of the variables above. The retry-jitter seed stays a parameter --
 * the clock and pid it comes from belong to the caller's root, the way
 * backoff_delay.h already takes its seed as a value. */
EgressPolicyEnv egress_policy_env_from_process(uint32_t jitter_seed);

#endif /* SKYTALE_EGRESS_POLICY_ENV_H */
