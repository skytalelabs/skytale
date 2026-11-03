#include "egress_policy_env.h"

#include <stdlib.h>

#include "hop_channel.h"     /* hop_timeout_parse, HOP_TIMEOUT_DEFAULT_S */
#include "trace_build.h"     /* SKYTALE_TRACES_ENABLED */

/* A trace switch is on only when it is spelled exactly "1": these are set
 * by hand in a shell, and treating any non-empty value as true would
 * turn SKYTALE_TRACE_STATES=0 into trace output. A release build has no
 * traces to switch on, so both read as off (trace_build.h). */
static int trace_flag_on(const char *value) {
#if SKYTALE_TRACES_ENABLED
    return value && value[0] == '1';
#else
    (void)value;
    return 0;
#endif
}

EgressPolicyEnv egress_policy_env_parse(const EgressPolicyEnvRaw *raw,
                                        uint32_t jitter_seed) {
    EgressPolicyEnv env = {
        .trace_states = trace_flag_on(raw->trace_states),
        /* Timing is the one switch presence alone turns on. */
        .timing_enabled = raw->timing != NULL,
        .hop_timeout_s = hop_timeout_parse(raw->hop_timeout),
        .jitter_seed = jitter_seed,
    };
    return env;
}

EgressPolicyEnv egress_policy_env_from_process(uint32_t jitter_seed) {
    const EgressPolicyEnvRaw raw = {
        .trace_states = getenv("SKYTALE_TRACE_STATES"),
        .hop_timeout = getenv("SKYTALE_HOP_TIMEOUT"),
        .timing = getenv("SKYTALE_TIMING"),
    };
    return egress_policy_env_parse(&raw, jitter_seed);
}
