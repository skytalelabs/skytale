/* What one authed request learned about this client's credential, and the
 * word the health tool reports a probe with.
 *
 * WHY IT IS A MODULE: a refused API key was indistinguishable from an
 * unreachable server. The /snapshot handshake retried a 401 four times and
 * then told the user to repair an install that was never broken, while
 * health called the server unreachable. The two statuses that mean "the
 * key was refused, not the request lost" therefore have one definition
 * here, read by that handshake (warmup_fetch.c) and by the /up probe
 * behind health (svs_host_net.c).
 *
 * Header-only: both are decisions about a value a caller already holds,
 * with no state and no collaborator.
 */
#ifndef SKYTALE_SERVER_PROBE_H
#define SKYTALE_SERVER_PROBE_H

/* The server answers 401 for a key it does not know and 403 for one it
 * knows and refuses. Neither is a lost request that a retry could win, and
 * each one counts against its per-IP failed-auth limiter. */
#define SERVER_PROBE_UNAUTHORIZED 401
#define SERVER_PROBE_FORBIDDEN 403

/* 1 when this status refused the credential itself. */
static inline int server_probe_key_refused(long http_code) {
    return http_code == SERVER_PROBE_UNAUTHORIZED || http_code == SERVER_PROBE_FORBIDDEN;
}

/* What one authed probe of the server found. */
typedef enum {
    SERVER_PROBE_DOWN = 0,         /* no answer, or no 2xx body */
    SERVER_PROBE_UP = 1,           /* the server answered */
    SERVER_PROBE_KEY_REFUSED = 2,  /* it answered, refusing this API key */
} ServerProbe;

/* What one finished authed GET amounts to. `answered` is the caller's own
 * test of a usable 2xx body, `http_code` the status behind it; the two
 * products' probes differ in how they GET, not in how they judge. */
static inline ServerProbe server_probe_verdict(int answered, long http_code) {
    if (answered) return SERVER_PROBE_UP;
    return server_probe_key_refused(http_code) ? SERVER_PROBE_KEY_REFUSED : SERVER_PROBE_DOWN;
}

/* The word health prints for a verdict: a refused key is reported as
 * itself, because "unreachable" sends the reader to their network. */
static inline const char *server_probe_word(ServerProbe probe) {
    if (probe == SERVER_PROBE_UP) return "reachable";
    return probe == SERVER_PROBE_KEY_REFUSED ? "key refused" : "unreachable";
}

#endif /* SKYTALE_SERVER_PROBE_H */
