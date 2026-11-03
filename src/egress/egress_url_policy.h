/* The endpoint allowlist: which URLs this client is able to request.
 *
 * Header-only and dependency-free apart from the policy value it decides
 * against and the product it is compiled for, and shipped with the egress, so it compiles into the open module beside
 * the transfers it guards.
 *
 * The whole rule: a URL must begin with one of the bases below, its
 * remainder must be one of a fixed set of EXACT paths, and its query, if
 * it has one, must be the single shape that path pins. There is nowhere
 * in it for query text to ride.
 */
#ifndef SKYTALE_EGRESS_URL_POLICY_H
#define SKYTALE_EGRESS_URL_POLICY_H

#include <stdio.h>
#include <string.h>

#include "client_product.h"
#include "egress_ledger_rule.h"
#include "http_egress.h"

/* WHERE THE CLIENT CAN REACH, as constants in the open egress: the API
 * and the site the releases artifact is published on. They are here, and
 * not handed in at init, because a destination the CALLER names is one
 * code outside the egress chooses: it could set the whole base list, and
 * set it again mid-run. */
static const char *const EGRESS_FIXED_BASES[] = {
    "https://api.skytalelabs.com",
    "https://skytalelabs.com",
    NULL,
};

/* Host characters: a scheme's remainder is a host, an optional port, and
 * nothing else. */
#define EGRESS_HOST_CHARS "abcdefghijklmnopqrstuvwxyz" \
                          "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:"
/* file:// names a path on this machine instead of a host. */
#define EGRESS_FILE_CHARS EGRESS_HOST_CHARS "/_~"

/* 1 when a scheme's remainder names THIS machine. The host portion is
 * what precedes any ":port": "localhost" exactly -- "localhost.evil.test"
 * is a different host -- or an address in 127.0.0.0/8, which is what the
 * dev stack, the live-fire proxy and the staging tunnels bind. The host
 * charset carries no brackets, so the "[::1]" form never arrives here. */
static inline int egress_host_loopback(const char *host) {
    size_t n = strcspn(host, ":");
    if (n == strlen("localhost") && strncmp(host, "localhost", n) == 0) return 1;
    return n > 4 && strncmp(host, "127.", 4) == 0 &&
           strspn(host, "0123456789.") >= n;
}

static inline int egress_base_chars(const char *s, const char *allowed) {
    if (!*s) return 0;   /* a scheme with nothing after it is no base */
    for (; *s; s++)
        if (!strchr(allowed, (unsigned char)*s)) return 0;
    return 1;
}

/* The ONE destination a caller may name beside the constants above, and
 * the shape it is held to.
 *
 * The caller names the base when it sets the policy, so it cannot be a
 * constant here -- but it can be held to an ORIGIN. A base carrying a path or a query would
 * prefix every request with text its caller chose, and the path rules
 * below never see it: they are handed only the REMAINDER after the base,
 * so a base of "https://host/p?d=<secret>" admits "<base>/hop?uuid=..."
 * with the secret intact. file:// is the local-file scheme; it reaches no
 * network at all, so there the remainder is a path and only the charset
 * applies.
 *
 * http:// is held to a loopback host on top of that shape. Every request
 * carries the bearer token, and the /snapshot answer carries the warmup
 * decryption key, so a plain-http base on any other host puts both on a
 * network in clear where reading them needs no more than the path
 * between. A base that names one is refused here rather than downgraded,
 * which leaves the policy with no server and every request to it off the
 * allowlist. */
static inline int egress_base_shape_ok(const char *base) {
    if (!base || strlen(base) >= EGRESS_BASE_MAX) return 0;
    if (strncmp(base, "https://", 8) == 0)
        return egress_base_chars(base + 8, EGRESS_HOST_CHARS);
    if (strncmp(base, "http://", 7) == 0)
        return egress_base_chars(base + 7, EGRESS_HOST_CHARS) &&
               egress_host_loopback(base + 7);
    if (strncmp(base, "file://", 7) == 0)
        return egress_base_chars(base + 7, EGRESS_FILE_CHARS);
    return 0;
}

/* The scanner's feedback route, the one path a FEEDBACK body may go to
 * (http_egress.h), and the most such a body may hold: under the server's
 * own cap. */
#define EGRESS_FEEDBACK_PATH "/scanner-feedback"
#define EGRESS_FEEDBACK_BODY_MAX 12288

/* Which query a path may carry: the pinned install uuid, or none at all.
 * No path carries a number of its own since the usage readout moved to
 * /v1/usage, which names the account by the key it authenticates with. */
typedef enum {
    EGRESS_Q_UUID,
    EGRESS_Q_NONE
} EgressPathQuery;

/* `max_response` is how many bytes an answer from this path may occupy in
 * memory (http_egress.h names the figures). It lives in the same row as
 * the path so an endpoint cannot be added without a size bound: an
 * unbounded one doubles its response buffer for as long as a server cares
 * to stream. */
typedef struct {
    const char *path;
    EgressPathQuery query;
    size_t max_response;
} EgressPathRule;

/* The exact set of paths the client requests. Exact, not a charset: a
 * charset lets hyphenated query text ride in the path. The version check
 * / self-update path is the structural case below.
 *
 * /v1/usage is the allowance readout, requested by the `get_usage` MCP
 * tool and by --usage. It has to be here because a refused URL is not a
 * retryable error, it halts the process. It carries no query: the key the
 * request authenticates with names the account. The scanner alone posts
 * to EGRESS_FEEDBACK_PATH. */
static const EgressPathRule EGRESS_ALLOWED_PATHS[] = {
    {"/hop", EGRESS_Q_UUID, EGRESS_RESPONSE_CAP_HOP},
    {"/cache", EGRESS_Q_UUID, EGRESS_RESPONSE_CAP_SMALL},
    {"/snapshot", EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL},
    {"/warmup", EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_WARMUP},
    {"/up", EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL},
    {EGRESS_FEEDBACK_PATH, EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL},
    {"/v1/usage", EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL},
    {NULL, EGRESS_Q_UUID, EGRESS_RESPONSE_CAP_SMALL},
};

static const EgressPathRule EGRESS_RELEASES_RULE = {"/releases", EGRESS_Q_NONE,
                                                    EGRESS_RESPONSE_CAP_VERSION};

/* The releases artifact: /releases/<name>-<os>-<arch>.version, where
 * <name> is this executable's own release name (client_product_name of
 * SKYTALE_PRODUCT), so no other release can be fetched. The middle is just
 * "<os>-<arch>" (e.g. darwin-arm64, linux-x86_64), capped so it cannot become a long low-entropy channel on
 * this GET path. The underscore in the charset is load-bearing: without
 * it linux-x86_64 is refused and every Linux client halts on its own
 * update check. */
static inline int egress_releases_under(const char *path, size_t len, const char *pre) {
    static const char *suf = ".version";
    size_t pl = strlen(pre), sl = strlen(suf);
    if (len <= pl + sl || len - pl - sl > 24 ||
        strncmp(path, pre, pl) != 0 ||
        strncmp(path + len - sl, suf, sl) != 0)
        return 0;
    for (size_t i = pl; i < len - sl; i++)
        if (!strchr("abcdefghijklmnopqrstuvwxyz0123456789-_",
                    (unsigned char)path[i]))
            return 0;
    return 1;
}

static inline int egress_releases_path(const char *path, size_t len) {
    char pre[64];
    (void)snprintf(pre, sizeof(pre), "/releases/%s-", client_product_name(SKYTALE_PRODUCT));
    return egress_releases_under(path, len, pre);
}

/* The published snapshot ledger (snapshot_ledger.h), the scanner's only
 * other structural path. The shape its records are held to is
 * egress_ledger_rule.h. */
static const EgressPathRule EGRESS_LEDGER_RULE = {EGRESS_LEDGER_PATH_PREFIX, EGRESS_Q_NONE,
                                                  EGRESS_RESPONSE_CAP_SMALL};

/* The rule for `path`, or NULL when the client never requests it. */
static inline const EgressPathRule *egress_path_rule(const char *path,
                                                     size_t len) {
    for (int i = 0; EGRESS_ALLOWED_PATHS[i].path; i++)
        if (strlen(EGRESS_ALLOWED_PATHS[i].path) == len &&
            strncmp(path, EGRESS_ALLOWED_PATHS[i].path, len) == 0)
            return &EGRESS_ALLOWED_PATHS[i];
    if (egress_releases_path(path, len)) return &EGRESS_RELEASES_RULE;
    return egress_ledger_path(path, len) ? &EGRESS_LEDGER_RULE : NULL;
}

/* "?uuid=" or "&uuid=" followed by the uuid the policy pinned, and
 * nothing after it. */
static inline int egress_pinned_uuid(const EgressPolicy *p, const char *q,
                                     char lead) {
    char expect[160];
    (void)snprintf(expect, sizeof(expect), "%cuuid=%s", lead, p->uuid);
    return strcmp(q, expect) == 0;
}

/* A query is admitted only in the shape its path pins, so a shape cannot
 * ride an endpoint that has no use for it. The pinned uuid is itself the
 * canonical RFC 4122 shape: install_uuid_valid gates both places one is
 * loaded from (the data dir, the config file), so what is admitted
 * verbatim here is 36 characters of hex and dashes. */
static inline int egress_query_ok(const EgressPolicy *p,
                                  const EgressPathRule *rule, const char *q) {
    if (rule->query == EGRESS_Q_NONE) return 0;
    return egress_pinned_uuid(p, q, '?');
}

/* The URL's remainder after `base`, or NULL when it is not on it. */
static inline const char *egress_base_rest(const char *base, const char *url) {
    size_t bl = strlen(base);
    return bl && strncmp(url, base, bl) == 0 ? url + bl : NULL;
}

/* The URL's remainder after an allowed base, or NULL if it is on none:
 * the constants above, then the one origin the policy pinned. */
static inline const char *egress_url_after_base(const EgressPolicy *p,
                                                const char *url) {
    for (int i = 0; EGRESS_FIXED_BASES[i]; i++) {
        const char *rest = egress_base_rest(EGRESS_FIXED_BASES[i], url);
        if (rest) return rest;
    }
    return egress_base_rest(p->server, url);
}

/* The path portion (after the allowed base, before any query) of a URL
 * we already accepted, copied into out. Empty out on no match. */
static inline void egress_url_path(const EgressPolicy *p, const char *url,
                                   char *out, size_t out_sz) {
    out[0] = '\0';
    const char *rest = egress_url_after_base(p, url);
    if (!rest) return;
    const char *q = strchr(rest, '?');
    size_t n = q ? (size_t)(q - rest) : strlen(rest);
    if (n >= out_sz) n = out_sz - 1;
    memcpy(out, rest, n);
    out[n] = '\0';
}

/* 1 when `url` is one this client is allowed to request. */
static inline int egress_url_admits(const EgressPolicy *p, const char *url) {
    const char *rest = egress_url_after_base(p, url);
    if (!rest || rest[0] != '/') return 0;
    const char *q = strchr(rest, '?');
    size_t path_len = q ? (size_t)(q - rest) : strlen(rest);
    const EgressPathRule *rule = egress_path_rule(rest, path_len);
    if (!rule) return 0;
    return q ? egress_query_ok(p, rule, q) : 1;
}

static inline int egress_url_tail(const char *url, size_t len,
                                  const char *tail) {
    size_t tl = strlen(tail);
    return len >= tl && memcmp(url + len - tl, tail, tl) == 0;
}

/* How many bytes an answer to `url` may occupy in memory.
 *
 * Matched on the URL's tail, with no policy: egress_url_admits has
 * already decided this URL is one of the paths above on an allowed base
 * (a refusal aborts the process before a byte moves), so picking WHICH
 * row is all that is left. The releases artifact is recognised by its
 * ".version" tail for the same reason: its full shape was established at
 * admission.
 *
 * A URL matching no row gets the small-body cap, so an endpoint added
 * without a row is bounded tightly rather than not at all. */
static inline size_t egress_endpoint_cap(const char *url) {
    const char *q = strchr(url, '?');
    size_t len = q ? (size_t)(q - url) : strlen(url);
    for (int i = 0; EGRESS_ALLOWED_PATHS[i].path; i++)
        if (egress_url_tail(url, len, EGRESS_ALLOWED_PATHS[i].path))
            return EGRESS_ALLOWED_PATHS[i].max_response;
    if (egress_url_tail(url, len, ".version"))
        return EGRESS_RELEASES_RULE.max_response;
    return EGRESS_RESPONSE_CAP_SMALL;
}

#endif /* SKYTALE_EGRESS_URL_POLICY_H */
