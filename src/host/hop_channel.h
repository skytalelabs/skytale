/* The /hop channel: the keep-alive connection, the header set, the URL,
 * and the one transfer deadline its requests carry.
 *
 * The header set is built from a HopIdentity the caller supplies and the
 * values the egress policy pinned at init, so the exact lines a hop
 * carries are a function of those inputs.
 *
 * No transfer happens here. Every handle the channel holds is opened
 * through the egress module, and every request that uses it is performed
 * there.
 */
#ifndef SKYTALE_HOP_CHANNEL_H
#define SKYTALE_HOP_CHANNEL_H

#include "http_egress.h"

/* Room for the widest request's header lines, with lines to spare. Each
 * line is capped at the longest one egress will admit. */
#define HDR_MAX 10

typedef struct {
    char buf[HDR_MAX][EGRESS_MAX_HEADER_LEN];
    const char *ptr[HDR_MAX + 1];
    int n;
} HdrSet;

/* An HdrSet is raw storage until reset; ptr is the NULL-terminated array
 * an EgressRequest takes. A line past HDR_MAX is dropped, not written
 * past the end. */
void hdr_reset(HdrSet *h);
void hdr_addf(HdrSet *h, const char *fmt, ...);

/* Everything a /hop request carries. The strings are borrowed for the
 * call; an empty one omits its header entirely, so an identity built
 * before /cache ran carries no X-Keys-Hash rather than an empty one. The
 * snapshot hash is never sent: it is what each answer's
 * X-Server-Snapshot-Hash stamp is checked against. */
typedef struct {
    const char *api_key;
    const char *keys_hash;
    const char *snapshot_hash;
    const char *version;
} HopIdentity;

/* The auth lines: Authorization when there is an API key, and
 * X-Skytale-Index when the egress policy pins one. hop_headers adds them to
 * the /hop set; the other requests that authenticate, such as the /cache
 * POST and the /warmup GET, start their own sets from them. */
void hop_auth_headers(HdrSet *h, const char *api_key);


/* The ONE definition of the /hop request header set. Every /hop call site
 * gets its headers from here, so no call site can drop X-Keys-Hash. */
void hop_headers(HdrSet *h, const HopIdentity *id);

/* SKYTALE_HOP_TIMEOUT overrides the 25s default. The value is the environment string,
 * read once by the composition root and handed here; anything that is not a positive
 * integer means the default. */
#define HOP_TIMEOUT_DEFAULT_S 25
long hop_timeout_parse(const char *env_value);

#define HOP_URL_CAP 600

/* The handles outlive any one request on purpose: libcurl keeps its
 * connection cache inside them, and a fresh handle per request would pay a
 * new TCP and TLS handshake every time. */
typedef struct {
    EgressConn *conn;
    char url[HOP_URL_CAP];
    long timeout_s;
    HdrSet hdrs;
    char snapshot_hash[65];  /* each request's snapshot_expect */
} HopChannel;

#define HOP_CHANNEL_INIT { .timeout_s = HOP_TIMEOUT_DEFAULT_S }

void hop_channel_set_timeout(HopChannel *c, long timeout_s);

/* Fix the URL and open the serial connection, once; a second call on an
 * open channel is a no-op. `conn` stays NULL when the open fails, which is
 * what a caller checks before performing. The URL is stamped either way,
 * because concurrent requests use the same URL and must not be stranded by
 * a failed serial connection. */
void hop_channel_open(HopChannel *c, const char *server_url, const char *uuid);

/* Restamp the channel's headers and expected snapshot from the identity
 * as it stands now. */
void hop_channel_set_identity(HopChannel *c, const HopIdentity *id);


#endif /* SKYTALE_HOP_CHANNEL_H */
