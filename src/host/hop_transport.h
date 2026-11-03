/* The /hop transport: the lazily opened channel, the identity every
 * request on it is stamped with, the snapshot each answer is checked
 * against, and the one line a refused hop leaves behind.
 *
 * The collaborators arrive in the struct: the identity and the snapshot
 * state are borrowed pointers, the error sink is the caller's buffer, and
 * the transfer itself is a callable (egress_conn_perform in production).
 * No file-scope state and no network symbol of its own: every transfer is
 * performed by the shipped egress module.
 */
#ifndef SKYTALE_HOP_TRANSPORT_H
#define SKYTALE_HOP_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#include "backoff_delay.h"
#include "client_identity.h"
#include "client_product.h"
#include "hop_channel.h"
#include "http_egress.h"
#include "snapshot_state.h"

/* The one transfer this module performs; egress_conn_perform in
 * production. Injected so the post is drivable without a server. */
typedef CURLcode (*HopPerform)(EgressConn *conn, const EgressRequest *req,
                               CurlBuf *resp);

/* The wait between a transient failure and the one retry;
 * backoff_delay_usleep in the shipped host; a caller may supply its own. */
typedef void (*HopSleep)(void *ctx, int ms);

typedef struct {
    HopChannel ch;                   /* keep-alive conn, URL, header set, deadline */
    const ClientIdentity *identity;  /* api key, keys hash, server url, uuid */
    SnapshotState *snapshot;         /* the hash each answer is checked against */
    const char *version;             /* X-Client-Version's value */
    ClientProduct product;           /* whose config path and installer a 401/426 names */
    char *last_error;                /* borrowed sink for a refused hop's line */
    size_t last_error_cap;
    HopPerform perform;
    BackoffDelay *retry_delay;       /* jittered wait before the one retry */
    HopSleep sleep_ms;
    void *sleep_ctx;
} HopTransport;

#define HOP_TRANSPORT_INIT { .ch = HOP_CHANNEL_INIT }

/* Fix the URL, open the serial connection and stamp the headers, once; a
 * second call on an open channel is a no-op. `ch.conn` stays NULL when
 * the open failed, which is what a caller checks before performing. */
void hop_transport_open(HopTransport *t);

/* Restamp the channel's headers and expected snapshot from the identity
 * as it stands now. Called when the channel opens, after /cache rewrites
 * the keys hash, and after a drift recovery rewrites the snapshot hash. */
void hop_transport_restamp(HopTransport *t);

/* One POST of a sealed body to /hop, opening the channel if it is not
 * open. 0 and a filled resp on a 200; -1 with the transport's last_error
 * set otherwise. `ctx` is the HopTransport, so this can be passed
 * as a plain callback.
 *
 * A transient failure -- no status at all, 503 or 504 -- is re-posted
 * once after a jittered wait, so one dropped connection does not fail the
 * call outright. */
int hop_transport_post(void *ctx, const uint8_t *body, size_t body_len,
                       CurlBuf *resp);

/* A post whose response bytes are handed over: *out is the caller's to
 * free on success. -410 when a key re-upload is owed, -1 for anything
 * else. */
int hop_transport_fetch(HopTransport *t, const uint8_t *ct, size_t ct_len,
                        uint8_t **out, size_t *out_len);

/* The user-facing line for a response that failed: the server's own
 * "error" field when the body carries one, else a message keyed by the
 * status, with `fallback` naming the operation. */
void hop_transport_set_error(const HopTransport *t, const CurlBuf *resp,
                             const char *fallback);

#endif /* SKYTALE_HOP_TRANSPORT_H */
