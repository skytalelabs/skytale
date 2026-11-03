/* See hop_transport.h. */
#include "hop_transport.h"

#include <stdlib.h>
#include <string.h>

#include "server_error.h"

/* The identity a /hop request stamps, as it stands right now. X-Keys-Hash,
 * the per-/hop coherence header, is SHA256(the msgpack body uploaded via
 * /cache)[:16] as 32 hex chars. The snapshot hash is copied under the snapshot lock --
 * a drift recovery rewrites it mid-request and an unlocked read can tear
 * the 64-byte hash -- into the caller's buffer, which must outlive the
 * header build because hop_headers borrows it. */
static void hop_identity(const HopTransport *t, HopIdentity *id,
                         char snap[SNAPSHOT_HASH_LEN + 1]) {
    if (!snapshot_state_hash_copy(t->snapshot, snap)) snap[0] = '\0';
    id->api_key = t->identity->api_key;
    id->keys_hash = t->identity->keys_hash;
    id->snapshot_hash = snap;
    id->version = t->version;
}

void hop_transport_restamp(HopTransport *t) {
    char snap[SNAPSHOT_HASH_LEN + 1];
    HopIdentity id;
    hop_identity(t, &id, snap);
    hop_channel_set_identity(&t->ch, &id);
}

void hop_transport_open(HopTransport *t) {
    if (t->ch.conn) return;
    hop_channel_open(&t->ch, t->identity->server_url, t->identity->uuid);
    hop_transport_restamp(t);
}

void hop_transport_set_error(const HopTransport *t, const CurlBuf *resp,
                             const char *fallback) {
    server_error_message(resp->data, resp->len, resp->http_code, fallback,
                         t->product, (ErrorSink){t->last_error, t->last_error_cap});
}

/* The verdicts a second attempt can cure: a transfer that never reached a
 * status (res carries that; egress_settle only leaves http_code at 0 when
 * the transfer itself failed), 503 and 504. 409 and 410 are recovered by
 * the caller; anything else is final. */
static int hop_is_transient(CURLcode res, long http_code) {
    return res != CURLE_OK || http_code == 503 || http_code == 504;
}

/* Drop the failed attempt's answer and wait: the retry refills the same
 * buffer, and egress restates every field of it that it owns. */
static void hop_wait_to_retry(const HopTransport *t, CurlBuf *resp) {
    free(resp->data);
    memset(resp, 0, sizeof(*resp));
    t->sleep_ms(t->sleep_ctx, backoff_delay_ms(t->retry_delay, 0));
}

int hop_transport_post(void *ctx, const uint8_t *body, size_t body_len,
                       CurlBuf *resp) {
    HopTransport *t = (HopTransport *)ctx;
    hop_transport_open(t);
    const HopChannel *ch = &t->ch;
    if (!ch->conn) return -1;
    EgressRequest req = {0};
    req.url = ch->url;
    req.headers = ch->hdrs.ptr;
    req.body = body;
    req.body_len = body_len;
    req.body_kind = EGRESS_BODY_SEALED;
    req.timeout_s = ch->timeout_s;
    req.snapshot_expect = ch->snapshot_hash;
    CURLcode res = t->perform(ch->conn, &req, resp);
    if (hop_is_transient(res, resp->http_code)) {
        hop_wait_to_retry(t, resp);
        res = t->perform(ch->conn, &req, resp);
    }
    if (res != CURLE_OK || resp->http_code != 200) {
        hop_transport_set_error(t, resp, "server error");
        return -1;
    }
    return 0;
}

int hop_transport_fetch(HopTransport *t, const uint8_t *ct, size_t ct_len,
                        uint8_t **out, size_t *out_len) {
    CurlBuf resp = {0};
    if (hop_transport_post(t, ct, ct_len, &resp) != 0) {
        long code = resp.http_code;
        free(resp.data);
        return code == 410 ? -410 : -1;
    }
    /* Raw compact page bytes, still sealed: the caller decrypts. */
    *out = resp.data;
    *out_len = resp.len;
    return 0;
}
