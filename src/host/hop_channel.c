#include "hop_channel.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

void hdr_reset(HdrSet *h) {
    h->n = 0;
    h->ptr[0] = NULL;
}

void hdr_addf(HdrSet *h, const char *fmt, ...) {
    if (h->n >= HDR_MAX) return;
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(h->buf[h->n], EGRESS_MAX_HEADER_LEN, fmt, ap);
    va_end(ap);
    h->ptr[h->n] = h->buf[h->n];
    h->n++;
    h->ptr[h->n] = NULL;
}

void hop_auth_headers(HdrSet *h, const char *api_key) {
    if (api_key[0])
        hdr_addf(h, "Authorization: Bearer %s", api_key);
    const char *index = egress_policy_index();
    if (index[0])
        hdr_addf(h, "X-Skytale-Index: %s", index);
}


void hop_headers(HdrSet *h, const HopIdentity *id) {
    hdr_reset(h);
    hdr_addf(h, "Content-Type: application/octet-stream");
    hop_auth_headers(h, id->api_key);
    if (id->keys_hash[0])
        hdr_addf(h, "X-Keys-Hash: %s", id->keys_hash);
    hdr_addf(h, "X-Client-Version: %s", id->version);
}

long hop_timeout_parse(const char *env_value) {
    long v = env_value && env_value[0] ? strtol(env_value, NULL, 10) : 0;
    return v > 0 ? v : HOP_TIMEOUT_DEFAULT_S;
}

void hop_channel_set_timeout(HopChannel *c, long timeout_s) {
    c->timeout_s = timeout_s;
}

void hop_channel_open(HopChannel *c, const char *server_url, const char *uuid) {
    if (c->conn) return;
    (void)snprintf(c->url, sizeof(c->url), "%s/hop?uuid=%s", server_url, uuid);
    c->conn = egress_conn_new();
}

void hop_channel_set_identity(HopChannel *c, const HopIdentity *id) {
    hop_headers(&c->hdrs, id);
    (void)snprintf(c->snapshot_hash, sizeof(c->snapshot_hash), "%s", id->snapshot_hash);
}

