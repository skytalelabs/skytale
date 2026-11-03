/* The one parser of a /snapshot reply.
 *
 * Header-only and dependency-free, and shipped with the egress, because
 * two layers read the same body and both must accept or reject it
 * together: http_egress.c pins the snapshot id a later X-Snapshot-Id is
 * checked against, and the client's snapshot state (snapshot_state.c)
 * keeps its own copy of the reply's fields. A parser each means they can
 * disagree -- one pinning an id out of a reply the other discarded, so
 * the next /warmup carries an id the server refuses. One accept decision,
 * in one place, shipped open for the same reason the egress is: the id
 * that leaves this client is decided by code you compiled.
 *
 * The whole rule: a reply is a snapshot only when snapshot_hash and
 * warmup_sha256 are both exactly 64 hex characters. The id, the warmup
 * key and the data pull's provenance ride along; none can make a reply
 * acceptable.
 */
#ifndef SKYTALE_SNAPSHOT_BODY_H
#define SKYTALE_SNAPSHOT_BODY_H

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define SNAPSHOT_HASH_LEN 64
#define SNAPSHOT_ID_CAP 48
/* The longest id the published ledger admits: one alnum then up to 62
 * of [A-Za-z0-9_.-], wider than the id this scanner stores. */
#define SNAPSHOT_LEDGER_ID_MAX 63
/* The `source` block's two scalars: a 32-hex content digest and an ISO
 * timestamp, both well inside this. A longer value reads as absent. */
#define SNAPSHOT_SOURCE_CAP 48

/* An accepted reply, as spans INTO the caller's body: hash,
 * warmup_sha256 and warmup_key each point at SNAPSHOT_HASH_LEN hex
 * characters and are NOT NUL-terminated, so they are valid only while the
 * body is. The id is copied out because it is the one field with no fixed
 * length. */
typedef struct {
    char id[SNAPSHOT_ID_CAP];   /* "" when absent or SNAPSHOT_ID_CAP or longer */
    const char *hash;
    const char *warmup_sha256;
    const char *warmup_key;     /* NULL when the reply carries no key */
    long long warmup_size;      /* 0 when absent: no Range resume ceiling */
    /* The `source` block's provenance of the data behind the index: the
     * data pull's content digest and when that pull fetched its feeds.
     * Copied out, like the id, and "" when the server published none --
     * neither can make a reply acceptable. */
    char source_digest[SNAPSHOT_SOURCE_CAP];
    char source_pulled_at[SNAPSHOT_SOURCE_CAP];
} SnapshotBody;

static inline const char *snapshot_body_find(const char *hay, size_t hlen,
                                             const char *needle) {
    size_t nlen = strlen(needle);
    for (size_t i = 0; nlen <= hlen && i + nlen <= hlen; i++)
        if (memcmp(hay + i, needle, nlen) == 0) return hay + i;
    return NULL;
}

/* The quoted value of `"<field>":"` when it is exactly 64 hex chars.
 * The snprintf's result is cast away on purpose, as in
 * egress_url_policy.h: the field names are literals shorter than the
 * buffer, so it never truncates. */
static inline const char *snapshot_body_hex64(const char *body, size_t len,
                                              const char *field) {
    char needle[64];
    (void)snprintf(needle, sizeof(needle), "\"%s\":\"", field);
    const char *p = snapshot_body_find(body, len, needle);
    if (!p) return NULL;
    p += strlen(needle);
    const char *end = body + len;
    const char *q = memchr(p, '"', (size_t)(end - p));
    if (!q || (q - p) != SNAPSHOT_HASH_LEN) return NULL;
    for (int i = 0; i < SNAPSHOT_HASH_LEN; i++) {
        char c = p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return NULL;
    }
    return p;
}

/* The quoted value of `"<field>":"` copied into out, or "" when the field
 * is absent or its value does not fit in cap. For the fields with no fixed
 * length: the snapshot id and the source block's two scalars. The
 * snprintf's result is cast away for the reason given above. */
static inline void snapshot_body_str(const char *body, size_t len,
                                     const char *field, char *out, size_t cap) {
    char needle[64];
    (void)snprintf(needle, sizeof(needle), "\"%s\":\"", field);
    memset(out, 0, cap);
    const char *p = snapshot_body_find(body, len, needle);
    if (!p) return;
    p += strlen(needle);
    const char *end = body + len;
    const char *q = memchr(p, '"', (size_t)(end - p));
    if (q && (size_t)(q - p) < cap) memcpy(out, p, (size_t)(q - p));
}

static inline void snapshot_body_id(const char *body, size_t len,
                                    char out[SNAPSHOT_ID_CAP]) {
    snapshot_body_str(body, len, "snapshot_id", out, SNAPSHOT_ID_CAP);
}

/* The unquoted number of `"warmup_size":`, or 0 when it is absent or not
 * a run of at most 18 digits. A longer run is read as absent rather than
 * saturated at LLONG_MAX, which would leave a cap no offset could
 * exceed. */
static inline long long snapshot_body_warmup_size(const char *body, size_t len) {
    static const char needle[] = "\"warmup_size\":";
    const char *p = snapshot_body_find(body, len, needle);
    if (!p) return 0;
    p += strlen(needle);
    const char *end = body + len;
    size_t n = 0;
    while (p + n < end && p[n] >= '0' && p[n] <= '9') n++;
    if (n == 0 || n > 18) return 0;
    long long size = 0;
    for (size_t i = 0; i < n; i++) size = size * 10 + (p[i] - '0');
    return size;
}

/* 0 with *out filled, or -1 when the body is not a snapshot reply.
 * content_digest and pulled_at each occur once in a reply: the per-feed
 * rows carry "fetched_at", not "pulled_at". */
static inline int snapshot_body_parse(const char *body, size_t len,
                                      SnapshotBody *out) {
    const char *hash = snapshot_body_hex64(body, len, "snapshot_hash");
    const char *warmup = snapshot_body_hex64(body, len, "warmup_sha256");
    if (!hash || !warmup) return -1;
    out->hash = hash;
    out->warmup_sha256 = warmup;
    out->warmup_key = snapshot_body_hex64(body, len, "warmup_key");
    out->warmup_size = snapshot_body_warmup_size(body, len);
    snapshot_body_id(body, len, out->id);
    snapshot_body_str(body, len, "content_digest", out->source_digest,
                      SNAPSHOT_SOURCE_CAP);
    snapshot_body_str(body, len, "pulled_at", out->source_pulled_at,
                      SNAPSHOT_SOURCE_CAP);
    return 0;
}

#endif
