#include "keys_lifecycle.h"

#include "home_lock.h"
#include "keys_backoff.h"
#include "protocol_marker.h"
#include "server_error.h"
#include "version.h"

/* What to restart once the key file is removed: the program that runs
 * this MCP server. */
#define KEYS_RESTART_HINT "restart your MCP client"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#define KEYS_PATH_CAP 600

/* The private key file, spelled the way a user would type it: under the
 * product's home directory, ~/.<client_product_name>/data. */
#define PRIVATE_KEY_HINT "~/.%s/data/private_ctx.bin"

void keys_lifecycle_hash_hex(const uint8_t *body, size_t len,
                             char out[KEYS_HASH_HEX_LEN + 1]) {
    static const char hex[] = "0123456789abcdef";
    unsigned char digest[32];
    unsigned int digest_len = 0;
    EVP_Digest(body, len, digest, &digest_len, EVP_sha256(), NULL);
    for (size_t i = 0; i < KEYS_HASH_HEX_LEN / 2; i++) {
        out[2 * i] = hex[digest[i] >> 4];
        out[(2 * i) + 1] = hex[digest[i] & 0xf];
    }
    out[KEYS_HASH_HEX_LEN] = '\0';
}

static void private_key_path(const KeysLifecycle *k, char path[KEYS_PATH_CAP]) {
    (void)snprintf(path, KEYS_PATH_CAP, "%s/private_ctx.bin", k->data_dir);
}

/* Checked before serializing, so a gated attempt costs nothing. A wait the
 * server asked for is the key's spent /cache allowance, not an unhealthy
 * server, and reads as such: the two are cured differently. */
static int cooldown_blocks(const KeysLifecycle *k, const KeysBackoff *b) {
    KeysBackoffState s = keys_backoff_state(b, k->deps.now(k->deps.ctx));
    if (s.remaining == 0) return 0;
    if (s.server_named)
        keys_upload_quota_text(k->last_error, k->last_error_cap, s.remaining);
    else
        (void)snprintf(k->last_error, k->last_error_cap,
                       "server unhealthy (%u prior /cache failure%s); "
                       "retry in %" PRIu64 "s. Force retry: rm %s",
                       s.fail_count, s.fail_count == 1 ? "" : "s",
                       s.remaining, b->marker_path);
    return 1;
}

/* One line on the log, when there is one: retry, give-up and the
 * protocol-change regeneration are named there, silence otherwise. */
static void note(const KeysLifecycle *k, const char *fmt, ...) {
    if (!k->log) return;
    va_list ap;
    va_start(ap, fmt);
    (void)vfprintf(k->log, fmt, ap);
    va_end(ap);
    (void)fflush(k->log);
}

/* Retried once on a transport failure (no HTTP status at all). Retry and
 * give-up are named on the log: silence otherwise. */
static int post_with_retry(const KeysLifecycle *k, const char *url,
                           const uint8_t *body, size_t len, KeysReply *reply) {
    int rc = k->deps.post(k->deps.ctx, url, body, len, reply);
    if (rc == 0 || reply->http_code != 0) return rc;

    free(reply->data);
    reply->data = NULL;
    note(k, "skytale: %s attempt %d/%d failed (%s); retrying\n",
         KEY_UPLOAD_LABEL, 1, KEY_UPLOAD_ATTEMPTS, k->last_error);
    k->deps.sleep_ms(k->deps.ctx, backoff_delay_ms(k->retry_delay, 0));
    rc = k->deps.post(k->deps.ctx, url, body, len, reply);
    if (rc != 0 && reply->http_code == 0)
        note(k, "skytale: %s failed after %d attempts: %s\n",
             KEY_UPLOAD_LABEL, KEY_UPLOAD_ATTEMPTS, k->last_error);
    return rc;
}

/* 2xx clears the cooldown; a transport failure or 5xx extends it. A 429
 * waits out the Retry-After it named, because the spent upload allowance IS
 * cured by waiting -- and the wait must outlive the process, or the next
 * audit of the hour POSTs the 10.3 MB blob again. Every other 4xx leaves
 * the cooldown alone: an auth or payload bug is not cured by waiting. */
static void record_outcome(const KeysLifecycle *k, const KeysBackoff *b,
                           int rc, const KeysReply *reply) {
    if (rc == 0)
        keys_backoff_clear(b);
    else if (reply->http_code == 429)
        keys_backoff_record_wait(b, k->deps.now(k->deps.ctx), reply->retry_after_s);
    else if (reply->http_code == 0 ||
             (reply->http_code >= 500 && reply->http_code < 600))
        keys_backoff_record_failure(b, k->deps.now(k->deps.ctx));
}

/* The hash is taken from the bytes just POSTed and stamped before any hop. */
static void adopt_keys_hash(const KeysLifecycle *k, const uint8_t *body,
                            size_t len) {
    keys_lifecycle_hash_hex(body, len, k->keys_hash);
    k->deps.restamp(k->deps.ctx);
    char pk_path[KEYS_PATH_CAP];
    private_key_path(k, pk_path);
    KeysHashCache cache;
    keys_hash_cache_init(&cache, k->data_dir);
    keys_hash_cache_write(&cache, keys_hash_cache_fingerprint(pk_path), k->keys_hash);
}

/* A failed hop may already carry its reason; keep it. */
static int verify_uploaded(const KeysLifecycle *k) {
    KeysVerify v = k->deps.verify(k->deps.ctx);
    if (v == KEYS_VERIFY_OK) return 0;
    if (v == KEYS_VERIFY_DECRYPT_FAILED || !k->last_error[0])
        (void)snprintf(k->last_error, k->last_error_cap,
                       "Key verification failed. Try: rm " PRIVATE_KEY_HINT " then restart.",
                       client_product_name(k->product));
    return -1;
}

static int upload(const KeysLifecycle *k, const KeysBackoff *b) {
    size_t len = 0;
    uint8_t *body = k->deps.serialize(&len);
    if (!body) return -1;

    char url[KEYS_PATH_CAP];
    (void)snprintf(url, sizeof(url), "%s/cache?uuid=%s", k->server_url, k->uuid);
    KeysReply reply = {0};
    int rc = post_with_retry(k, url, body, len, &reply);
    record_outcome(k, b, rc, &reply);
    keys_upload_budget_record(k->upload_budget, reply.http_code, reply.retry_after_s,
                              k->deps.now(k->deps.ctx));
    if (rc == 0)
        adopt_keys_hash(k, body, len);
    else if (reply.http_code == 429)
        keys_upload_quota_text(k->last_error, k->last_error_cap,
                               (uint64_t)(reply.retry_after_s > 0 ? reply.retry_after_s : 0));
    else
        server_error_message(reply.data, reply.len, reply.http_code,
                             "failed to send keys", k->product,
                             (ErrorSink){k->last_error, k->last_error_cap});
    free(body);
    free(reply.data);
    return rc;
}

/* No POST allowed now: a recent 2xx means the server holds the keys, so the
 * probe is the whole answer; a 429 is reported, because re-POSTing 10.3 MB
 * is what exhausted the per-key /cache quota. */
static int answer_without_uploading(const KeysLifecycle *k) {
    uint64_t now = k->deps.now(k->deps.ctx);
    if (!keys_upload_budget_refused(k->upload_budget, now)) return verify_uploaded(k);
    keys_upload_budget_explain(k->upload_budget, now, k->last_error, k->last_error_cap);
    return -1;
}

static int send_keys(const KeysLifecycle *k) {
    KeysBackoff backoff;
    keys_backoff_init(&backoff, k->data_dir);
    if (cooldown_blocks(k, &backoff)) return -1;
    if (keys_upload_budget_spent(k->upload_budget, k->deps.now(k->deps.ctx)))
        return answer_without_uploading(k);
    if (upload(k, &backoff) != 0) return -1;
    return verify_uploaded(k);
}

/* The hash the shared cache names for this private key, but only one the
 * egress pin follows: /hop is admitted against the hash of the /cache
 * body the egress itself sent, and a header value it does not pin aborts
 * the process before the request leaves. The pin follows a peer's hash
 * once that peer's upload wrote it to the egress store, so the two move
 * together or the hash is not taken at all. */
static int cached_hash_the_pin_follows(const KeysLifecycle *k, const char *pk_path,
                                       char out[KEYS_HASH_HEX_LEN + 1]) {
    KeysHashCache cache;
    keys_hash_cache_init(&cache, k->data_dir);
    if (!keys_hash_cache_read(&cache, keys_hash_cache_fingerprint(pk_path), out))
        return 0;
    return k->deps.egress_pinned(out) || k->deps.egress_adopt(out);
}

/* Another process on this home may have uploaded since this one stamped
 * its hash: the cache then names a different hash for the same private
 * key, which the server now holds, so take it rather than replace it. */
static int adopt_peer_upload(const KeysLifecycle *k) {
    char pk_path[KEYS_PATH_CAP];
    private_key_path(k, pk_path);
    char cached[KEYS_HASH_HEX_LEN + 1];
    if (!cached_hash_the_pin_follows(k, pk_path, cached)
        || strcmp(cached, k->keys_hash) == 0)
        return 0;
    memcpy(k->keys_hash, cached, sizeof(cached));
    k->deps.restamp(k->deps.ctx);
    return 1;
}

int keys_lifecycle_send(KeysLifecycle k) {
    int lock = home_lock_acquire(k.data_dir);
    int rc = adopt_peer_upload(&k) ? 0 : send_keys(&k);
    home_lock_release(lock);
    return rc;
}

/* A binary that now speaks a different protocol major must not reuse a
 * private key minted under the old one: drop the key and the cached hash
 * derived from it, so both are regenerated. */
static void drop_stale_keys(const KeysLifecycle *k, const char *pk_path) {
    int stored = last_seen_protocol_major(k->data_dir);
    if (!stored || stored == SKYTALE_PROTOCOL_FMT_MAJOR) return;
    struct stat st;
    if (stat(pk_path, &st) == 0) {
        note(k, "skytale: protocol major changed since last run "
                "(was %d, now %d); regenerating private key.\n",
             stored, SKYTALE_PROTOCOL_FMT_MAJOR);
        (void)unlink(pk_path);
    }
    KeysHashCache cache;
    keys_hash_cache_init(&cache, k->data_dir);
    keys_hash_cache_clear(&cache);
}


static int send_or_report(const KeysLifecycle *k, char *err, size_t err_len) {
    if (send_keys(k) == 0) return 0;
    (void)snprintf(err, err_len, "Error: %s",
                   k->last_error[0] ? k->last_error
                                    : "failed to send keys (check network)");
    return -1;
}

/* A cache miss uploads here, before the first hop. A warm start whose
 * egress pins no hash, or a different one, uploads once so the two agree. */
static int ensure_keys(const KeysLifecycle *k, char *err, size_t err_len) {
    char pk_path[KEYS_PATH_CAP];
    private_key_path(k, pk_path);
    drop_stale_keys(k, pk_path);

    int ensured = k->deps.crypto_ensure(k->data_dir);
    if (ensured != 0) {
        /* -2 is a key file that did not authenticate -- unencrypted (v1)
         * or a failed GCM tag. It is deliberately left on disk, so the
         * message names it instead of blaming key generation: a silent
         * re-key would read as a fresh install. */
        (void)snprintf(err, err_len,
                       ensured == -2
                           ? "Error: " PRIVATE_KEY_HINT " is unencrypted or "
                             "failed its authentication check, and was left "
                             "in place. Try: rm it once you are satisfied it "
                             "was not tampered with, then " KEYS_RESTART_HINT
                           : "Error: encryption key generation failed. "
                             "Try: rm " PRIVATE_KEY_HINT " then "
                             KEYS_RESTART_HINT,
                       client_product_name(k->product));
        return -1;
    }
    write_stored_protocol(k->data_dir);

    /* The upload is the one other writer of keys_hash, and it moves the
     * egress pin with it. Anything the pin does not follow is uploaded
     * rather than stamped. */
    char cached[KEYS_HASH_HEX_LEN + 1];
    if (cached_hash_the_pin_follows(k, pk_path, cached))
        memcpy(k->keys_hash, cached, sizeof(cached));
    else if (send_or_report(k, err, err_len) != 0)
        return -1;

    k->deps.restamp(k->deps.ctx);
    return 0;
}

int keys_lifecycle_ensure(KeysLifecycle k, char *err, size_t err_len) {
    int lock = home_lock_acquire(k.data_dir);
    int rc = ensure_keys(&k, err, err_len);
    home_lock_release(lock);
    return rc;
}
