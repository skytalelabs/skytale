/* The eval-key upload to /cache and the local key state it depends on.
 *
 * The /cache body is public key material; /hop names it by the
 * X-Keys-Hash header, sha256(body)[:16] as 32 hex. So the hash is
 * derived from the exact bytes that were POSTed, the hop channel is
 * restamped with it, and the value is cached against the private key's
 * fingerprint so a relaunch stamps /hop without re-uploading.
 *
 * Every collaborator arrives as a value or a callable: the serializer,
 * the POST, the verification round trip, the hop restamp and the
 * clock belong to the caller, so the whole lifecycle can run against
 * stand-ins with no transport.
 */
#ifndef SKYTALE_KEYS_LIFECYCLE_H
#define SKYTALE_KEYS_LIFECYCLE_H

#include "backoff_delay.h"
#include "client_product.h"
#include "keys_hash_cache.h"
#include "keys_upload_budget.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* One /cache response. http_code 0 means no HTTP status at all (a
 * transport failure). data is heap-owned or NULL; the module frees it.
 * retry_after_s is the Retry-After a 429 carried, in seconds, 0 when it
 * carried none: the cooldown a refused upload waits out. */
typedef struct {
    uint8_t *data;
    size_t len;
    long http_code;
    long retry_after_s;
} KeysReply;

typedef enum {
    KEYS_VERIFY_OK = 0,
    KEYS_VERIFY_HOP_FAILED,
    KEYS_VERIFY_DECRYPT_FAILED,
} KeysVerify;

typedef struct {
    /* The sealed /cache body, freed with free(); NULL on failure. */
    uint8_t *(*serialize)(size_t *len);
    /* 0 on a 2xx. Fills *reply either way. */
    int (*post)(void *ctx, const char *url, const uint8_t *body, size_t len,
                KeysReply *reply);
    /* Encrypt a probe request, hop it, decrypt the reply. */
    KeysVerify (*verify)(void *ctx);
    /* Re-apply the hop identity after keys_hash changed. */
    void (*restamp)(void *ctx);
    uint64_t (*now)(void *ctx);
    int (*crypto_ensure)(const char *data_dir);
    /* Nonzero when the egress pins X-Keys-Hash to exactly this hash. */
    int (*egress_pinned)(const char *keys_hash);
    /* Ask the egress to follow a hash another process on this home
     * uploaded; nonzero once it pins exactly this one. A hash neither
     * call vouches for is never stamped: the egress aborts the process
     * on a /hop header it does not pin. */
    int (*egress_adopt)(const char *keys_hash);
    /* The wait before the retry; backoff_delay_usleep in the client. */
    void (*sleep_ms)(void *ctx, int ms);
    void *ctx;
} KeysDeps;

/* Passed by value; the strings and buffers it points at are borrowed.
 * keys_hash is the KEYS_HASH_HEX_LEN + 1 byte buffer the hop identity
 * reads; last_error is the user-facing message buffer the POST may also
 * write. */
typedef struct {
    const char *data_dir;
    const char *server_url;
    const char *uuid;
    ClientProduct product;   /* whose config path and installer a 401/426 names */
    char *keys_hash;
    char *last_error;
    size_t last_error_cap;
    FILE *log;
    BackoffDelay *retry_delay;
    /* When this run may POST again (keys_upload_budget.h), owned by the
     * caller and shared by every call here. */
    KeysUploadBudget *upload_budget;
    KeysDeps deps;
} KeysLifecycle;

/* How the upload names itself on the log, and how often it tries. A POST
 * body cannot be resumed, so a failed attempt repeats the whole body. */
#define KEY_UPLOAD_LABEL "key upload"
#define KEY_UPLOAD_ATTEMPTS 2

/* sha256(body)[:16] as 32 lowercase hex plus the terminator. */
void keys_lifecycle_hash_hex(const uint8_t *body, size_t len,
                             char out[KEYS_HASH_HEX_LEN + 1]);

/* The 410 recovery path, under the home lock: adopt the hash another
 * process on this home cached since ours was stamped, else upload the eval
 * keys unless the persistent cooldown is running. On success keys_hash is set, the
 * hop channel restamped and the hash cached, then the keys are verified
 * with one probe round trip. -1 with last_error set on any failure.
 *
 * While the upload budget forbids a POST (keys_upload_budget.h) nothing is
 * sent: a run that uploaded recently verifies what it sent, and a run whose
 * upload was refused with a 429 fails with that refusal. */
int keys_lifecycle_send(KeysLifecycle k);

/* Under the home lock, local key state ready for a /hop request: drop a key minted under another
 * protocol major, load or generate the private key, and populate
 * keys_hash from the cache or, on a miss, by uploading. -1 with the
 * message in err. */
int keys_lifecycle_ensure(KeysLifecycle k, char *err, size_t err_len);

#endif /* SKYTALE_KEYS_LIFECYCLE_H */
