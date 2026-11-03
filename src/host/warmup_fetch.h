/* Warmup acquisition: the /snapshot handshake (which carries the AES key),
 * the resumable /warmup download and the decrypt-retry ladder above them.
 *
 * WHY IT IS A VALUE: every input (server url, api key, data dir, error
 * sink) arrives in a WarmupFetch and every piece of state it advances
 * (the "index is loaded" flag, the compat verdict) lives inside that value,
 * so its decisions -- which header a resumed GET carries, when a partial is
 * thrown away, how many times a decrypt failure re-downloads -- can be
 * driven with a fake transport and a fake loader.
 *
 * No libcurl transfer happens here: the two GETs arrive as callables
 * (get_authed for the small authed bodies, perform for the streamed
 * download), which is also why the egress seam in http_egress.c stays the
 * one place a byte reaches the wire.
 */
#ifndef SKYTALE_WARMUP_FETCH_H
#define SKYTALE_WARMUP_FETCH_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "client_product.h"
#include "hop_channel.h"
#include "http_egress.h"
#include "server_probe.h"
#include "slow_transfer.h"
#include "snapshot_handshake.h"
#include "snapshot_state.h"
#include "usage_notice.h"
#include "version_compat_check.h"
#include "warmup_part.h"

/* The last /snapshot carried no key, so nothing was decrypted. Distinct
 * from every code the loader returns (-1, -2, -3). */
#define WARMUP_FETCH_NO_KEY (-4)

/* Initial load + one decrypt-fail recovery + one snapshot-rotation
 * recovery. The recovery path re-fetches /snapshot and recomputes the
 * warmup path, so without a cap it could loop. */
#define WARMUP_FETCH_LOAD_ATTEMPTS 3

typedef struct {
    /* Where the warmup comes from and where it lands. */
    const char *server_url;
    const char *api_key;
    const char *data_dir;
    /* This binary's release, for the compat verdict. A parameter because
     * SKYTALE_VERSION is a compile define set on one translation unit
     * only (version_compat_check.h says why). */
    const char *client_release;
    /* Which executable this is: it names itself and its own installer in
     * the out-of-date line, and the compat verdict quotes the same
     * installer. */
    ClientProduct product;
    /* What the compat verdict tells a client newer than its server. */
    const char *compat_too_new;
    FILE *err;                    /* progress and retry lines; NULL is silent */

    /* State this module advances, owned by the value. */
    SnapshotState *snapshot;
    VersionCompatCheck compat;    /* rewritten by every warmup_fetch_snapshot */
    /* What the two GETs below were told about the account's allowance, the
     * same value a hop loop records (usage_notice.h). It is owned here
     * rather than pointed at a search's SearchStatus because a spent
     * allowance refuses the session's FIRST request: the verdict has to
     * outlive the load that saw it, or the caller reports a broken
     * install instead of a spent window. */
    UsageNotice usage;
    volatile int loaded;          /* 1 once a blob decrypted */
    /* The last handshake was refused for the credential itself
     * (server_probe.h), the one load failure a repair cannot fix. Rewritten
     * by every warmup_fetch_snapshot, so a key accepted later stops
     * reading as refused. */
    int key_refused;
    char *last_error;             /* the transport leaves its reason here */
    size_t last_error_len;
    /* What a dropped /snapshot gets before the load gives up
     * (snapshot_handshake.h). A zero value is the single attempt. */
    SnapshotRetry snapshot_retry;

    /* Collaborators. */
    int (*get_authed)(void *ctx, const char *url, CurlBuf *resp, long timeout);
    void *get_ctx;                /* passed to get_authed */
    CURLcode (*perform)(const EgressRequest *req, CurlBuf *resp);
    int (*load_encrypted)(void *load_ctx, const char *path, const uint8_t *key,
                          size_t key_len);
    /* Where the decrypted sections land; only passed through. */
    void *load_ctx;
} WarmupFetch;

/* GET /snapshot: the one handshake. Fills the snapshot state (key
 * included) and the compat verdict from the same body. Every start makes
 * it: the key is never on disk. Returns 0 on success, -1 on any failure
 * (network, parse, malformed payload); a failure leaves both previous
 * values untouched. What the reply said about the allowance is recorded in
 * `usage` either way, the body of a refusal included, and a reply that
 * refused the key sets `key_refused` instead of retrying. */
int warmup_fetch_snapshot(WarmupFetch *w);

/* Delete unsuffixed and non-current cache files in the data dir. The per-name
 * verdict, including the ".part" rule, lives in warmup_cache.h. */
void warmup_fetch_cleanup_caches(WarmupFetch *w);

/* The headers one warmup GET carries: auth, the snapshot id, and a Range when a prior attempt left bytes on disk. */
void warmup_fetch_headers(WarmupFetch *w, const SlowTransfer *prog, HdrSet *h);

/* One transfer attempt, the WarmupFetchFn warmup_part.h drives: GET the
 * warmup into part_path resuming from resume_from. `ctx` is the
 * WarmupFetch. Aborts on a stall, not a wall clock: a fixed cap would
 * kill every attempt at the same byte on a slow line.
 * A resume_from above the warmup size the last /snapshot published starts
 * from byte zero instead: that is the offset egress would refuse, and a
 * refusal halts the process.
 * Returns 0 on a complete 2xx body. */
int warmup_fetch_attempt(void *ctx, const char *part_path,
                         long long resume_from);

/* Download the blob this snapshot names into warmup_path, resuming across
 * attempts. 0 on a verified install, -1 otherwise. */
int warmup_fetch_download(WarmupFetch *w, const char *warmup_path);

/* Load the blob at warmup_path, downloading and re-fetching /snapshot as
 * the failure calls for. Returns >= 0 (and sets `loaded`), -2/-3
 * when the published file names a protocol this binary does not speak, and
 * -1 when the attempts ran out. */
int warmup_fetch_load(WarmupFetch *w, const char *warmup_path);

/* Last line of the updater's log, for --compat. */
void warmup_fetch_print_last_update_event(const char *data_dir, FILE *out);

#endif /* SKYTALE_WARMUP_FETCH_H */
