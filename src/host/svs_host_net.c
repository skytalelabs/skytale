/* See svs_host.h. The host's globals, transport and the callables that bind
 * the modules together; nothing here decides what to search. */
#include "svs_host_net.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ciphertext_seal.h"
#include "client_product.h"
#include "crypto_pack.h"
#include "egress_pins.h"
#include "encryption.h"
#include "hop_probe.h"
#include "http_egress.h"
#include "install_uuid.h"
#include "key_serialization.h"
#include "server_error.h"
#include "slow_transfer.h"
#include "feedback_tool.h"
#include "usage_tool.h"

#define PRODUCT CLIENT_PRODUCT_SVS

const char *svs_host_version(void) {
    return SKYTALE_VERSION;
}

long svs_host_now_ms(void *ctx) {
    (void)ctx;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* --------------------------------------------------------------- http */

static void post_headers(HdrSet *hdrs, const char *api_key) {
    hdr_reset(hdrs);
    hdr_addf(hdrs, "Content-Type: application/msgpack");
    hop_auth_headers(hdrs, api_key);
    hdr_addf(hdrs, "X-Client-Version: %s", SKYTALE_VERSION);
}

static int upload_xferinfo_cb(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                              curl_off_t ultotal, curl_off_t ulnow) {
    (void)dltotal; (void)dlnow;
    slow_transfer_tick((SlowTransfer *)clientp, (long long)ulnow, (long long)ultotal);
    return 0;
}

/* The /cache key upload: public key material, large enough that it
 * narrates itself and runs uncapped (a cap would abort it mid-POST). */
static int keys_post(void *ctx, const char *url, const uint8_t *body, size_t len,
                     KeysReply *reply) {
    SvsHost *h = ctx;
    HdrSet hdrs;
    post_headers(&hdrs, h->identity.api_key);
    SlowTransfer prog;
    slow_transfer_init(&prog, KEY_UPLOAD_LABEL, 0, SLOW_TRANSFER_REPORT_STEP, h->err);
    EgressRequest req = {0};
    req.url = url;
    req.headers = hdrs.ptr;
    req.body = body;
    req.body_len = len;
    req.body_kind = EGRESS_BODY_PUBLIC;
    req.timeout_s = 0;
    int large = len > (size_t)SLOW_TRANSFER_MIN_BYTES;
    if (large) {
        req.progress_cb = upload_xferinfo_cb;
        req.progress_data = &prog;
    }
    CurlBuf resp;
    CURLcode res = h->perform(&req, &resp);
    if (res == CURLE_OK && large)
        slow_transfer_finish(&prog, (long long)len);
    else if (res != CURLE_OK)
        (void)snprintf(h->last_error, sizeof(h->last_error), "%s", egress_strerror(res));
    reply->data = resp.data;
    reply->len = resp.len;
    reply->http_code = resp.http_code;
    reply->retry_after_s = resp.retry_after_s;
    if (resp.oom) {
        (void)snprintf(h->last_error, sizeof(h->last_error), "Out of memory buffering response");
        return -1;
    }
    return res == CURLE_OK && resp.http_code >= 200 && resp.http_code < 300 ? 0 : -1;
}

static int get_authed(void *ctx, const char *url, CurlBuf *resp, long timeout) {
    SvsHost *h = ctx;
    HdrSet hdrs;
    hdr_reset(&hdrs);
    hop_auth_headers(&hdrs, h->identity.api_key);
    EgressRequest req = {0};
    req.url = url;
    req.headers = hdrs.ptr;
    req.timeout_s = timeout;
    CURLcode res = h->perform(&req, resp);
    if (resp->oom)
        (void)snprintf(h->last_error, sizeof(h->last_error), "Out of memory buffering response");
    /* The body is kept on a failure too, and the caller frees it either
     * way: a spent allowance is a 429 whose body is the only place the
     * plan's refusal is written (usage_notice.h). */
    if (resp->oom || res != CURLE_OK || resp->http_code < 200 || resp->http_code >= 300)
        return -1;
    return 0;
}

/* -------------------------------------------------- snapshot ledger */

/* No credential rides this GET, and that is the point: the record is on
 * the public site, fetchable by anyone checking the same claim, and the
 * key that makes it evidence is compiled in rather than fetched. */
#define LEDGER_FETCH_TIMEOUT_S 5
#define HTTP_OK_FIRST 200
#define HTTP_OK_END 300

static int ledger_fetch(void *ctx, const char *url, uint8_t **body, size_t *len) {
    SvsHost *h = ctx;
    EgressRequest req = {0};
    req.url = url;
    req.timeout_s = LEDGER_FETCH_TIMEOUT_S;
    CurlBuf resp;
    CURLcode res = h->perform(&req, &resp);
    if (res != CURLE_OK || resp.http_code < HTTP_OK_FIRST || resp.http_code >= HTTP_OK_END || !resp.data) {
        curlbuf_free(&resp);
        return -1;
    }
    *body = resp.data;
    *len = resp.len;
    return 0;
}

SnapshotLedgerVerdict svs_host_check_ledger(SvsHost *h) {
    char id[SNAPSHOT_ID_CAP], hash[SNAPSHOT_HASH_LEN + 1];
    if (h->offline || !snapshot_state_id_copy(&h->snapshot, id, sizeof(id)) ||
        !snapshot_state_hash_copy(&h->snapshot, hash))
        return SNAPSHOT_LEDGER_UNCHECKED;
    const SnapshotLedgerDeps deps = {ledger_fetch, h, h->snapshot_pubkey};
    return snapshot_ledger_check(&deps, id, hash);
}

/* The allowance read: the shared route url over this host's transport. */
static int usage_fetch(void *ctx, CurlBuf *resp) {
    SvsHost *h = ctx;
    char url[600];
    usage_tool_route_url(url, sizeof(url), h->identity.server_url);
    return get_authed(h, url, resp, 10);
}

#define FEEDBACK_URL_CAP 600
#define FEEDBACK_TIMEOUT_S 10
#define HTTP_STATUS_CLASS 100

/* The one plaintext body this host sends, declared as such so egress holds
 * it to the feedback route and its cap. */
static int feedback_post(void *ctx, const uint8_t *body, size_t len, CurlBuf *resp) {
    SvsHost *h = ctx;
    char url[FEEDBACK_URL_CAP];
    feedback_tool_route_url(url, sizeof(url), h->identity.server_url);
    HdrSet hdrs;
    hdr_reset(&hdrs);
    hdr_addf(&hdrs, "Content-Type: application/json");
    hop_auth_headers(&hdrs, h->identity.api_key);
    EgressRequest req = {0};
    req.url = url;
    req.headers = hdrs.ptr;
    req.body = body;
    req.body_len = len;
    req.body_kind = EGRESS_BODY_FEEDBACK;
    req.timeout_s = FEEDBACK_TIMEOUT_S;
    CURLcode res = h->perform(&req, resp);
    if (res != CURLE_OK)
        (void)snprintf(h->last_error, sizeof(h->last_error), "%s", egress_strerror(res));
    return res == CURLE_OK && resp->http_code / HTTP_STATUS_CLASS == 2 ? 0 : -1;
}

int svs_host_tool_claims(JsonStr name) {
    return usage_tool_claims(name) || feedback_tool_claims(name);
}

void svs_host_tool(void *ctx, JsonRpcReq *req, Strbuf *out) {
    SvsHost *h = ctx;
    if (feedback_tool_claims(req->param_name)) handle_feedback_tool(req, out, &h->feedback);
    else handle_usage_tool(req, out, &h->usage);
}

/* /up answers "can we reach the server, and does it take this key?". The
 * probe is authed, so a refused key used to read as an unreachable server
 * -- health's only honest answer was wrong about which half failed. */
ServerProbe svs_host_probe_up(void *ctx) {
    SvsHost *h = ctx;
    char url[600];
    (void)snprintf(url, sizeof(url), "%s/up", h->identity.server_url);
    CurlBuf resp;
    int rc = get_authed(h, url, &resp, 5);
    long code = resp.http_code;
    int answered = rc == 0 && resp.data != NULL;
    free(resp.data);
    return server_probe_verdict(answered, code);
}

/* --------------------------------------------------------------- keys */

const int64_t *svs_host_check_selector(const SvsHost *h, int for_keys) {
    return for_keys ? h->link.keys_check_sel : h->link.hop_check_sel;
}

static int hop_fetch_bytes(void *ctx, const uint8_t *ct, size_t ct_len, uint8_t **out,
                           size_t *out_len) {
    return hop_transport_fetch((HopTransport *)ctx, ct, ct_len, out, out_len);
}

/* The verification hop with no zero-count judgement (hop_probe with a floor
 * of 0). Without a selector (no warmup yet) there is nothing to
 * ask, which reads as OK as an unsealed selector does there. */
static KeysVerify verify_keys(void *ctx) {
    SvsHost *h = ctx;
    const int64_t *sel = svs_host_check_selector(h, 1);
    if (!sel) return KEYS_VERIFY_OK;
    HopRoundtrip r = hop_probe(sel, 0, hop_fetch_bytes, &h->hop);
    if (r.stage == HOP_ROUNDTRIP_NETWORK) return KEYS_VERIFY_HOP_FAILED;
    return r.stage == HOP_ROUNDTRIP_DECRYPT ? KEYS_VERIFY_DECRYPT_FAILED : KEYS_VERIFY_OK;
}

static void restamp_hop(void *ctx) {
    hop_transport_restamp(&((SvsHost *)ctx)->hop);
}

static uint64_t wall_clock(void *ctx) {
    (void)ctx;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec;
}

KeysLifecycle svs_host_keys(SvsHost *h) {
    KeysLifecycle k = {
        .data_dir = h->identity.data_dir, .server_url = h->identity.server_url,
        .uuid = h->identity.uuid, .product = PRODUCT, .keys_hash = h->identity.keys_hash,
        .last_error = h->last_error, .last_error_cap = sizeof(h->last_error),
        .log = h->err, .retry_delay = &h->backoff,
        .upload_budget = &h->identity.key_upload,
        .deps = {.serialize = skytale_serialize_eval_keys, .post = keys_post,
                 .verify = verify_keys, .restamp = restamp_hop, .now = wall_clock,
                 .crypto_ensure = skytale_crypto_ensure,
                 .egress_pinned = egress_pins_keys_hash,
                 .egress_adopt = egress_adopt_keys_hash,
                 .sleep_ms = backoff_delay_usleep, .ctx = h},
    };
    return k;
}

/* ------------------------------------------------------------- warmup */

/* A whole local file, or NULL: unreadable, or not under `max` bytes (errno
 * EFBIG), the most the frame that carries it may hold. */
static uint8_t *read_file(const char *path, size_t *len, uint32_t max) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    uint8_t *buf = NULL;
    long size = fseek(f, 0, SEEK_END) == 0 ? ftell(f) : -1;
    rewind(f);
    if (size >= 0 && (unsigned long)size >= max) {
        errno = EFBIG;
    } else if (size >= 0 && (buf = malloc((size_t)size + 1)) &&
               fread(buf, 1, (size_t)size, f) == (size_t)size) {
        *len = (size_t)size;
    } else {
        free(buf);
        buf = NULL;
    }
    (void)fclose(f);
    return buf;
}

/* WarmupFetch.load_encrypted: read the encrypted file here and let the
 * planner decrypt and load it. `load_ctx` is the PlannerLink. */
static int load_through_planner(void *load_ctx, const char *path, const uint8_t *key,
                                size_t key_len) {
    size_t len = 0;
    uint8_t *blob = key_len == PLANNER_KEY_LEN ? read_file(path, &len, PLANNER_FRAME_MAX) : NULL;
    int rc = blob && len > 0 ? planner_link_load_warmup((PlannerLink *)load_ctx, key, blob,
                                                       (uint32_t)len) : -1;
    free(blob);
    return rc;
}

WarmupLoad svs_host_loader(SvsHost *h) {
    WarmupLoad wl;
    warmup_load_init(&wl, &h->warmup, &h->timing);
    return wl;
}

WarmupLoadStatus svs_host_load_index(SvsHost *h) {
    egress_global_init();
    WarmupLoad loader = svs_host_loader(h);
    return warmup_load_from_server(&loader);
}

int svs_host_require_index(SvsHost *h) {
    if (h->warmup.loaded) return 0;
    /* Before the load attempt: --offline refuses every request at the
     * egress, so the attempt could only fail into the repair remedy. */
    if (h->offline) {
        (void)snprintf(h->index_error, sizeof(h->index_error), "%s", SVS_OFFLINE_INDEX_TEXT);
        return -1;
    }
    /* The full load, not warmup_load_refresh: a startup that could not
     * reach /snapshot has no snapshot to acquire a warmup under. A key the
     * server already refused is not retried at all: the credential is read
     * once at startup, so a second handshake can only be refused again,
     * and every refusal counts against the server's failed-auth limiter. */
    if (!h->warmup.key_refused && svs_host_load_index(h) == WARMUP_LOAD_OK) return 0;
    WarmupLoad loader = svs_host_loader(h);
    warmup_load_unavailable_text(&loader, h->index_error, sizeof(h->index_error));
    return -1;
}


static int reload_after_restart(void *ctx) {
    SvsHost *h = ctx;
    h->warmup.loaded = 0;
    return svs_host_load_index(h) == WARMUP_LOAD_OK ? 0 : -1;
}

/* ------------------------------------------------------------- ladder */

static int ladder_post(void *ctx, int slot, const uint8_t *body, size_t len, CurlBuf *resp) {
    SvsHost *h = ctx;
    hop_transport_open(&h->hop);
    hop_transport_restamp(&h->hop);
    const HopChannel *ch = &h->hop.ch;
    EgressRequest req = {0};
    req.url = ch->url;
    req.headers = ch->hdrs.ptr;
    req.body = body;
    req.body_len = len;
    req.body_kind = EGRESS_BODY_SEALED;
    req.timeout_s = ch->timeout_s;
    req.snapshot_expect = ch->snapshot_hash;
    return egress_multi_add(h->multi, slot, &req, resp);
}

static int ladder_next(void *ctx, int *slot, long wait_ms) {
    return egress_multi_next(((SvsHost *)ctx)->multi, slot, wait_ms);
}

static int ladder_inflight(void *ctx) {
    return egress_multi_inflight(((SvsHost *)ctx)->multi);
}

static void ladder_abandon(void *ctx) {
    egress_multi_abandon(((SvsHost *)ctx)->multi);
}

static uint8_t *ladder_seal(void *ctx, const int64_t *sel, size_t len, size_t *out_len) {
    (void)ctx;
    return skytale_encrypt(sel, len, out_len);
}

/* The ladder holds a hop's ciphertext from its seal until the hop settles,
 * and reposts THAT buffer after a 503, so its registration has to outlive
 * every other hop sealed while it waited. Ending the registration here --
 * the one place a hop's ciphertext dies -- is what frees the slot for the
 * next hop instead of leaving the registry to evict a live body. */
static void ladder_free_sealed(void *ctx, uint8_t *ct) {
    (void)ctx;
    seal_release(ct);
    skytale_free_bytes(ct);
}

static int ladder_open(void *ctx, const uint8_t *ct, size_t len, int64_t *vec) {
    (void)ctx;
    return skytale_decrypt(ct, len, vec, VEC_LEN);
}

static int ladder_ensure_keys(void *ctx, char *err, size_t cap) {
    return keys_lifecycle_ensure(svs_host_keys(ctx), err, cap);
}

static int ladder_resend_keys(void *ctx, char *err, size_t cap) {
    SvsHost *h = ctx;
    /* Cleared first, so what reaches the ladder is this upload's own line
     * and never one an earlier failure left in the buffer. */
    h->last_error[0] = '\0';
    int rc = keys_lifecycle_send(svs_host_keys(h));
    /* The lifecycle writes its reason into the host's buffer; the ladder
     * reports a per-hop line, so hand it over rather than let the hop's
     * own status speak for the upload. */
    if (rc != 0) (void)snprintf(err, cap, "%s", h->last_error);
    return rc;
}

static void ladder_backoff(void *ctx, int attempt) {
    backoff_delay_sleep(&((SvsHost *)ctx)->backoff, attempt);
}

static void ladder_describe(void *ctx, const HopReply *reply, char *out, size_t cap) {
    (void)ctx;
    server_error_message(reply->body, reply->len, reply->http_code, reply->fallback, PRODUCT,
                         (ErrorSink){out, cap});
}

static HopLadderDeps ladder_deps(SvsHost *h) {
    return (HopLadderDeps){
        .post = ladder_post, .next = ladder_next, .inflight = ladder_inflight,
        .abandon = ladder_abandon, .seal = ladder_seal, .free_sealed = ladder_free_sealed,
        .open = ladder_open, .ensure_keys = ladder_ensure_keys,
        .resend_keys = ladder_resend_keys, .backoff = ladder_backoff,
        .sleep_ms = backoff_delay_usleep, .now_ms = svs_host_now_ms,
        .describe = ladder_describe, .ctx = h};
}

/* --------------------------------------------------------------- init */

/* The egress policy pins the one server this client may send to, once; the
 * hop transport and the warmup pipeline read the identity and the snapshot
 * they are handed here, never a global of their own. */
int svs_host_init(SvsHost *h, const EgressPolicyEnv *policy) {
    h->snapshot = (SnapshotState)SNAPSHOT_STATE_INIT;
    h->hop = (HopTransport)HOP_TRANSPORT_INIT;
    h->policy = *policy;
    /* The API key is the one credential this client sends. */
    egress_set_policy(h->identity.server_url, h->identity.uuid, SKYTALE_VERSION,
                      h->identity.api_key, h->offline);
    egress_pin_index(client_product_index(PRODUCT));
    h->hop.identity = &h->identity;
    h->hop.snapshot = &h->snapshot;
    h->hop.version = SKYTALE_VERSION;
    h->hop.product = PRODUCT;
    h->hop.last_error = h->last_error;
    h->hop.last_error_cap = sizeof(h->last_error);
    h->hop.perform = egress_conn_perform;
    h->hop.retry_delay = &h->backoff;
    h->hop.sleep_ms = backoff_delay_usleep;
    if (!h->perform) h->perform = egress_perform;
    if (!h->entropy) h->entropy = install_uuid_urandom;
    hop_channel_set_timeout(&h->hop.ch, policy->hop_timeout_s);
    char kh_path[700];
    (void)snprintf(kh_path, sizeof(kh_path), "%s/egress_keys_hash", h->identity.data_dir);
    egress_set_keys_hash_store(kh_path);
    backoff_delay_init(&h->backoff, policy->jitter_seed);
    timing_clock_init(&h->timing, policy->timing_enabled);
    h->timing.log = h->err;
    h->warmup = (WarmupFetch){
        .server_url = h->identity.server_url, .api_key = h->identity.api_key,
        .data_dir = h->identity.data_dir, .client_release = SKYTALE_VERSION, .product = PRODUCT,
        .compat_too_new = client_install_command(PRODUCT),
        .err = h->err, .snapshot = &h->snapshot, .last_error = h->last_error,
        .last_error_len = sizeof(h->last_error),
        .snapshot_retry = {SNAPSHOT_HANDSHAKE_ATTEMPTS, &h->backoff, backoff_delay_usleep, NULL},
        .get_authed = get_authed, .get_ctx = h,
        .perform = h->perform, .load_encrypted = load_through_planner,
        .load_ctx = &h->link};
    h->usage = (UsageToolDeps){.fetch = usage_fetch, .ctx = h, .out = h->out, .err = h->err,
                               .last_error = h->last_error};
    h->feedback = (FeedbackToolDeps){.post = feedback_post, .ctx = h,
                                     .client_version = SKYTALE_VERSION, .last_error = h->last_error};
    (void)snprintf(h->host_tools, sizeof(h->host_tools), "%s%s", usage_tool_list_entries(),
                   feedback_tool_list_entries());
    h->multi = egress_multi_open(HOP_LADDER_SLOTS);
    HopLadderDeps deps = ladder_deps(h);
    h->ladder = hop_ladder_new(&deps);
    if (!h->multi || !h->ladder) return -1;
    planner_caller_init(&h->caller, &h->link, h->ladder);
    return 0;
}

int svs_host_start_planner(SvsHost *h, const char *path) {
    PlannerInit init = {
        .proto = PLANNER_PROTO_VERSION,
        .trace_states = (uint8_t)h->policy.trace_states,
        .update_pending = (uint8_t)auto_update_pending(&h->auto_update)};
    if (h->entropy(init.mint_key, PLANNER_KEY_LEN) != 0) return -1;
    int rc = planner_link_start(&h->link, path, &init, h->entropy);
    h->link.reload = reload_after_restart;
    h->link.reload_ctx = h;
    return rc;
}

void svs_host_planner_path(const char *exe_dir, char *out, size_t out_len) {
    char lib[1100];
    (void)snprintf(out, out_len, "%s/%s", exe_dir, SVS_PLANNER_NAME);
    if (access(out, X_OK) == 0) return;
    (void)snprintf(lib, sizeof(lib), "%s/lib/%s", exe_dir, SVS_PLANNER_NAME);
    if (access(lib, X_OK) == 0) (void)snprintf(out, out_len, "%s", lib);
}
