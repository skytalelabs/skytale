/*
 * The network egress. See http_egress.h for why this is a separate,
 * shipped module: reading and compiling this file is how you check what
 * the client sends, rather than trusting a comment about it.
 *
 * Every libcurl transfer call in the binary is in this file.
 */
#include "http_egress.h"
#include "ciphertext_seal.h"
#include "egress_header_policy.h"
#include "egress_pins.h"
#include "egress_url_policy.h"
#include "slow_transfer.h"
#include "xalloc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* The exported functions below are a C ABI with no pins parameter, so one
 * instance serves the process and every rule receives its address. The
 * storage lives inside this accessor rather than at file scope: nothing
 * else here can name it, so the whole file reaches the process pins
 * through this one call, and every other function takes the pins it
 * decides against as a parameter. */
static EgressPins *egress_pins(void) {
    static EgressPins pins = EGRESS_PINS_INIT;
    return &pins;
}

int egress_pins_keys_hash(const char *hex) {
    return egress_capture_pins_keys_hash(&egress_pins()->capture, hex);
}

int egress_adopt_keys_hash(const char *hex) {
    return egress_capture_adopt_keys_hash(&egress_pins()->capture, hex);
}

void egress_set_keys_hash_store(const char *path) {
    egress_capture_open_keys_hash(&egress_pins()->capture, path);
}

void egress_set_policy(const char *server, const char *uuid,
                       const char *version, const char *api_key, int offline) {
    const EgressPolicySpec spec = {server, uuid, version, api_key};
    EgressPolicy *p = &egress_pins()->policy;
    int pins_now = !p->pinned;
    egress_policy_init(p, &spec);
    if (pins_now) p->offline = offline;
}
const char *egress_policy_index(void) { return egress_pins()->policy.index; }

void egress_pin_index(const char *index) {
    egress_policy_pin_index(&egress_pins()->policy, index);
}

/* The URL must begin with an allowed base and its remainder must be a
 * known path with, at most, the one query that path pins. The paths, the
 * query shapes and the releases artifact are egress_url_policy.h, which
 * ships with this file: the rules are data and reading them does not
 * belong in the middle of the transfers. */
static int url_ok(const EgressPolicy *p, const char *url) {
    return egress_url_admits(p, url);
}

/* The one plaintext body goes to the one route that takes it, bounded, so
 * the kind cannot carry text anywhere else. */
static int feedback_ok(const EgressPins *pins, const EgressRequest *req) {
    /* One byte longer than the route, so a longer path cannot truncate to it. */
    char path[sizeof(EGRESS_FEEDBACK_PATH) + 1];
    egress_url_path(&pins->policy, req->url, path, sizeof(path));
    return strcmp(path, EGRESS_FEEDBACK_PATH) == 0 && req->body_len <= EGRESS_FEEDBACK_BODY_MAX;
}

/* A body is admitted on what SEALED it, never on what it looks like. */
static EgressAdmit admit_body(const EgressPins *pins, const EgressRequest *req) {
    if (!req->body) return EGRESS_ADMIT_OK;
    if (req->body_kind == EGRESS_BODY_NONE)
        return EGRESS_ADMIT_UNDECLARED_BODY;
    if (req->body_kind == EGRESS_BODY_FEEDBACK)
        return feedback_ok(pins, req) ? EGRESS_ADMIT_OK : EGRESS_ADMIT_STRAY_FEEDBACK;
    if (req->body_kind == EGRESS_BODY_SEALED) {
        /* The rule the whole design rests on: a body carrying query
         * data must be the encryptor's own unmodified output... */
        if (!seal_matches(req->body, req->body_len))
            return EGRESS_ADMIT_UNSEALED_BODY;
        /* ...and the size ciphertext always has, so nothing extra
         * rides alongside it. */
        if (seal_expected_len() && req->body_len != seal_expected_len())
            return EGRESS_ADMIT_WRONG_LENGTH;
    }
    /* PUBLIC is not an exemption: it must be the sealed key blob. */
    if (req->body_kind == EGRESS_BODY_PUBLIC &&
        !seal_matches_public(req->body, req->body_len))
        return EGRESS_ADMIT_UNSEALED_PUBLIC;
    return EGRESS_ADMIT_OK;
}

EgressAdmit egress_admit_pins(const EgressPins *pins, const EgressRequest *req) {
    if (!url_ok(&pins->policy, req->url)) return EGRESS_ADMIT_BAD_URL;
    EgressAdmit body = admit_body(pins, req);
    if (body != EGRESS_ADMIT_OK) return body;
    return egress_admit_headers(pins, req);
}

EgressAdmit egress_admit(const EgressRequest *req) {
    return egress_admit_pins(egress_pins(), req);
}

const char *egress_admit_reason(EgressAdmit a) {
    switch (a) {
    case EGRESS_ADMIT_OK:              return "ok";
    case EGRESS_ADMIT_UNDECLARED_BODY: return "body with no declared kind";
    case EGRESS_ADMIT_UNSEALED_BODY:   return "body is not the local encryptor's output";
    case EGRESS_ADMIT_UNSEALED_PUBLIC: return "PUBLIC body is not the sealed key upload";
    case EGRESS_ADMIT_WRONG_LENGTH:    return "sealed body is not the ciphertext length";
    case EGRESS_ADMIT_STRAY_FEEDBACK:  return "feedback body off its route or over its cap";
    case EGRESS_ADMIT_BAD_URL:         return "URL is not an allowed endpoint";
    case EGRESS_ADMIT_BAD_HEADER:      return "header name not on the allowlist";
    case EGRESS_ADMIT_BAD_HEADER_VALUE:return "header value fails its shape rule";
    case EGRESS_ADMIT_OVERLONG_HEADER: return "header longer than the cap";
    case EGRESS_ADMIT_STALE_SNAPSHOT_ID:
        return "X-Snapshot-Id is not the snapshot egress pinned";
    }
    return "unknown";
}

/* A refusal here means the code that built the request tried to send
 * something the policy forbids. That is never a legitimate transient, so we do not return a
 * retryable error -- we halt, loudly, before any byte leaves.
 *
 * A stale snapshot id is the exception, and 0 rather than a halt is why:
 * the pin and the header both come from the server, so a flapping
 * /snapshot could make the two disagree and kill every client that saw
 * it. Offline, every request is refused the same way, without a halt.
 * Returns 0 to send, non-zero to refuse without sending. */
static int egress_enforce(const EgressRequest *req) {
    if (egress_pins()->policy.offline) return -1;
    EgressAdmit a = egress_admit(req);
    if (a == EGRESS_ADMIT_OK) return 0;
    if (a == EGRESS_ADMIT_STALE_SNAPSHOT_ID) {
        fprintf(stderr, "skytale: egress refused (%s); not sending\n",
                egress_admit_reason(a));
        return -1;
    }
    fprintf(stderr, "skytale: egress refused (%s); aborting rather than send\n",
            egress_admit_reason(a));
    abort();
}

void curlbuf_init(CurlBuf *b) {
    b->data = (uint8_t *)xmalloc(4096);
    b->len = 0;
    b->cap = 4096;
    b->http_code = 0;
    b->oom = 0;
    b->max_len = 0;
    b->too_large = 0;
    b->retry_after_s = 0;
}

void curlbuf_free(CurlBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

/* Realloc-without-temp would orphan b->data on failure; signalling a short
 * write aborts the transfer cleanly and keeps the MCP server up. */
size_t egress_write_cb(void *ptr, size_t size, size_t nmemb, void *userp) {
    CurlBuf *b = (CurlBuf *)userp;
    size_t total = size * nmemb;
    /* The cap, not just CURLOPT_MAXFILESIZE_LARGE: that one needs a size
     * announced up front, and a chunked answer announces none. */
    if (b->max_len && b->len + total > b->max_len) {
        b->too_large = 1;
        return 0;
    }
    if (b->len + total > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 4096;
        while (nc < b->len + total) nc *= 2;
        uint8_t *nd = (uint8_t *)realloc(b->data, nc);
        if (!nd) { b->oom = 1; return 0; }
        b->data = nd;
        b->cap = nc;
    }
    memcpy(b->data + b->len, ptr, total);
    b->len += total;
    return total;
}

void egress_global_init(void) { curl_global_init(CURL_GLOBAL_DEFAULT); }
void egress_global_cleanup(void) { curl_global_cleanup(); }
const char *egress_strerror(CURLcode rc) { return curl_easy_strerror(rc); }


/* TLS verification is set explicitly: libcurl's defaults depend on
 * build-time config and can accept forged certificates. LOW_SPEED_* is the
 * only abort an uncapped transfer gets, so a healthy slow link finishes
 * instead of being killed at the same byte on every retry. */
void egress_set_common_opts(CURL *c) {
    curl_easy_setopt(c, CURLOPT_USERAGENT, EGRESS_USER_AGENT);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 5L);
    curl_easy_setopt(c, CURLOPT_TCP_NODELAY, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
    /* The schemes a transfer may use at all. libcurl's default is every
     * protocol its build carries, so without this the URL decides; file
     * is listed because the transport tests serve their fixtures on it. */
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http,https,file");
    /* TLS 1.2 floor: 1.0 and 1.1 are broken, and a server offering one is
     * a downgrade this client should not negotiate. */
    curl_easy_setopt(c, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_LIMIT, SLOW_TRANSFER_STALL_BPS);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_TIME, SLOW_TRANSFER_STALL_SECS);
}

struct curl_slist *egress_build_headers(const char *const *headers) {
    struct curl_slist *hdrs = NULL;
    if (!headers) return NULL;
    for (int i = 0; headers[i]; i++)
        hdrs = curl_slist_append(hdrs, headers[i]);
    return hdrs;
}


/* Configures one easy handle from a request. The caller owns *hdrs and
 * must free it after the transfer, not before: libcurl reads the list
 * during the transfer, not at setopt time. */
/* Bridges libcurl's write callback to an EgressRequest.write_sink,
 * fetching the HTTP status so the sink can refuse a non-200 before it
 * writes anything to disk. */
typedef struct {
    size_t (*sink)(void *ctx, const uint8_t *ptr, size_t len, long http_code);
    void *ctx;
    CURL *curl;
} SinkBridge;

static size_t egress_sink_cb(void *ptr, size_t size, size_t nmemb, void *userp) {
    SinkBridge *b = (SinkBridge *)userp;
    long code = 0;
    curl_easy_getinfo(b->curl, CURLINFO_RESPONSE_CODE, &code);
    return b->sink(b->ctx, (const uint8_t *)ptr, size * nmemb, code);
}

#define STAMP_HEADER "X-Server-Snapshot-Hash:"
#define RETRY_AFTER_HEADER "Retry-After:"

/* The value of `name` in a header line, leading spaces skipped, with its
 * length in *vlen; NULL when the line names another header. */
static const char *header_value(const char *line, size_t n, const char *name,
                                size_t *vlen) {
    size_t k = strlen(name);
    if (n <= k || strncasecmp(line, name, k) != 0) return NULL;
    while (k < n && line[k] == ' ') k++;
    *vlen = n - k;
    return line + k;
}

/* Hex only and at most 64 characters, so a hostile header cannot run past
 * the field or smuggle anything into it. */
static void record_stamp(CurlBuf *b, const char *v, size_t vlen) {
    size_t i = 0, o = 0;
    while (i < vlen && o < 64 && isxdigit((unsigned char)v[i]))
        b->snapshot_stamp[o++] = v[i++];
    b->snapshot_stamp[o] = '\0';
}

/* Only the delta-seconds form, clamped: an HTTP-date Retry-After reads as
 * none, and the caller then uses its own cooldown. */
static void record_retry_after(CurlBuf *b, const char *v, size_t vlen) {
    long secs = 0;
    size_t i = 0;
    while (i < vlen && i < 9 && isdigit((unsigned char)v[i]))
        secs = (secs * 10) + (v[i++] - '0');
    if (i == 0) return;
    b->retry_after_s = secs > EGRESS_RETRY_AFTER_MAX ? EGRESS_RETRY_AFTER_MAX : secs;
}

/* A percent is at most three digits and an epoch second is ten, so a run
 * longer than this is not one of these values. */
#define USAGE_NUMBER_DIGITS 11
#define USAGE_NUMBER_RADIX 10

/* The whole number a header value starts with, or -1 when it starts with
 * no digit or runs longer than USAGE_NUMBER_DIGITS. */
static long header_number(const char *v, size_t vlen) {
    long val = 0;
    size_t i = 0;
    while (i < vlen && i <= USAGE_NUMBER_DIGITS && isdigit((unsigned char)v[i]))
        val = (val * USAGE_NUMBER_RADIX) + (v[i++] - '0');
    return i > 0 && i <= USAGE_NUMBER_DIGITS ? val : -1;
}

/* The four allowance headers, each paired with the field it fills
 * (usage_headers.h). The server divides the limit out before it answers,
 * so a percent and a reset instant are all there is to read -- no request
 * count reaches this client. */
static void record_usage(CurlBuf *b, const char *line, size_t n) {
    static const char *const NAMES[] = {
        "X-Skytale-Session-Used-Pct:", "X-Skytale-Session-Resets-At:",
        "X-Skytale-Weekly-Used-Pct:", "X-Skytale-Weekly-Resets-At:"};
    long *const fields[] = {&b->usage.session_pct, &b->usage.session_resets_at,
                            &b->usage.weekly_pct, &b->usage.weekly_resets_at};
    for (size_t i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++) {
        size_t vlen = 0;
        const char *v = header_value(line, n, NAMES[i], &vlen);
        long val = v ? header_number(v, vlen) : -1;
        if (val < 0) continue;
        *fields[i] = val;
        b->usage.seen = 1;
        return;
    }
}

size_t egress_header_cb(char *line, size_t size, size_t nmemb, void *userp) {
    CurlBuf *b = (CurlBuf *)userp;
    size_t n = size * nmemb, vlen = 0;
    record_usage(b, line, n);
    const char *v = header_value(line, n, STAMP_HEADER, &vlen);
    if (v) {
        record_stamp(b, v, vlen);
        return n;
    }
    v = header_value(line, n, RETRY_AFTER_HEADER, &vlen);
    if (v) record_retry_after(b, v, vlen);
    return n;
}

long egress_stamped_status(const CurlBuf *b, long http_code) {
    if (http_code == 200 && b->snapshot_expect[0] && b->snapshot_stamp[0] &&
        strcmp(b->snapshot_expect, b->snapshot_stamp) != 0)
        return 409;
    return http_code;
}

static void egress_settle(CURL *c, CurlBuf *b) {
    long code = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
    b->http_code = egress_stamped_status(b, code);
}

static void egress_apply(CURL *c, const EgressRequest *req, CurlBuf *resp,
                         struct curl_slist *hdrs) {
    curl_easy_setopt(c, CURLOPT_URL, req->url);
    if (hdrs) curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
    if (req->body) {
        curl_easy_setopt(c, CURLOPT_POSTFIELDS, req->body);
        curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)req->body_len);
    }
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, egress_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, resp);
    /* Only a streamed transfer is uncapped: it buffers nothing, and the
     * warmup download it carries is tens of megabytes. */
    resp->max_len = req->write_sink ? 0 : egress_endpoint_cap(req->url);
    resp->too_large = 0;
    curl_easy_setopt(c, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)resp->max_len);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, egress_header_cb);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, resp);
    (void)snprintf(resp->snapshot_expect, sizeof(resp->snapshot_expect), "%s",
                   req->snapshot_expect ? req->snapshot_expect : "");
    resp->snapshot_stamp[0] = '\0';
    /* Per transfer, like the stamp above: a reposted slot must not report
     * the allowance its previous attempt came back with. */
    resp->usage = (UsageHeaders){0};
    /* Set even at 0 ("uncapped"): leaving it unset would let a transport
     * apply its own default deadline and silently cap the warmup download
     * and the key upload. */
    curl_easy_setopt(c, CURLOPT_TIMEOUT, req->timeout_s);
    if (req->progress_cb) {
        curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, req->progress_cb);
        curl_easy_setopt(c, CURLOPT_XFERINFODATA, req->progress_data);
    }
    egress_set_common_opts(c);
    /* A deadline longer than the stall window would never be reached, since
     * a reply that is still being computed moves no bytes; the window
     * travels with the deadline. */
    if (req->timeout_s > SLOW_TRANSFER_STALL_SECS)
        curl_easy_setopt(c, CURLOPT_LOW_SPEED_TIME, req->timeout_s);
}

static CURL *egress_easy_new(const EgressRequest *req, CurlBuf *resp,
                             struct curl_slist **hdrs) {
    CURL *c = curl_easy_init();
    if (!c) return NULL;
    *hdrs = egress_build_headers(req->headers);
    egress_apply(c, req, resp, *hdrs);
    return c;
}

struct EgressConn { CURL *easy; };

EgressConn *egress_conn_new(void) {
    EgressConn *conn = (EgressConn *)xmalloc(sizeof(EgressConn));
    conn->easy = curl_easy_init();
    if (!conn->easy) { free(conn); return NULL; }
    return conn;
}

void egress_conn_free(EgressConn *conn) {
    if (!conn) return;
    if (conn->easy) curl_easy_cleanup(conn->easy);
    free(conn);
}

/* Same request shape as egress_perform, on a handle that survives the
 * call so libcurl reuses the connection. */
CURLcode egress_conn_perform(EgressConn *conn, const EgressRequest *req,
                             CurlBuf *resp) {
    if (!conn || !conn->easy) return CURLE_FAILED_INIT;
    curlbuf_init(resp);
    if (egress_enforce(req) != 0) return CURLE_SEND_ERROR;

    struct curl_slist *hdrs = egress_build_headers(req->headers);
    curl_easy_reset(conn->easy);
    egress_apply(conn->easy, req, resp, hdrs);

    CURLcode res = curl_easy_perform(conn->easy);
    if (res == CURLE_OK) egress_settle(conn->easy, resp);

    /* Freed only after the transfer: libcurl reads the list during the
     * transfer, not at setopt time. */
    if (hdrs) curl_slist_free_all(hdrs);
    return res;
}

CURLcode egress_perform(const EgressRequest *req, CurlBuf *resp) {
    curlbuf_init(resp);
    if (egress_enforce(req) != 0) return CURLE_SEND_ERROR;
    struct curl_slist *hdrs = NULL;
    CURL *c = egress_easy_new(req, resp, &hdrs);
    if (!c) { curlbuf_free(resp); return CURLE_FAILED_INIT; }

    /* Streaming sink (warmup download): bytes go to the caller's sink as
     * they arrive rather than into resp. The bridge carries the handle so
     * the sink can read the HTTP status mid-stream. */
    SinkBridge bridge;
    if (req->write_sink) {
        bridge.sink = req->write_sink;
        bridge.ctx = req->write_ctx;
        bridge.curl = c;
        curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, egress_sink_cb);
        curl_easy_setopt(c, CURLOPT_WRITEDATA, &bridge);
    }

    CURLcode res = curl_easy_perform(c);
    if (res == CURLE_OK) egress_settle(c, resp);

    if (hdrs) curl_slist_free_all(hdrs);
    curl_easy_cleanup(c);
    if (res == CURLE_OK) {
        EgressCapture *cap = &egress_pins()->capture;
        egress_capture_from_response(cap, req->url, resp);
        egress_capture_from_upload(cap, req->url, req, resp);
    }
    return res;
}


/* ---- Concurrent pump (EgressMulti) --------------------------------
 *
 * The caller decides which requests to run and in what order but must
 * hold no socket. So egress owns the multi handle and every easy handle,
 * and the caller refers to transfers by integer slot. That keeps every
 * libcurl call in this file, so no other object needs a network symbol. */
struct EgressMulti {
    CURLM *multi;
    int cap;
    CURL **easy;                 /* per slot, NULL when idle */
    struct curl_slist **hdrs;    /* per slot */
    CurlBuf **resp;              /* caller-owned buffers, per slot */
};

EgressMulti *egress_multi_open(int max_slots) {
    if (max_slots <= 0) return NULL;
    EgressMulti *m = (EgressMulti *)xcalloc(1, sizeof(*m));
    m->multi = curl_multi_init();
    if (!m->multi) { free(m); return NULL; }
    m->cap = max_slots;
    m->easy = (CURL **)xcalloc((size_t)max_slots, sizeof(CURL *));
    m->hdrs = (struct curl_slist **)xcalloc((size_t)max_slots, sizeof(struct curl_slist *));
    m->resp = (CurlBuf **)xcalloc((size_t)max_slots, sizeof(CurlBuf *));
    return m;
}

static void egress_multi_drop(EgressMulti *m, int slot) {
    if (!m->easy[slot]) return;
    curl_multi_remove_handle(m->multi, m->easy[slot]);
    curl_easy_cleanup(m->easy[slot]);
    m->easy[slot] = NULL;
    if (m->hdrs[slot]) { curl_slist_free_all(m->hdrs[slot]); m->hdrs[slot] = NULL; }
    m->resp[slot] = NULL;
}

void egress_multi_close(EgressMulti *m) {
    if (!m) return;
    for (int i = 0; i < m->cap; i++) egress_multi_drop(m, i);
    curl_multi_cleanup(m->multi);
    free(m->easy);
    free(m->hdrs);
    free(m->resp);
    free(m);
}

/* Drives every transfer in the multi. Called from add as well as next so a
 * transfer is on the wire before the caller encrypts the next one. */
static int egress_multi_pump(EgressMulti *m) {
    int running = 0;
    curl_multi_perform(m->multi, &running);
    return running;
}

/* Drops every transfer still in flight and keeps the multi, so its pooled
 * connections serve the next request batch instead of a fresh handshake each. */
void egress_multi_abandon(EgressMulti *m) {
    if (!m) return;
    for (int i = 0; i < m->cap; i++) egress_multi_drop(m, i);
}

int egress_multi_add(EgressMulti *m, int slot, const EgressRequest *req,
                     CurlBuf *resp) {
    if (!m || slot < 0 || slot >= m->cap || m->easy[slot]) return -1;
    if (egress_enforce(req) != 0) return -1;
    curlbuf_init(resp);
    struct curl_slist *hdrs = NULL;
    CURL *c = egress_easy_new(req, resp, &hdrs);
    if (!c) { curlbuf_free(resp); return -1; }
    m->easy[slot] = c;
    m->hdrs[slot] = hdrs;
    m->resp[slot] = resp;
    curl_multi_add_handle(m->multi, c);
    egress_multi_pump(m);
    return 0;
}

int egress_multi_inflight(EgressMulti *m) {
    if (!m) return 0;
    int n = 0;
    for (int i = 0; i < m->cap; i++) if (m->easy[i]) n++;
    return n;
}

int egress_multi_next(EgressMulti *m, int *slot, long wait_ms) {
    if (!m) return 0;
    int running = egress_multi_pump(m);

    CURLMsg *msg;
    int left;
    while ((msg = curl_multi_info_read(m->multi, &left)) != NULL) {
        if (msg->msg != CURLMSG_DONE) continue;
        for (int i = 0; i < m->cap; i++) {
            if (m->easy[i] != msg->easy_handle) continue;
            if (msg->data.result == CURLE_OK) egress_settle(m->easy[i], m->resp[i]);
            egress_multi_drop(m, i);
            *slot = i;
            return 1;
        }
    }
    if (running > 0 && wait_ms > 0) {
        int numfds = 0;
        curl_multi_wait(m->multi, NULL, 0, (int)wait_ms, &numfds);
    }
    return 0;
}
