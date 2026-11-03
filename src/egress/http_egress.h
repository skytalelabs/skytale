/*
 * Every byte this client puts on the network leaves through this module,
 * and its source ships so you can compile it yourself.
 *
 * WHY IT IS SEPARATE: "nothing but ciphertext goes out" is a claim you
 * can only check against the code that does the sending, so every libcurl
 * transfer call lives here rather than in the code that decides what to
 * send. The request is
 * a plain struct: a URL, a NULL-terminated array of "Name: value" header
 * lines, and a byte body. Print it, hash it, refuse it. Whatever your
 * copy of this file does with a request is what the binary does.
 *
 * WHAT IS NOT HERE: which requests to make. The caller decides that; it
 * hands this module fully formed requests and reads back status plus
 * bytes. The transport is the security boundary, so it is the part you
 * check.
 */
#ifndef SKYTALE_HTTP_EGRESS_H
#define SKYTALE_HTTP_EGRESS_H

#include <curl/curl.h>
#include <stddef.h>
#include <stdint.h>

#include "usage_headers.h"    /* UsageHeaders, filled from a reply below */

/* How many response bytes the client will BUFFER. The server is not
 * trusted to be well-sized: without a ceiling the write callback doubles
 * the buffer for as long as a body streams, so one answer can exhaust the
 * machine's memory. Which cap an endpoint gets is in the path table
 * beside the endpoint allowlist (egress_url_policy.h), so a path and its
 * size bound are added in one place; an endpoint whose path is not in
 * that table gets the small-body cap, which is why a new one is bounded
 * before anyone remembers to bound it.
 *
 * Each figure multiplies in size_t, the type it is stored and compared
 * in: a product computed in unsigned int and widened afterwards is the
 * classic integer-overflow shape. */
#define EGRESS_RESPONSE_CAP_SMALL   ((size_t)64 * 1024)          /* snapshot, cache, up, usage */
#define EGRESS_RESPONSE_CAP_HOP     ((size_t)4 * 1024 * 1024)    /* a ciphertext answer */
#define EGRESS_RESPONSE_CAP_VERSION ((size_t)1024)               /* a release version string */
#define EGRESS_RESPONSE_CAP_WARMUP  ((size_t)128 * 1024 * 1024)  /* the warmup blob, buffered */

/* Response buffer: grown by the write callback, owned by the caller. */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    long http_code;
    int oom;  /* set on realloc failure; the transfer aborts short */
    /* The ceiling on `len`, copied off the request by egress_apply. 0 is
     * uncapped (the streamed download). A body that would pass it aborts
     * the transfer short with too_large set, rather than being truncated
     * into a buffer the caller would read as a complete answer. */
    size_t max_len;
    int too_large;
    /* The snapshot a /hop answer must come from, copied off the request,
     * and the X-Server-Snapshot-Hash the server stamped on it. A 200 whose
     * stamp differs is reported as 409, so the caller handles it as a
     * stale snapshot. */
    char snapshot_expect[65];
    char snapshot_stamp[65];
    /* The delta-seconds of a Retry-After header, clamped to
     * EGRESS_RETRY_AFTER_MAX; 0 when the answer carried none, or carried
     * the HTTP-date form. A 429 on the key upload waits this out rather
     * than re-POSTing 10.3 MB. */
    long retry_after_s;
    /* The allowance headers this reply carried, for the caller to report
     * once the transfer settled. */
    UsageHeaders usage;
} CurlBuf;

/* The longest wait a server may ask for: a header saying more is held to
 * this, so a hostile or mistyped value cannot park a run for a day. */
#define EGRESS_RETRY_AFTER_MAX 3600L

/* What a body is, declared by the caller and CHECKED here. A SEALED body
 * must be a buffer the local encryptor produced (ciphertext_seal.h); the
 * transfer is refused otherwise, so no caller can hand this module
 * anything else and have it sent. PUBLIC is the one-time upload of public
 * key material, which carries no query data and is exempt by name so the
 * exemption is visible rather than implicit. FEEDBACK is the one plaintext
 * body: what the user chose to tell us through the `feedback` tool, sent
 * only to EGRESS_FEEDBACK_PATH and no longer than EGRESS_FEEDBACK_BODY_MAX. */
typedef enum {
    EGRESS_BODY_NONE = 0,
    EGRESS_BODY_SEALED,
    EGRESS_BODY_PUBLIC,
    EGRESS_BODY_FEEDBACK,
} EgressBodyKind;

/* The longest "Name: value" line this module will send; a longer one is
 * refused (EGRESS_ADMIT_OVERLONG_HEADER). The names it will send are an
 * allowlist (egress_header_policy.h), so a header cannot be invented as a
 * side channel for query text. */
#define EGRESS_MAX_HEADER_LEN 640

/* The User-Agent every transfer sends. Fixed and version-free on purpose:
 * libcurl's default is "curl/<version>", which fingerprints the build
 * (and so the platform and the vendored libcurl) in every server and CDN
 * access log. The server learns the client release from X-Client-Version
 * on the requests that need it. */
#define EGRESS_USER_AGENT "skytale"

/* One outbound request, complete. Nothing else reaches the wire. */
typedef struct {
    const char *url;
    /* NULL-terminated array of complete "Name: value" lines, or NULL. */
    const char *const *headers;
    /* NULL for a GET. For a POST this is the entire request body; on the
     * query path it is the OpenFHE ciphertext skytale_encrypt returned. */
    const uint8_t *body;
    size_t body_len;
    EgressBodyKind body_kind;
    long timeout_s;  /* 0 leaves the transfer uncapped */
    /* Optional progress reporting, used for multi-megabyte uploads. */
    curl_xferinfo_callback progress_cb;
    void *progress_data;
    /* Optional streaming sink. When set, response bytes are handed to it
     * as they arrive instead of buffered into a CurlBuf, and http_code is
     * passed so the sink can reject a non-200 before writing a byte to
     * disk. Returns bytes accepted; returning < len aborts the transfer.
     * The warmup download uses this to resume into a part file without
     * the caller ever holding a socket. */
    size_t (*write_sink)(void *ctx, const uint8_t *ptr, size_t len, long http_code);
    void *write_ctx;
    /* The 64-hex snapshot the local warmup was built from, or NULL. A 200
     * stamped with a different X-Server-Snapshot-Hash comes back as 409. */
    const char *snapshot_expect;
} EgressRequest;

/* Why a request would be refused before any byte is sent. Exposed so the
 * self-test in verify_egress.c can assert each rule fires. */
typedef enum {
    EGRESS_ADMIT_OK = 0,
    EGRESS_ADMIT_UNDECLARED_BODY,   /* a body with no declared kind */
    EGRESS_ADMIT_UNSEALED_BODY,     /* SEALED body the encryptor never made */
    EGRESS_ADMIT_UNSEALED_PUBLIC,   /* PUBLIC body not the sealed key blob */
    EGRESS_ADMIT_WRONG_LENGTH,      /* SEALED body not the ciphertext size */
    EGRESS_ADMIT_STRAY_FEEDBACK,    /* FEEDBACK body off its route or over its cap */
    EGRESS_ADMIT_BAD_URL,           /* URL off the endpoint allowlist */
    EGRESS_ADMIT_BAD_HEADER,        /* header name not on the allowlist */
    EGRESS_ADMIT_BAD_HEADER_VALUE,  /* header value fails its shape rule */
    EGRESS_ADMIT_OVERLONG_HEADER,
    /* X-Snapshot-Id is not the id egress pinned. Both values come from the
     * server, so this one refusal is reported to the caller instead of
     * halting the process (see egress_perform below). */
    EGRESS_ADMIT_STALE_SNAPSHOT_ID,
} EgressAdmit;

/* The values a request is admitted against, in two cohorts. The policy is
 * fixed once at init; the capture is what egress itself read
 * off a server response or computed from a body it sent. Every rule below
 * takes the address of one, so what a request is checked against is a
 * value its caller built, and a caller may build its own.
 *
 * EGRESS_BASE_MAX is the room the policy keeps for the one base a caller
 * may name; egress_base_shape_ok (egress_url_policy.h) holds it to an
 * origin, and a base that does not fit is refused rather than truncated. */
#define EGRESS_BASE_MAX 256

typedef struct {
    /* The one "scheme://host[:port]" the caller named, beside
     * the constant bases in egress_url_policy.h. COPIED: a borrowed
     * pointer is a destination its owner can rewrite after the policy was
     * pinned. "" when none was named, or when its shape was refused. */
    char server[EGRESS_BASE_MAX];
    char uuid[128];
    char version[64];
    char bearer[600];  /* "Bearer <api_key>", the only one allowed */
    char index[32];    /* exact X-Skytale-Index, or "" -> refuse */
    /* Both pins are first-caller-wins, seal_arm's rule for the same
     * reason: the call made at init is the only one honoured, so code that
     * runs afterwards gets no second chance at the destination, the uuid
     * or the index. */
    int pinned;
    int index_pinned;
    /* Pinned with the rest by the call that pins the policy: every
     * request is refused before it is built (the scanner's --offline). */
    int offline;
} EgressPolicy;

#define EGRESS_POLICY_INIT { {0}, {0}, {0}, {0}, {0}, 0, 0, 0 }

/* The echoed X-Snapshot-* and X-Keys-Hash headers are pinned to these, so
 * no caller can substitute query-derived bytes for them. Rewritten on
 * each /snapshot (drift) and each /cache upload. */
typedef struct {
    char snap_id[64];
    char keys_hash[64];        /* SHA256(/cache body)[:16] */
    char keys_hash_path[600];  /* where egress persists the above */
    /* warmup_size from the same /snapshot answer: the ceiling a Range
     * resume offset is admitted against, so the offset carries at most
     * an offset into a file the server published rather than 12 free
     * digits. 0 means none published yet -- no /snapshot answer seen, or
     * a bundle with no warmup -- and only the digit bound applies. */
    long long warmup_size;
} EgressCapture;

#define EGRESS_CAPTURE_INIT { {0}, {0}, {0}, 0 }

typedef struct {
    EgressPolicy policy;
    EgressCapture capture;
} EgressPins;

#define EGRESS_PINS_INIT { EGRESS_POLICY_INIT, EGRESS_CAPTURE_INIT }

/* The inputs one policy is fixed from, as one value: loose arguments of
 * one type are easy to transpose, and a credential is among them. */
typedef struct {
    const char *server;
    const char *uuid;
    const char *version;
    const char *api_key;
} EgressPolicySpec;

/* Filling a policy from its spec and a capture from what egress read or
 * sent is egress_pins.h; the header allowlist and value rules are
 * egress_header_policy.h. Both decide against a value the caller built.
 *
 * Decide `req` against pins the caller built. egress_admit is this
 * against the one instance the exported functions below serve. */
EgressAdmit egress_admit_pins(const EgressPins *pins, const EgressRequest *req);

/* Fix the values the client is allowed to send, `server` being the one
 * destination the caller names beside the constants in
 * egress_url_policy.h. Called once at init; a second call is IGNORED, so
 * nothing that runs afterwards can vary any of them. */
void egress_set_policy(const char *server, const char *uuid,
                       const char *version, const char *api_key, int offline);

/* Pin the X-Skytale-Index value; "" sends none. Called once at init, after
 * egress_set_policy, and "" is a pin like any other: a second call is ignored. */
void egress_pin_index(const char *index);
const char *egress_policy_index(void);


/* Where egress persists the keys-hash it computes, so a warm-start pins
 * X-Keys-Hash instead of shape-checking it. Loads any prior value now. */
void egress_set_keys_hash_store(const char *path);

/* 1 if egress pins X-Keys-Hash to exactly `hex` (captured or loaded). */
int egress_pins_keys_hash(const char *hex);

/* 1 if egress now pins X-Keys-Hash to exactly `hex` because its own store
 * names that hash: a process sharing this home uploaded the eval keys
 * mid-run, and the pin follows the store rather than the caller. */
int egress_adopt_keys_hash(const char *hex);

/* Decide whether a request may be transferred. Every perform function
 * calls this first; a non-OK result ABORTS the process (see http_egress.c),
 * because a refusal means the code that built the request tried to send
 * something the policy forbids, which is never legitimate and must not be
 * silently retried. EGRESS_ADMIT_STALE_SNAPSHOT_ID is the
 * one refusal the server can cause, so it fails the transfer instead:
 * nothing is sent and the perform returns CURLE_SEND_ERROR. */
EgressAdmit egress_admit(const EgressRequest *req);
const char *egress_admit_reason(EgressAdmit a);

/* A pump for the concurrent query path: egress owns every curl handle,
 * the caller holds only integer slot ids, so the caller
 * drives many transfers while holding no socket. Each add is
 * admit-checked and aborts on violation exactly like egress_perform. */
typedef struct EgressMulti EgressMulti;
EgressMulti *egress_multi_open(int max_slots);
void egress_multi_close(EgressMulti *m);
void egress_multi_abandon(EgressMulti *m);

/* Start `req` on `slot`. resp is caller-owned and filled on completion.
 * Returns 0, or -1 if the slot is out of range, already in flight, or the
 * request names a snapshot other than the pinned one (and is refused). The
 * request's body must outlive the transfer (egress does not copy it). */
int egress_multi_add(EgressMulti *m, int slot, const EgressRequest *req,
                     CurlBuf *resp);

/* Advance transfers and, if one finished, set *slot to it and return 1
 * (its resp now holds http_code + body). Returns 0 if none completed
 * within roughly wait_ms, and reports 0 in flight via egress_multi_inflight.
 * A completed slot is freed and may be reused with egress_multi_add. */
int egress_multi_next(EgressMulti *m, int *slot, long wait_ms);
int egress_multi_inflight(EgressMulti *m);

void curlbuf_init(CurlBuf *b);
void curlbuf_free(CurlBuf *b);

/* The response buffer, TLS options and header list the transfers below
 * are built from, exported with the rest of this interface. Every transfer
 * that uses them is in http_egress.c. */
size_t egress_write_cb(void *ptr, size_t size, size_t nmemb, void *userp);
void egress_set_common_opts(CURL *c);
struct curl_slist *egress_build_headers(const char *const *headers);

/* libcurl lifecycle, here so no other object needs a libcurl symbol. */
/* One header line as libcurl hands it over: records X-Server-Snapshot-Hash,
 * Retry-After and the four X-Skytale allowance headers into the CurlBuf at
 * userp, ignores every other line. */
size_t egress_header_cb(char *line, size_t size, size_t nmemb, void *userp);

/* The status a finished transfer reports: http_code as received, except a
 * 200 whose stamp names another snapshot than the one expected, which
 * becomes 409. An unstamped answer passes. */
long egress_stamped_status(const CurlBuf *b, long http_code);

void egress_global_init(void);
void egress_global_cleanup(void);
const char *egress_strerror(CURLcode rc);

/* Perform one request to completion. Fills resp (including http_code) and
 * returns the CURLcode. */
CURLcode egress_perform(const EgressRequest *req, CurlBuf *resp);

/* A kept-alive connection for the repeated-request path: a fresh handle
 * per request would pay a TLS handshake every time. Opaque to callers. */
typedef struct EgressConn EgressConn;
EgressConn *egress_conn_new(void);
void egress_conn_free(EgressConn *conn);
CURLcode egress_conn_perform(EgressConn *conn, const EgressRequest *req,
                             CurlBuf *resp);


#endif /* SKYTALE_HTTP_EGRESS_H */
