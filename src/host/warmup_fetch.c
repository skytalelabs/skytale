#include "warmup_fetch.h"

#include "warmup_cache.h"
#include "secret_wipe.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The part file plus the transfer's status, which decides on the first
 * write whether this body continues the partial or replaces it. The
 * status arrives as an argument from the egress write-sink, so this holds
 * no CURL handle -- the warmup download reaches the network only through
 * the injected perform. */
typedef struct {
    WarmupPartSink sink;
    const SlowTransfer *prog;
    UsageNotice *usage;        /* where a refused reply's body is kept */
} WarmupSinkCtx;

static size_t warmup_egress_sink(void *ctx, const uint8_t *ptr, size_t len,
                                 long http_code) {
    WarmupSinkCtx *w = (WarmupSinkCtx *)ctx;
    /* A refused reply is the allowance verdict, not warmup bytes: keep it
     * for the renderer and leave the part file untouched. */
    if (http_code == USAGE_NOTICE_REFUSAL_STATUS) {
        usage_notice_keep(w->usage, ptr, len);
        return len;
    }
    if (!w->sink.positioned) {
        if (!warmup_part_sink_position(&w->sink,
                                       slow_transfer_write_offset(w->prog, http_code)))
            return 0;
    }
    return warmup_part_sink_write(&w->sink, ptr, len);
}

static int warmup_xferinfo_cb(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                              curl_off_t ultotal, curl_off_t ulnow) {
    (void)ultotal; (void)ulnow;
    slow_transfer_tick((SlowTransfer *)clientp, (long long)dlnow, (long long)dltotal);
    return 0;
}

static void set_error(const WarmupFetch *w, const char *reason) {
    if (w->last_error && w->last_error_len)
        (void)snprintf(w->last_error, w->last_error_len, "%s", reason);
}

/* A part file that cannot be opened names itself: the attempt otherwise
 * failed with an empty reason, "warmup download attempt 1/4 failed ()". */
static int note_unwritable(const WarmupFetch *w, const char *part_path) {
    char msg[640];
    (void)snprintf(msg, sizeof(msg), "cannot write %s: %s", part_path, strerror(errno));
    set_error(w, msg);
    return -1;
}

/* One narration line. NULL err is a silent fetch, the same contract the
 * transfers below already have through slow_transfer.h's injected sink. */
static void note(const WarmupFetch *w, const char *line) {
    if (w->err) (void)fputs(line, w->err);
}

/* One line about the warmup cache on disk. */
static void note_cache(const WarmupFetch *w, const char *what) {
    const char *name = "index";
    if (w->err) (void)fprintf(w->err, "%s cache: %s\n", name, what);
}

/* The stale-binary line names the running product and its own installer,
 * both taken from w->product. */
static void note_stale_binary(const WarmupFetch *w) {
    char line[256];
    client_stale_binary_line(w->product, line, sizeof(line));
    note(w, line);
}

void warmup_fetch_print_last_update_event(const char *data_dir, FILE *out) {
    char path[600];
    (void)snprintf(path, sizeof(path), "%s/update.log", data_dir);
    FILE *f = fopen(path, "r");
    if (!f) {
        (void)fprintf(out, "last update: none recorded\n");
        return;
    }
    char line[256], last[256] = {0};
    while (fgets(line, sizeof(line), f))
        if (line[0] != '\n') (void)snprintf(last, sizeof(last), "%s", line);
    (void)fclose(f);
    (void)fprintf(out, "last update: %s", last[0] ? last : "none recorded\n");
}

/* What one reply said about the allowance: its headers always, its body
 * only when the server refused for a spent window. Recorded whatever the
 * status, because at 100 percent the /snapshot GET is the first request of
 * the session and so the only place the refusal is ever seen. */
static void record_usage(WarmupFetch *w, const CurlBuf *resp) {
    /* Reset first: this value outlives the request, so a window that has
     * since reset must not still read as spent. */
    usage_notice_reset(&w->usage);
    usage_notice_observe(&w->usage, &resp->usage);
    if (resp->http_code == USAGE_NOTICE_REFUSAL_STATUS)
        usage_notice_keep(&w->usage, resp->data, resp->len);
}

static void apply_snapshot(WarmupFetch *w, const SnapshotInfo *info,
                           const char *body, size_t len) {
    snapshot_state_set(w->snapshot, info);
    w->compat = version_compat_check_from_body(body, len, w->client_release,
                                               client_install_command(w->product),
                                               w->compat_too_new);
}

/* Why the handshake lost, which used to be dropped entirely: a failed
 * audit's only line was "/snapshot unreachable", with no status, errno or
 * cause to tell a rate limit from a dropped connection (project-eeprgc).
 * The GET's own status is the one fact the caller has, so it is reported
 * whenever there is one. */
enum { SNAPSHOT_ERROR_MAX = 96 }; /* longest line below, status included */

static void set_snapshot_error(const WarmupFetch *w, const CurlBuf *resp, int rc) {
    char msg[SNAPSHOT_ERROR_MAX];
    if (rc != 0 && resp->http_code)
        (void)snprintf(msg, sizeof(msg), "GET /snapshot: HTTP %ld", resp->http_code);
    else if (rc != 0)
        (void)snprintf(msg, sizeof(msg), "GET /snapshot: no reply");
    else
        (void)snprintf(msg, sizeof(msg), "GET /snapshot: empty reply");
    set_error(w, msg);
}

/* A refused key ends the ladder: the next attempt would send the same
 * credential, and the server counts each refusal against its per-IP
 * failed-auth limiter, so four tries per call turned one revoked key into
 * a 429 for every other user of that machine. */
static int refused_key(WarmupFetch *w, const CurlBuf *resp, int rc) {
    w->key_refused = 1;
    set_snapshot_error(w, resp, rc);
    return SNAPSHOT_HANDSHAKE_FATAL;
}

static int snapshot_attempt(void *ctx) {
    WarmupFetch *w = (WarmupFetch *)ctx;
    char url[768];
    (void)snprintf(url, sizeof(url), "%s/snapshot", w->server_url);
    /* Zeroed before the call: the status is now read back on failure, and
     * a transport that answered nothing leaves the field untouched. */
    CurlBuf resp = {0};
    int rc = w->get_authed(w->get_ctx, url, &resp, 5);
    record_usage(w, &resp);
    if (resp.http_code == USAGE_NOTICE_REFUSAL_STATUS) {
        free(resp.data);           /* NULL when a refusal carried no body */
        return -1;
    }
    if (server_probe_key_refused(resp.http_code)) {
        int verdict = refused_key(w, &resp, rc);
        free(resp.data);
        return verdict;
    }
    if (rc != 0 || !resp.data || resp.len == 0) {
        set_snapshot_error(w, &resp, rc);
        if (resp.data) free(resp.data);
        return -1;
    }
    SnapshotInfo info;
    int parsed = snapshot_info_parse((const char *)resp.data, resp.len, &info);
    if (parsed == 0)
        apply_snapshot(w, &info, (const char *)resp.data, resp.len);
    else
        set_error(w, "GET /snapshot: unparsable reply");
    free(resp.data);
    return parsed;
}

int warmup_fetch_snapshot(WarmupFetch *w) {
    set_error(w, "");  /* a stale reason must not outlive the handshake it came from */
    w->key_refused = 0;  /* nor a stale verdict on the key */
    const SnapshotHandshake h = {snapshot_attempt, w, w->last_error, w->err,
                                 w->snapshot_retry};
    return snapshot_handshake_run(&h);
}

void warmup_fetch_cleanup_caches(WarmupFetch *w) {
    char current[17];
    snapshot_state_short_copy(w->snapshot, current);  /* empty when no snapshot: keeps hex files */
    warmup_cache_cleanup_dir(w->data_dir, current);
}

void warmup_fetch_headers(WarmupFetch *w, const SlowTransfer *prog, HdrSet *h) {
    hdr_reset(h);
    hop_auth_headers(h, w->api_key);
    char snap_id[SNAPSHOT_ID_CAP];
    if (snapshot_state_id_copy(w->snapshot, snap_id, sizeof(snap_id)))
        hdr_addf(h, "X-Snapshot-Id: %s", snap_id);
    char range[64];
    if (slow_transfer_range_header(prog, range, sizeof(range)))
        hdr_addf(h, "%s", range);
}

int warmup_fetch_attempt(void *ctx, const char *part_path,
                         long long resume_from) {
    WarmupFetch *w = (WarmupFetch *)ctx;
    /* The egress allowlist admits a resume offset only up to the warmup
     * size /snapshot published, and a refused request aborts the process
     * rather than retrying. A .part longer than the blob it belongs to is
     * therefore downloaded whole instead of asking for a Range that
     * cannot be sent. 0 is "nothing published", where no cap applies. */
    const long long published = snapshot_state_warmup_size(w->snapshot);
    if (published > 0 && resume_from > published) resume_from = 0;
    char url[768];
    (void)snprintf(url, sizeof(url), "%s/warmup", w->server_url);
    SlowTransfer prog;
    slow_transfer_init(&prog, WARMUP_DOWNLOAD_LABEL, resume_from,
                       SLOW_TRANSFER_REPORT_STEP, w->err);
    WarmupSinkCtx sink = {{NULL, 0, 0, 0, 0}, &prog, &w->usage};
    if (!warmup_part_sink_open(&sink.sink, part_path, resume_from)) return note_unwritable(w, part_path);
    HdrSet h;
    warmup_fetch_headers(w, &prog, &h);

    EgressRequest req = {0};
    req.url = url;
    req.headers = h.ptr;
    req.timeout_s = 0;              /* uncapped; LOW_SPEED handles a stall */
    req.progress_cb = warmup_xferinfo_cb;
    req.progress_data = &prog;
    req.write_sink = warmup_egress_sink;
    req.write_ctx = &sink;

    CurlBuf resp;
    CURLcode res = w->perform(&req, &resp);
    long http_code = resp.http_code;
    curlbuf_free(&resp);           /* sink took the body; resp is empty */
    warmup_part_sink_close(&sink.sink);

    if (res != CURLE_OK) {
        set_error(w, egress_strerror(res));
        return -1;
    }
    if (sink.sink.error) {
        char msg[600];
        (void)snprintf(msg, sizeof(msg), "write to %s failed", part_path);
        set_error(w, msg);
        return -1;
    }
    if (http_code < 200 || http_code >= 300) {
        /* Neither an error body nor a 416 ("your partial is longer than
         * the object") is resumable, so the next attempt starts clean. */
        unlink(part_path);
        char msg[64];
        (void)snprintf(msg, sizeof(msg), "HTTP %ld", http_code);
        set_error(w, msg);
        return -1;
    }
    slow_transfer_finish(&prog, sink.sink.written);
    return 0;
}

int warmup_fetch_download(WarmupFetch *w, const char *warmup_path) {
    char expected_sha[SNAPSHOT_HASH_LEN + 1];
    snapshot_state_warmup_sha256_copy(w->snapshot, expected_sha);

    char part_path[1200];
    (void)snprintf(part_path, sizeof(part_path), "%s.part", warmup_path);
    if (w->last_error && w->last_error_len) w->last_error[0] = '\0';

    WarmupDownload dl = {warmup_fetch_attempt, w, w->err, w->last_error,
                         w->last_error_len, WARMUP_DOWNLOAD_ATTEMPTS};
    return warmup_download_run(&dl, part_path, warmup_path, expected_sha);
}

/* The loader's verdict on the blob at `path` (>= 0 loaded), or
 * WARMUP_FETCH_NO_KEY when the last /snapshot carried no key. */
static int decrypt_warmup(WarmupFetch *w, const char *path) {
    uint8_t key[SNAPSHOT_KEY_LEN];
    if (!snapshot_state_warmup_key_copy(w->snapshot, key)) return WARMUP_FETCH_NO_KEY;
    int pages = w->load_encrypted(w->load_ctx, path, key, sizeof(key));
    secret_wipe(key, sizeof(key));
    return pages;
}

/* Decrypt failed: the blob on disk is damaged, or the snapshot rotated
 * while it downloaded. Re-fetch /snapshot (and with it the key), recompute
 * the path under the (possibly new) snapshot, and re-download. If the
 * snapshot is unchanged the recompute lands on the same filename and the
 * next attempt hits the same mismatch, so the caller's attempt cap is what
 * ends it. */
static int redownload_current(WarmupFetch *w, char *path, size_t path_len) {
    note_cache(w, "load failed, re-downloading");
    unlink(path);
    if (warmup_fetch_snapshot(w) != 0) return -1;
    snapshot_state_warmup_path(w->snapshot, w->data_dir, path, path_len);
    return warmup_fetch_download(w, path);
}

/* Why the blob on disk cannot be loaded, or NULL when it can.
 *
 * A size check alone would let a tampered cache load: the warmup is written
 * once and read on every launch, and bytes edited after the download must
 * not load as the blob the server published. The digest the snapshot
 * publishes is the same one the download was verified against, so re-checking it here costs one streamed read
 * and makes the cache as trusted as the transfer was. An empty expected
 * digest means no /snapshot has been parsed (it fills both hashes or
 * neither), and with no key decrypt_warmup refuses the load anyway. */
static const char *cache_defect(WarmupFetch *w, const char *path) {
    if (warmup_part_size(path) <= WARMUP_PART_MIN_BYTES)
        return "missing or truncated, downloading";
    char expected[SNAPSHOT_HASH_LEN + 1];
    snapshot_state_warmup_sha256_copy(w->snapshot, expected);
    if (expected[0] && !warmup_part_sha256_matches(path, expected))
        return "not the blob this snapshot publishes, downloading";
    return NULL;
}

int warmup_fetch_load(WarmupFetch *w, const char *warmup_path) {
    char path[1100];
    (void)snprintf(path, sizeof(path), "%s", warmup_path);

    for (int attempt = 0; attempt < WARMUP_FETCH_LOAD_ATTEMPTS; attempt++) {
        int last = attempt + 1 >= WARMUP_FETCH_LOAD_ATTEMPTS;
        const char *defect = cache_defect(w, path);
        if (defect) {
            if (last) return -1;
            note_cache(w, defect);
            unlink(path);
            if (warmup_fetch_download(w, path) < 0) return -1;
            continue;
        }

        int pages = decrypt_warmup(w, path);
        if (pages >= 0) {
            w->loaded = 1;
            return pages;
        }
        if (pages == WARMUP_FETCH_NO_KEY) return -1;
        /* -2 (the warmup names a protocol this binary does not speak) and
         * -3 (a warmup this binary cannot hold): the next download returns
         * the same file, so report, don't retry. */
        if (pages == -2) note_stale_binary(w);
        if (pages == -2 || pages == -3) return pages;

        if (last) {
            unlink(path);
            return -1;
        }
        if (redownload_current(w, path, sizeof(path)) < 0) return -1;
    }
    return -1;
}
