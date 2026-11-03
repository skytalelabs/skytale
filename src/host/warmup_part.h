/* The resumable part file behind the warmup download.
 *
 * On a slow link a warmup download can die halfway, so
 * the body lands in "<warmup>.bin.part" and the next attempt asks for the
 * rest with a Range header instead of restarting from byte zero. This
 * module owns everything that happens to that file on disk -- where a
 * body is written, how the digest is checked, when the partial is thrown
 * away -- and the retry loop over those attempts.
 *
 * The transport is INJECTED (WarmupDownload.fetch): no libcurl here, so
 * every network egress stays behind the caller's transport (http_egress.c),
 * and the resume/retry policy runs against whatever transport the caller
 * supplies.
 *
 * Header-only; libc plus OpenSSL EVP for the digest.
 */
#ifndef WARMUP_PART_H
#define WARMUP_PART_H

#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "slow_transfer.h"

/* A warmup file shorter than its header cannot be a blob. */
#define WARMUP_PART_MIN_BYTES 14

/* Bytes of a prior attempt still on disk. 0 if the file is absent. */
static inline long long warmup_part_size(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) return 0;
    return (long long)st.st_size;
}

/* Streamed sha256 of a file against an expected 64-char hex digest.
 * Streamed rather than hashing one buffer because the download lands on
 * disk, so the whole blob is never in memory. */
static inline int warmup_part_sha256_matches(const char *path,
                                             const char *expected) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        EVP_DigestUpdate(ctx, buf, n);
    fclose(f);
    unsigned char digest[32];
    unsigned int digest_len = 0;
    EVP_DigestFinal_ex(ctx, digest, &digest_len);
    EVP_MD_CTX_free(ctx);
    char hex[65];
    for (int i = 0; i < 32; i++)
        snprintf(&hex[i * 2], 3, "%02x", digest[i]);
    return memcmp(hex, expected, 64) == 0;
}

/* Where one attempt's body is written. The offset is not known until the
 * first byte arrives (it depends on the response status), so the file is
 * positioned lazily on the first write. */
typedef struct {
    FILE *f;
    long long written;
    int positioned;
    int replaced;  /* body started at byte zero, so the part file shrinks */
    int error;
} WarmupPartSink;

static inline int warmup_part_sink_open(WarmupPartSink *s, const char *path,
                                        long long resume_from) {
    s->f = fopen(path, resume_from > 0 ? "r+b" : "wb");
    s->written = 0;
    s->positioned = 0;
    s->replaced = 0;
    s->error = 0;
    return s->f != NULL;
}

static inline int warmup_part_sink_position(WarmupPartSink *s, long long offset) {
    if (fseeko(s->f, (off_t)offset, SEEK_SET) != 0) { s->error = 1; return 0; }
    s->replaced = (offset == 0);
    s->positioned = 1;
    return 1;
}

static inline size_t warmup_part_sink_write(WarmupPartSink *s, const void *buf,
                                            size_t len) {
    if (fwrite(buf, 1, len, s->f) != len) { s->error = 1; return 0; }
    s->written += (long long)len;
    return len;
}

/* A body that started at byte zero is shorter than the part file it
 * overwrote unless truncated, which would leave stale tail bytes behind
 * it. Flush first: ftruncate acts on the fd, so stdio bytes still in the
 * buffer would land past the new end. */
static inline void warmup_part_sink_close(WarmupPartSink *s) {
    if (s->replaced) {
        fflush(s->f);
        if (ftruncate(fileno(s->f), (off_t)s->written) != 0) s->error = 1;
    }
    fclose(s->f);
    s->f = NULL;
}

/* Fetch one attempt into part_path, resuming from resume_from bytes.
 * Returns 0 on a complete 2xx body. */
typedef int (*WarmupFetchFn)(void *ctx, const char *part_path,
                             long long resume_from);

typedef struct {
    WarmupFetchFn fetch;   /* injected transport; the only network step */
    void *ctx;             /* passed back to fetch */
    FILE *err;             /* progress/retry sink; NULL reports nothing */
    char *last_error;      /* the transport leaves its reason here */
    size_t last_error_len;
    int attempts;
} WarmupDownload;

#define WARMUP_DOWNLOAD_LABEL "warmup download"

/* Four attempts: enough for a link that drops mid-transfer to finish by
 * resuming, few enough that an unreachable server still fails today. */
#define WARMUP_DOWNLOAD_ATTEMPTS 4

static inline void warmup_download_set_error(const WarmupDownload *d,
                                             const char *reason) {
    if (d->last_error && d->last_error_len)
        snprintf(d->last_error, d->last_error_len, "%s", reason);
}

/* One attempt. Returns 0 when the verified blob is installed at
 * final_path, -1 otherwise: the part file is kept for the next attempt to
 * resume, except on a hash mismatch, where those bytes are wrong rather
 * than incomplete and the next attempt starts from byte zero. */
static inline int warmup_download_attempt(const WarmupDownload *d,
                                          const char *part_path,
                                          const char *final_path,
                                          const char *expected_sha) {
    if (d->fetch(d->ctx, part_path, warmup_part_size(part_path)) != 0)
        return -1;
    if (warmup_part_size(part_path) <= WARMUP_PART_MIN_BYTES) {
        unlink(part_path);
        warmup_download_set_error(d, "truncated response");
        return -1;
    }
    if (!warmup_part_sha256_matches(part_path, expected_sha)) {
        unlink(part_path);
        warmup_download_set_error(d, "hash mismatch");
        return -1;
    }
    if (rename(part_path, final_path) != 0) {
        unlink(part_path);
        char msg[600];
        snprintf(msg, sizeof(msg), "could not install %s", final_path);
        warmup_download_set_error(d, msg);
        return -1;
    }
    return 0;
}

/* Bounded retries, each resuming from the part file, so a slow link makes
 * progress across attempts instead of restarting from byte zero. Every
 * failed attempt and the final give-up are named on the error sink: a
 * silent retry is indistinguishable from a hang. */
static inline int warmup_download_run(const WarmupDownload *d,
                                      const char *part_path,
                                      const char *final_path,
                                      const char *expected_sha) {
    for (int attempt = 1; attempt <= d->attempts; attempt++) {
        if (warmup_download_attempt(d, part_path, final_path, expected_sha) == 0)
            return 0;
        if (attempt < d->attempts)
            slow_transfer_report_retry(d->err, WARMUP_DOWNLOAD_LABEL, attempt,
                                       d->attempts, d->last_error,
                                       warmup_part_size(part_path));
    }
    slow_transfer_report_failed(d->err, WARMUP_DOWNLOAD_LABEL, d->attempts,
                                d->last_error);
    return -1;
}

#endif /* WARMUP_PART_H */
