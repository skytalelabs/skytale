/*
 * The only words this client says about the account's allowance: the note
 * that rides after an answer once a window is nearly spent, and the
 * refusal that replaces an answer once one is.
 *
 * Both are rendered from what the server sent and nothing else -- the four
 * X-Skytale allowance headers every reply carries and the body of a
 * usage_limit_reached 429. The server divides the limit out before it
 * answers, so a percent is all there is to render and no request count can
 * appear here.
 *
 * A UsageNotice is a caller-owned value, the SearchStatus shape: the hop
 * loops RECORD what a reply carried, through the inline writers below, and
 * the result formatter READS it through the three renderers. Recording
 * costs the hop loops no dependency on the rendering, which is why the
 * writers are inline and the renderers are not.
 */
#ifndef SKYTALE_USAGE_NOTICE_H
#define SKYTALE_USAGE_NOTICE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "usage_headers.h"   /* what egress read off a reply */

/* The percent at which a window starts being worth mentioning. */
#define USAGE_NOTICE_WARN_PCT 80

/* The status a spent allowance is refused with; the hop loops keep that
 * reply's body rather than their own failure line. */
#define USAGE_NOTICE_REFUSAL_STATUS 429

/* The words every plan's refusal line names the reset instant with. The
 * audit recognises a refused search by them (audit_quota_exhausted), so
 * the line and the recogniser cannot drift apart. */
#define USAGE_NOTICE_RESET_LEAD "It resets at "

/* The longest either message runs to, a refusal's contact URL included,
 * and the room kept for the refusal body itself. */
#define USAGE_NOTICE_CAP 512

typedef struct {
    UsageHeaders seen;            /* the last reply that carried them */
    char body[USAGE_NOTICE_CAP];  /* a refused reply's body, verbatim */
    size_t body_len;              /* 0 when no reply was refused */
} UsageNotice;

/* Forget both, so a note never rides on an answer from an earlier call. */
static inline void usage_notice_reset(UsageNotice *u) {
    memset(u, 0, sizeof(*u));
}

/* Record what one reply carried. A reply with no allowance headers -- one
 * that never reached the server -- leaves the last values in place. */
static inline void usage_notice_observe(UsageNotice *u, const UsageHeaders *h) {
    if (h->seen) u->seen = *h;
}

/* Keep a refused reply's body for the renderer to read: the bytes are
 * freed with the transfer, and a refusal is the whole tool result rather
 * than a line beside one. A body too long to be the server's refusal is
 * not kept at all, so a reader never judges a fragment of one. */
static inline void usage_notice_keep(UsageNotice *u, const uint8_t *body, size_t len) {
    if (!body || len == 0 || len > sizeof(u->body)) return;
    memcpy(u->body, body, len);
    u->body_len = len;
}

/* The refusal the kept body names, written to `out`: 1 when that body was
 * a usage_limit_reached naming a plan this client knows, 0 otherwise --
 * which leaves the generic failure line (server_error.h) to describe the
 * reply. */
int usage_notice_refusal(const UsageNotice *u, char *out, size_t cap);

/* The note for whichever window is nearest its limit, or 0 with an empty
 * `out` when neither has reached USAGE_NOTICE_WARN_PCT. Returns its
 * length. */
size_t usage_notice_text(const UsageNotice *u, char *out, size_t cap);

/* The note appended to a NUL-terminated response of at most `cap` bytes,
 * when it applies (the search_append_hints shape). */
void usage_notice_append(const UsageNotice *u, char *buf, size_t cap);

#endif /* SKYTALE_USAGE_NOTICE_H */
