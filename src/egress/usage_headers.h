/* The allowance the server stamps on every reply: each metered window's
 * whole percent spent and the epoch second it reopens, read off the four
 * X-Skytale-* headers. A percent is all the server sends -- it divides the
 * limit out first -- so no reader of these can derive a request count.
 *
 * Its own header, and dependency-free, because both ends need it: the
 * egress fills it from a reply (http_egress.h) and usage_notice.h turns it
 * into the one sentence a user reads. Neither has to include the other. */
#ifndef SKYTALE_USAGE_HEADERS_H
#define SKYTALE_USAGE_HEADERS_H

typedef struct {
    int seen;                 /* a reply carried at least one of the four */
    long session_pct;
    long session_resets_at;
    long weekly_pct;
    long weekly_resets_at;
} UsageHeaders;

#endif /* SKYTALE_USAGE_HEADERS_H */
