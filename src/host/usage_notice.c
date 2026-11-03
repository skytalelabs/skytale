/* See usage_notice.h. */
#include "usage_notice.h"

#include <stdio.h>
#include <time.h>

#include "hop_rate_limit.h"   /* the one definition of the refusal's code */
#include "json_scan.h"
#include "json_walk.h"

/* Room for each field a refusal body names and for the rendered reset
 * instant. A value longer than its room reads as absent, which leaves the
 * generic failure line (server_error.h) to describe the reply. */
#define CODE_CAP 64
#define PLAN_CAP 32
#define URL_CAP 256
#define WHEN_CAP 64

/* One sentence per plan, in three pieces: what is spent, then the reset
 * instant, then where its holder goes for more -- the URL the reply itself
 * carried, Checkout for the entry plan and the Max contact address for a
 * paid one. The client spells neither URL, so a plan whose next step moves
 * needs no client release.
 *
 * `free` is the plan id on the wire and Lite is its customer-facing name;
 * the words of each sentence are the plan spec's, verbatim. */
typedef struct {
    const char *plan;
    const char *lead;     /* before the reset instant */
    const char *middle;   /* between it and the URL */
    const char *tail;     /* after the URL */
} UsagePlanLine;

static const UsagePlanLine PLAN_LINES[] = {
    {"free", "You've used your Skytale Lite allowance. " USAGE_NOTICE_RESET_LEAD,
     ". Upgrade to Pro: ", "."},
    {"pro", "You've reached your Skytale Pro limit. " USAGE_NOTICE_RESET_LEAD,
     ". Need more? Contact us about Max: ", "."},
    {"max", "You've reached your Skytale Max limit. " USAGE_NOTICE_RESET_LEAD,
     ". Contact ", " to raise it."},
};

/* The reset instant as a UTC wall clock. The reader is a model in an
 * unknown timezone, so a local time would be one nobody can place and a
 * relative distance would need a clock this module does not have. */
static void reset_text(long at, char *out, size_t cap) {
    time_t when = (time_t)at;
    const struct tm *utc = at > 0 ? gmtime(&when) : NULL;
    if (!utc) {
        (void)snprintf(out, cap, "the start of the next window");
        return;
    }
    (void)strftime(out, cap, "%Y-%m-%d %H:%M UTC", utc);
}

static const UsagePlanLine *plan_line(const char *plan) {
    for (size_t i = 0; i < sizeof(PLAN_LINES) / sizeof(PLAN_LINES[0]); i++)
        if (strcmp(plan, PLAN_LINES[i].plan) == 0) return &PLAN_LINES[i];
    return NULL;
}

/* The whole-number member `name` of `obj`, or -1 when it carries none. */
static long int_member(JsonStr obj, const char *name) {
    JsonStr val;
    int64_t v = 0;
    if (!json_walk_find(obj, name, &val) ||
        !json_parse_int(val.ptr, val.ptr + val.len, &v))
        return -1;
    return (long)v;
}

/* 1 when `obj` is the server's usage_limit_reached body. */
static int is_refusal(JsonStr obj) {
    JsonStr val;
    char code[CODE_CAP];
    return json_walk_find(obj, "error", &val) &&
           json_walk_string(val, code, sizeof(code)) &&
           strcmp(code, HOP_RATE_LIMIT_SPENT_CODE) == 0;
}

int usage_notice_refusal(const UsageNotice *u, char *out, size_t cap) {
    out[0] = '\0';
    if (u->body_len == 0) return 0;
    JsonStr obj = {u->body, u->body_len};
    char plan[PLAN_CAP] = {0}, url[URL_CAP] = {0};
    JsonStr val;
    if (!is_refusal(obj) ||
        !json_walk_find(obj, "plan", &val) || !json_walk_string(val, plan, sizeof(plan)) ||
        !json_walk_find(obj, "url", &val) || !json_walk_string(val, url, sizeof(url)))
        return 0;
    const UsagePlanLine *line = plan_line(plan);
    if (!line) return 0;
    char when[WHEN_CAP];
    reset_text(int_member(obj, "resets_at"), when, sizeof(when));
    (void)snprintf(out, cap, "%s%s%s%s%s", line->lead, when, line->middle, url,
                   line->tail);
    return 1;
}

size_t usage_notice_text(const UsageNotice *u, char *out, size_t cap) {
    out[0] = '\0';
    const UsageHeaders *h = &u->seen;
    int session_worse = h->session_pct >= h->weekly_pct;
    long pct = session_worse ? h->session_pct : h->weekly_pct;
    long at = session_worse ? h->session_resets_at : h->weekly_resets_at;
    if (!h->seen || pct < USAGE_NOTICE_WARN_PCT) return 0;
    char when[WHEN_CAP];
    reset_text(at, when, sizeof(when));
    (void)snprintf(out, cap, "Note: you've used %ld%% of your Skytale allowance "
                   "(resets %s).", pct, when);
    return strlen(out);
}

void usage_notice_append(const UsageNotice *u, char *buf, size_t cap) {
    char note[USAGE_NOTICE_CAP];
    if (usage_notice_text(u, note, sizeof(note)) == 0) return;
    size_t len = strlen(buf);
    if (len + strlen(note) + 2 >= cap) return;
    (void)snprintf(buf + len, cap - len, "\n\n%s", note);
}
