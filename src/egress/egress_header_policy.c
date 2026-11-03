/*
 * The header allowlist and the value rule behind each name. See
 * egress_header_policy.h; the rules are data, read them.
 */
#include "egress_header_policy.h"
#include "egress_url_policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Header name -> allowed value shape. The value is a channel too, not
 * just the name, so each name pins what its value may look like. */
typedef enum { V_FIXED_CT, V_JSON_CT, V_BEARER, V_KEYS_HASH, V_VERSION,
               V_SNAP_ID, V_RANGE,
               V_INDEX, V_RULE_COUNT } ValRule;

typedef struct { const char *name; ValRule rule; const char *endpoints; } HeaderRule;

/* Each header is valid only on the endpoints that legitimately send it, so
 * a header cannot ride a request it has no business on (e.g. Range on the
 * /hop query path). Space-delimited, space-padded for whole-token match. */
static const HeaderRule HEADER_RULES[] = {
    {"Content-Type",      V_FIXED_CT,  " /hop /cache "},
    /* The server parses feedback only as JSON. */
    {"Content-Type",      V_JSON_CT,   " " EGRESS_FEEDBACK_PATH " "},
    {"Authorization",     V_BEARER,    " /hop /cache /snapshot /warmup /up "
                                       "/v1/usage " EGRESS_FEEDBACK_PATH " "},
    {"X-Keys-Hash",       V_KEYS_HASH, " /hop "},
    {"X-Client-Version",  V_VERSION,   " /hop /cache "},
    {"X-Snapshot-Id",     V_SNAP_ID,   " /warmup "},
    {"Range",             V_RANGE,     " /warmup "},
    /* Rides wherever Authorization does. */
    {"X-Skytale-Index",   V_INDEX,     " /hop /cache /snapshot /warmup /up "
                                       "/v1/usage " EGRESS_FEEDBACK_PATH " "},
    {NULL, 0, NULL},
};

const char *const EGRESS_ALLOWED_HEADERS[] = {
    "Content-Type", "Authorization",
    "X-Keys-Hash", "X-Client-Version",
    "X-Snapshot-Id", "Range", "X-Skytale-Index", NULL,
};

static const char *const CONTENT_TYPES[] = {
    "application/octet-stream", "application/msgpack", NULL,
};
static const char *const JSON_CONTENT_TYPE[] = {"application/json", NULL};

/* A resume offset only: "bytes=<digits>-", one number, trailing dash, at
 * most 12 digits, and -- once /snapshot has published the warmup's byte
 * count -- no larger than it. The offset is taken from a local .part
 * file, so a digit-count bound alone let a sparse write of that file
 * carry ~40 bits of chosen number out per /warmup; capping it at a size
 * the SERVER published leaves only an offset into a file that exists.
 * Until a /snapshot answer has been seen there is no published size and
 * the digit bound is all there is. */
static int range_ok(const EgressPins *pins, const char *v) {
    if (strncmp(v, "bytes=", 6) != 0) return 0;
    const char *o = v + 6;
    size_t digits = strspn(o, "0123456789");
    if (digits < 1 || digits > 12 || o[digits] != '-' || o[digits + 1] != '\0')
        return 0;
    long long published = pins->capture.warmup_size;
    return published <= 0 || strtoll(o, NULL, 10) <= published;
}

static int in_set(const char *const *set, const char *v) {
    for (int i = 0; set[i]; i++)
        if (strcmp(v, set[i]) == 0) return 1;
    return 0;
}

static const char *pin_bearer(const EgressPins *p)    { return p->policy.bearer; }
static const char *pin_version(const EgressPins *p)   { return p->policy.version; }
static const char *pin_keys_hash(const EgressPins *p) { return p->capture.keys_hash; }
static const char *pin_snap_id(const EgressPins *p)   { return p->capture.snap_id; }
static const char *pin_index(const EgressPins *p)     { return p->policy.index; }

/* One row per ValRule: the value must be in an exact-match set, equal a
 * pin egress itself holds, or satisfy a shape. `unpinned_ok` is the only
 * degree of freedom, and X-Client-Version is the only header that takes
 * it: the credentials and the echoed server values are not sent at all
 * when nothing is pinned, so an unpinned one is a forgery and is refused
 * rather than falling back to a charset. */
typedef struct {
    const char *const *set;
    const char *(*pin)(const EgressPins *pins);
    int unpinned_ok;
    /* A shape is handed the pins too: Range's ceiling is the warmup size
     * captured from /snapshot, not a constant. */
    int (*shape)(const EgressPins *pins, const char *v);
} ValueRule;

static const ValueRule VALUE_RULES[] = {
    [V_FIXED_CT]  = {.set = CONTENT_TYPES},
    [V_JSON_CT]   = {.set = JSON_CONTENT_TYPE},
    [V_BEARER]    = {.pin = pin_bearer},
    /* The hash egress computed from the /cache body it sent, this session
     * or a prior one via the persisted store. The client guarantees egress
     * has it before any /hop (it forces one key upload when the store is
     * empty), so there is nothing to fall back to. */
    [V_KEYS_HASH] = {.pin = pin_keys_hash},
    [V_VERSION]   = {.pin = pin_version, .unpinned_ok = 1},
    [V_SNAP_ID]   = {.pin = pin_snap_id},
    [V_RANGE]     = {.shape = range_ok},
    /* The index header value, fixed at init. */
    [V_INDEX]     = {.pin = pin_index},
};

_Static_assert(sizeof(VALUE_RULES) / sizeof(VALUE_RULES[0]) == V_RULE_COUNT,
               "every ValRule needs a row, or the table is indexed past "
               "its end");

/* A header value carries no free-form text: each rule is either an exact
 * match or a bounded, space-free charset. A charset wide enough to hold
 * arbitrary text -- 620 bytes of it fit in a header line -- is a query
 * channel, which is why no rule here has one. */
static int value_ok(const EgressPins *pins, ValRule rule, const char *v) {
    const ValueRule *r = &VALUE_RULES[rule];
    if (r->shape) return r->shape(pins, v);
    if (r->set) return in_set(r->set, v);
    /* A row carrying no rule at all admits nothing: the one default here
     * is refusal. */
    if (!r->pin) return 0;
    const char *pinned = r->pin(pins);
    return (pinned[0] || r->unpinned_ok) && strcmp(v, pinned) == 0;
}

/* The row for this header on this endpoint: a name may have one row per
 * set of endpoints, each with its own value rule. */
static const HeaderRule *header_rule(const char *line, size_t name_len, const char *path_tok) {
    for (int i = 0; HEADER_RULES[i].name; i++)
        if (strlen(HEADER_RULES[i].name) == name_len &&
            strncmp(line, HEADER_RULES[i].name, name_len) == 0 &&
            strstr(HEADER_RULES[i].endpoints, path_tok))
            return &HEADER_RULES[i];
    return NULL;
}

/* Why a value its rule rejected is refused. The snapshot id is the one
 * pin a newer /snapshot can change under a request being built, so its
 * mismatch is a reportable error rather than the abort reserved for a
 * value only code in this process could have forged. */
static EgressAdmit header_value_refusal(ValRule rule) {
    return rule == V_SNAP_ID ? EGRESS_ADMIT_STALE_SNAPSHOT_ID
                             : EGRESS_ADMIT_BAD_HEADER_VALUE;
}

EgressAdmit egress_admit_headers(const EgressPins *pins, const EgressRequest *req) {
    char path[128];
    egress_url_path(&pins->policy, req->url, path, sizeof(path));
    char path_tok[132];
    (void)snprintf(path_tok, sizeof(path_tok), " %s ", path);
    for (int i = 0; req->headers && req->headers[i]; i++) {
        const char *line = req->headers[i];
        if (strlen(line) > EGRESS_MAX_HEADER_LEN)
            return EGRESS_ADMIT_OVERLONG_HEADER;
        const char *colon = strchr(line, ':');
        if (!colon) return EGRESS_ADMIT_BAD_HEADER;
        /* The header must be one this endpoint legitimately sends. */
        const HeaderRule *hr = header_rule(line, (size_t)(colon - line), path_tok);
        if (!hr) return EGRESS_ADMIT_BAD_HEADER;
        const char *v = colon + 1;
        while (*v == ' ') v++;
        if (!value_ok(pins, hr->rule, v)) return header_value_refusal(hr->rule);
    }
    return EGRESS_ADMIT_OK;
}
