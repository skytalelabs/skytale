/* The one JSON object/array cursor. Contract: json_walk.h. */
#include "json_walk.h"

#include <string.h>

JsonWalk json_walk(JsonStr value) {
    JsonWalk w = {value.ptr, value.ptr + value.len, '\0'};
    return w;
}

int json_walk_open(JsonWalk *w, char bracket) {
    const char *p = w->p;
    json_skip_ws(&p, w->end);
    if (p >= w->end || *p != bracket) return 0;
    w->p = p + 1;
    w->close = bracket == '{' ? '}' : ']';
    return 1;
}

/* Past the whitespace and commas before the next item, reporting what is
 * there: the walk ends at the bracket that closes THIS container, or at a
 * buffer that ran out before one came. A run of commas is a run of
 * separators, so `{,,"a":1,,}` reads as one member. */
static JsonWalkStep at_item(JsonWalk *w) {
    for (;;) {
        json_skip_ws(&w->p, w->end);
        if (w->p >= w->end) return JSON_WALK_EXHAUSTED;
        if (*w->p == w->close) return JSON_WALK_CLOSED;
        if (*w->p != ',') return JSON_WALK_ITEM;
        w->p++;
    }
}

/* The raw span of the value at the cursor, which lands past it. A value
 * json_skip_value consumes no byte of is not one: reporting it as an item
 * would leave the cursor where it was and the caller's while loop would
 * never end. */
static JsonWalkStep read_value(JsonWalk *w, JsonStr *val) {
    json_skip_ws(&w->p, w->end);
    const char *past = json_skip_value(w->p, w->end);
    if (!past || past == w->p) return JSON_WALK_MALFORMED;
    val->ptr = w->p;
    val->len = (size_t)(past - w->p);
    w->p = past;
    return JSON_WALK_ITEM;
}


JsonWalkStep json_walk_member(JsonWalk *w, JsonStr *key, JsonStr *val) {
    JsonWalkStep at = at_item(w);
    if (at != JSON_WALK_ITEM) return at;
    const char *past_key = json_member_key(w->p, w->end, key);
    if (!past_key) return JSON_WALK_MALFORMED;
    w->p = past_key;
    return read_value(w, val);
}

int json_walk_find(JsonStr obj, const char *name, JsonStr *val) {
    JsonWalk w = json_walk(obj);
    if (!json_walk_open(&w, '{')) return 0;
    JsonStr key;
    while (json_walk_member(&w, &key, val) == JSON_WALK_ITEM)
        if (json_str_eq(key, name)) return 1;
    return 0;
}

int json_walk_text(JsonStr raw, char *out, size_t cap) {
    if (raw.len >= cap) return 0;
    memcpy(out, raw.ptr, raw.len);
    out[json_unescape(out, raw.len)] = '\0';
    return 1;
}

int json_walk_string(JsonStr val, char *out, size_t cap) {
    JsonStr raw;
    return json_parse_string(val.ptr, val.ptr + val.len, &raw) != NULL &&
           json_walk_text(raw, out, cap);
}


/* ------------------------------------------------- callback member walk */

/* The end at_item stopped on, as the callback walk reports it. at_item
 * never says malformed: whether the member parses is the key read below. */
static JsonObjectEnd object_end(JsonWalkStep step) {
    return step == JSON_WALK_CLOSED ? JSON_OBJECT_CLOSED : JSON_OBJECT_EXHAUSTED;
}

/* The callback reads the value itself, so this walk steps the separator
 * and the key through the cursor and then hands the rest of the document
 * over, resuming wherever the callback stopped. That is load-bearing
 * leniency, not a shortcut: a handler that consumes less than
 * json_skip_value would leaves a byte no key can start with, and the next
 * step reports the document malformed. It is how a float `id` gets a
 * JSON-RPC frame rejected after json_parse_int stops at the dot. */
JsonObjectEnd json_object_members(const char *p, const char *end,
                                  JsonMemberFn fn, void *ctx) {
    JsonWalk w = {p, end, '\0'};
    if (!json_walk_open(&w, '{')) return JSON_OBJECT_MALFORMED;
    for (;;) {
        JsonWalkStep step = at_item(&w);
        if (step != JSON_WALK_ITEM) return object_end(step);
        JsonStr key;
        const char *value = json_member_key(w.p, w.end, &key);
        if (!value) return JSON_OBJECT_MALFORMED;
        w.p = fn(ctx, key, value, w.end);
        if (!w.p) return JSON_OBJECT_MALFORMED;
    }
}
