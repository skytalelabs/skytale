/*
 * One cursor over a JSON object or array, and the member walk the
 * JSON-RPC reader drives through it.
 *
 * A JsonWalk holds the scan position inside a JsonStr span and steps over
 * one element or one member at a time, reporting which of the three ways
 * the span ended.
 *
 * A JsonWalk owns nothing: it views the caller's buffer, like the JsonStr
 * it was opened on, and every key and value it hands back carries its
 * escape sequences verbatim (json_walk_text decodes one).
 *
 * Two shapes read a value off the cursor and they differ on purpose. The
 * document readers take the span json_skip_value measures
 * (json_walk_member). json_object_members hands the rest
 * of the document to a callback that reads the value its own way and says
 * where it stopped -- which is what makes a JSON-RPC frame with a float
 * `id` malformed instead of silently truncated to the leading digits.
 */
#ifndef SKYTALE_JSON_WALK_H
#define SKYTALE_JSON_WALK_H

#include <stddef.h>

#include "json_scan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A scan position inside one JSON value's span. `close` is the bracket
 * json_walk_open was given, so an object's walk ends at `}` and an
 * array's at `]` -- the other bracket is a byte no member or element can
 * start with, which reads as malformed rather than as the end. */
typedef struct {
    const char *p;
    const char *end;
    char close;
} JsonWalk;

/* What one step over a container found. A walk that ends CLOSED read the
 * whole container; EXHAUSTED means the buffer ran out first (a truncated
 * document), MALFORMED that the next member or element does not parse.
 * The callers that only pin down the elements they could read test for
 * JSON_WALK_ITEM and treat the other three alike. */
typedef enum {
    JSON_WALK_ITEM = 1,
    JSON_WALK_CLOSED = 0,
    JSON_WALK_EXHAUSTED = 2,
    JSON_WALK_MALFORMED = -1,
} JsonWalkStep;

JsonWalk json_walk(JsonStr value);

/* Past the opening `bracket` ('{' or '['); 0 when the span does not
 * start with one, which leaves the cursor where it was. */
int json_walk_open(JsonWalk *w, char bracket);


/* The next object member: `key` is the member name's raw text, `val` the
 * raw span of its value. */
JsonWalkStep json_walk_member(JsonWalk *w, JsonStr *key, JsonStr *val);

/* The value of `name` in the object `obj`, or 0 when the object does not
 * name it (a malformed or truncated object reads as not naming it). */
int json_walk_find(JsonStr obj, const char *name, JsonStr *val);

/* Raw text unescaped into out as a C string; 0 when it does not fit. */
int json_walk_text(JsonStr raw, char *out, size_t cap);

/* A JSON string value's content into out; 0 for any other kind of
 * value, and 0 when it does not fit. */
int json_walk_string(JsonStr val, char *out, size_t cap);


/* ------------------------------------------------- callback member walk */

/* What json_object_members stopped on. */
typedef enum {
    JSON_OBJECT_CLOSED = 0,    /* the closing brace */
    JSON_OBJECT_EXHAUSTED = 1, /* ran out of buffer first (truncated) */
    JSON_OBJECT_MALFORMED = -1,
} JsonObjectEnd;

/* One member at a time out of the object at p, each handed to `fn` with
 * the scan sitting at its value and `end` at the END OF THE DOCUMENT, not
 * at the end of the value: fn decides how much of what follows the value
 * is. It returns the scan position past it, or NULL to abandon the object,
 * and the walk resumes from exactly that position. */
typedef const char *(*JsonMemberFn)(void *ctx, JsonStr key, const char *p,
                                    const char *end);

/* The cursor driven by a callback, for a reader that fills one struct
 * from a whole object rather than looking a single member up. */
JsonObjectEnd json_object_members(const char *p, const char *end,
                                  JsonMemberFn fn, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_JSON_WALK_H */
