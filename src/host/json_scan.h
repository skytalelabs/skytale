/*
 * The client's JSON scanner and emitter: one direction each.
 *
 * There is one escape table (json_escape_seq), and every writer that
 * escapes goes through it.
 *
 * The scanner allocates nothing and builds no DOM: a JsonStr is a view
 * into the caller's buffer, which must outlive it, and the escape
 * sequences inside it are verbatim until json_unescape or json_str_dup
 * decodes them.
 *
 * Only the shapes MCP actually sends are handled. A malformed document
 * stops the scan (NULL) rather than being diagnosed.
 */
#ifndef SKYTALE_JSON_SCAN_H
#define SKYTALE_JSON_SCAN_H

#include <stddef.h>
#include <stdint.h>

#include "strbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A string view into the input buffer. */
typedef struct {
    const char *ptr;
    size_t len;
} JsonStr;

int json_str_eq(JsonStr s, const char *lit);

/* ----------------------------------------------------------- emitter */

/* The escape sequence for `c`, or NULL when the byte is written as
 * itself. `hex` is scratch for the \u00xx form of a C0 byte with no
 * short escape, so the returned pointer may be into it. */
const char *json_escape_seq(unsigned char c, char *hex, size_t hex_size);

/* The escaped bytes alone, without the quotes: for splicing text into a
 * JSON string the caller is assembling in pieces. */
void json_emit_escaped(Strbuf *sb, const char *s, size_t len);

void json_emit_str(Strbuf *sb, const char *s, size_t len);
void json_emit_cstr(Strbuf *sb, const char *s);
void json_emit_int(Strbuf *sb, int64_t v);

/* ----------------------------------------------------------- scanner */

void json_skip_ws(const char **p, const char *end);

/* Past one JSON value (string, number, object, array, true, false,
 * null), or NULL on error. */
const char *json_skip_value(const char *p, const char *end);

/* Past the closing quote of the string at p, filling s with its raw
 * content. p must point at the opening quote. */
const char *json_parse_string(const char *p, const char *end, JsonStr *s);

/* Past an integer, or NULL when the value is not one. An empty digit
 * run does not read as 0 and an int64 overflow is rejected rather than
 * wrapped: this is untrusted input. */
const char *json_parse_int(const char *p, const char *end, int64_t *v);

/* Past the value of one object member, having filled `key`: the scan
 * sits after the colon and its whitespace. NULL when the member is
 * malformed. */
const char *json_member_key(const char *p, const char *end, JsonStr *key);

/* --------------------------------------------------------- unescaping */

/* Decode 4 hex digits at h into *v. Returns 0 if any is not hex. */
int json_hex4(const char *h, unsigned *v);

/* Write cp as UTF-8 at dst (at most 4 bytes). Returns bytes written. */
size_t json_utf8_encode(unsigned cp, char *dst);

/* Unescape a JSON string in place: \" \\ \/ \b \f \n \r \t and \uXXXX
 * (surrogate pairs included) decoded to UTF-8. MCP hosts that
 * JSON-encode with ensure_ascii send every non-ASCII query character as
 * \uXXXX, so leaving those verbatim puts literal backslash-u text into
 * the query. Returns the new length (always <= len). */
size_t json_unescape(char *s, size_t len);

/* A JsonStr as a NUL-terminated heap string, unescaped. */
char *json_str_dup(JsonStr s);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_JSON_SCAN_H */
