/* See planner_reply.h. */
#include "planner_reply.h"

#include <string.h>

#include "json_scan.h"
#include "json_walk.h"

/* Past the string whose opening quote is at line[i]: the index of its
 * closing quote, or len when it never closes. */
static size_t string_end(const char *line, size_t len, size_t i) {
    for (i++; i < len; i++) {
        if (line[i] == '\\') i++;
        else if (line[i] == '"') return i;
    }
    return len;
}

/* 1 when the object opening at line[0] closes exactly at its last byte:
 * brackets balance outside strings and reach depth 0 only there. The
 * JSON skipper alone reads a truncated object as ending where the text
 * does. */
static int closes_at_end(const char *line, size_t len) {
    int depth = 0;
    for (size_t i = 0; i < len; i++) {
        char c = line[i];
        if (c == '"') i = string_end(line, len, i);
        else if (c == '{' || c == '[') depth++;
        else if ((c == '}' || c == ']') && --depth == 0) return i == len - 1;
    }
    return 0;
}

int planner_reply_ok(const char *line, size_t len, int64_t id) {
    if (!line || len < 2 || line[0] != '{') return 0;
    if (memchr(line, '\n', len) || memchr(line, '\r', len)) return 0;
    const char *end = line + len;
    if (!closes_at_end(line, len) || json_skip_value(line, end) != end) return 0;
    JsonStr doc = {line, len}, version, got;
    char v[8];
    if (!json_walk_find(doc, "jsonrpc", &version) || !json_walk_string(version, v, sizeof(v)) ||
        strcmp(v, "2.0") != 0)
        return 0;
    int64_t n;
    if (!json_walk_find(doc, "id", &got) || json_parse_int(got.ptr, got.ptr + got.len, &n) == NULL)
        return 0;
    return n == id;
}
