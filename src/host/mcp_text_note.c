/* See mcp_text_note.h. */
#include "mcp_text_note.h"

#include <string.h>

#include "mcp_response.h"

/* The offset of the closing quote of the JSON string starting at `open`
 * (which points at its opening quote), or 0 when it has none inside the
 * region. Escapes are honoured, so a quote the planner wrote in the
 * report text does not end the string early. */
static size_t string_close(const char *open, size_t len) {
    for (size_t i = 1; i < len; i++) {
        if (open[i] == '\\') {
            i++;
            continue;
        }
        if (open[i] == '"') return i;
    }
    return 0;
}

/* The text content's opening quote inside the region, or NULL when the
 * region is not a result whose first member is that content. */
static const char *text_open(char *region) {
    const char *at = strstr(region, RESULT_HEAD);
    if (!at) return NULL;
    at += strlen(RESULT_HEAD);
    if (strncmp(at, CONTENT_HEAD, strlen(CONTENT_HEAD)) != 0) return NULL;
    at += strlen(CONTENT_HEAD);
    return *at == '"' ? at : NULL;
}

int mcp_text_note_append(Strbuf *out, size_t from, const char *escaped_note) {
    if (!escaped_note || !*escaped_note || from >= out->len) return 0;
    const char *open = text_open(sb_cstr(out) + from);
    if (!open) return 0;
    size_t at = (size_t)(open - out->buf);
    size_t close = string_close(open, out->len - at);
    if (!close) return 0;
    size_t insert = at + close;
    size_t note_len = strlen(escaped_note);
    sb_ensure(out, note_len);
    memmove(out->buf + insert + note_len, out->buf + insert, out->len - insert);
    memcpy(out->buf + insert, escaped_note, note_len);
    out->len += note_len;
    return 1;
}
