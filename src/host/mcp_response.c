#include "mcp_response.h"

#include <stdlib.h>
#include <string.h>

#include "json_scan.h"

/* The one spelling of the text content array, written by both result
 * builders and searched for by mcp_result_text -- and by mcp_text_note.c,
 * which splices into the string that follows it. */
const char CONTENT_HEAD[] = "\"content\":[{\"type\":\"text\",\"text\":";
const char RESULT_HEAD[] = "\"result\":{";

void mcp_result_start(Strbuf *sb, int64_t id) {
    sb_adds(sb, "{\"jsonrpc\":\"2.0\",\"id\":");
    json_emit_int(sb, id);
    sb_adds(sb, ",\"result\":");
}

void mcp_result_end(Strbuf *sb) {
    sb_addc(sb, '}');
}

void mcp_error(Strbuf *sb, int64_t id, int code, const char *msg) {
    sb_adds(sb, "{\"jsonrpc\":\"2.0\",\"id\":");
    json_emit_int(sb, id);
    sb_adds(sb, ",\"error\":{\"code\":");
    json_emit_int(sb, code);
    sb_adds(sb, ",\"message\":");
    json_emit_cstr(sb, msg);
    sb_adds(sb, "}}");
}

/* {"content":[{"type":"text","text":"<text>" -- left open for the
 * caller to close, with or without a structuredContent beside it. */
static void content_text_open(Strbuf *sb, const char *text, size_t text_len) {
    sb_addc(sb, '{');
    sb_adds(sb, CONTENT_HEAD);
    json_emit_str(sb, text, text_len);
}

void mcp_text_result(Strbuf *sb, int64_t id, const char *text, size_t text_len) {
    mcp_result_start(sb, id);
    content_text_open(sb, text, text_len);
    sb_adds(sb, "}]}");
    mcp_result_end(sb);
}

void mcp_error_text_result(Strbuf *sb, int64_t id, const char *text) {
    mcp_result_start(sb, id);
    content_text_open(sb, text, strlen(text));
    sb_adds(sb, "}],\"isError\":true}");
    mcp_result_end(sb);
}


int mcp_result_text(const Strbuf *resp, Strbuf *text) {
    const char *end = resp->buf + resp->len;
    const char *at = strstr(resp->buf, RESULT_HEAD);
    if (!at) return 0;
    at += sizeof(RESULT_HEAD) - 1;
    if (strncmp(at, CONTENT_HEAD, sizeof(CONTENT_HEAD) - 1) != 0) return 0;
    JsonStr raw;
    if (!json_parse_string(at + sizeof(CONTENT_HEAD) - 1, end, &raw)) return 0;
    char *s = json_str_dup(raw);
    sb_adds(text, s);
    free(s);
    return 1;
}
