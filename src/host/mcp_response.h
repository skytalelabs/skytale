/*
 * The MCP response envelope: what the client writes back on stdout for
 * one JSON-RPC id.
 *
 * Emitting and reading back live together because they are the same
 * shape twice: a caller that runs a tool in-process has to get the text
 * out of the envelope the tool produced.
 */
#ifndef SKYTALE_MCP_RESPONSE_H
#define SKYTALE_MCP_RESPONSE_H

#include <stddef.h>
#include <stdint.h>

#include "strbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The two fixed spellings every result carries, defined once here so a
 * reader matches the bytes the builders wrote. */
extern const char CONTENT_HEAD[];   /* "content":[{"type":"text","text": */
extern const char RESULT_HEAD[];    /* "result":{ */

/* {"jsonrpc":"2.0","id":<id>,"result": ... the caller appends the result
 * value, then closes with mcp_result_end. */
void mcp_result_start(Strbuf *sb, int64_t id);
void mcp_result_end(Strbuf *sb);

void mcp_error(Strbuf *sb, int64_t id, int code, const char *msg);

/* A tools/call text result: {"content":[{"type":"text","text":"..."}]} */
void mcp_text_result(Strbuf *sb, int64_t id, const char *text, size_t text_len);

/* The same with "isError":true beside the content: the tool did not run
 * and `text` is the whole reason. A refused call says so in the field MCP
 * hosts branch on, rather than handing the model a result that reads like
 * an answer. */
void mcp_error_text_result(Strbuf *sb, int64_t id, const char *text);


/* The text content of a response mcp_text_result built, appended to
 * `text` with its escapes decoded. 0 when the response carries no text
 * content (an error envelope, or a result of another shape). `resp` must
 * be NUL-terminated (sb_cstr). */
int mcp_result_text(const Strbuf *resp, Strbuf *text);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_MCP_RESPONSE_H */
