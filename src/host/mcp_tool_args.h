/*
 * The helpers MCP tool handlers share for their arguments and their text
 * replies.
 */
#ifndef SKYTALE_MCP_TOOL_ARGS_H
#define SKYTALE_MCP_TOOL_ARGS_H

#include <stddef.h>
#include <stdint.h>

#include "json_scan.h"
#include "mcp_response.h"

#ifdef __cplusplus
extern "C" {
#endif


/* A tools/call text reply for one id. */
void mcp_tool_text(Strbuf *out, int64_t id, const char *text);


#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_MCP_TOOL_ARGS_H */
