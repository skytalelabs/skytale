/* The shared MCP argument and reply helpers. Contract: mcp_tool_args.h. */
#include "mcp_tool_args.h"

#include <string.h>


void mcp_tool_text(Strbuf *out, int64_t id, const char *text) {
    mcp_text_result(out, id, text, strlen(text));
}

