#ifndef USAGE_TOOL_H
#define USAGE_TOOL_H

#include <stddef.h>
#include <stdio.h>

#include "json_rpc.h"
#include "mcp_response.h"
#include "http_egress.h"   /* CurlBuf */

/* The allowance readout: the `get_usage` MCP tool and the --usage CLI
 * action, both a thin authed GET of the server's /v1/usage. That route
 * answers each metered window's percent spent, when it reopens, the plan
 * and where its holder goes for more, and it is metered against nothing --
 * checking what is left must not spend it. */

/* The one network call this module makes. Injected (the AutoUpdateFetch
 * shape) so what each entry point does with the answer, and what it says
 * when the read fails, are reachable from a test without a transport.
 * Returns 0 when the read happened; *resp is initialized either way, and
 * its http_code and `last_error` are what a non-zero return is reported
 * as. */
typedef int (*UsageFetch)(void *ctx, CurlBuf *resp);

/* out/err are where the CLI readout and its failure line go; last_error is
 * the transport's reason, read when a failed fetch carries no HTTP code.
 * All three belong to the caller, so this module owns no process state. */
typedef struct {
    UsageFetch fetch;
    void *ctx;
    FILE *out;
    FILE *err;
    const char *last_error;
} UsageToolDeps;

/* The readout's URL: "<server_url>/v1/usage", which carries no query at
 * all -- the key the request authenticates with names the account. */
void usage_tool_route_url(char *url, size_t cap, const char *server_url);

/* The comma-prefixed tools/list entry for get_usage. */
const char *usage_tool_list_entries(void);

/* True when `name` is the tool this module handles. */
int usage_tool_claims(JsonStr name);

/* tools/call get_usage: read /v1/usage and relay its JSON. */
void handle_usage_tool(JsonRpcReq *req, Strbuf *out, const UsageToolDeps *deps);

/* --usage: print the same readout. Returns the process exit code; caller
 * owns curl_global_cleanup. */
int usage_cli(const UsageToolDeps *deps);

#endif /* USAGE_TOOL_H */
