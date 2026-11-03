#ifndef FEEDBACK_TOOL_H
#define FEEDBACK_TOOL_H

#include <stddef.h>
#include <stdint.h>

#include "json_rpc.h"
#include "mcp_response.h"
#include "http_egress.h"   /* CurlBuf */

/* The `feedback` MCP tool: what an agent, with its user's consent, tells
 * us about the scanner -- a false positive, a missed advisory, a bug, a
 * wish. It is the one plaintext body the client sends (EGRESS_BODY_FEEDBACK),
 * posted to the server's /scanner-feedback with the user's key; the server
 * stores the text, never the key or the address. */

/* The one network call this module makes, injected (the UsageFetch shape).
 * Returns 0 when the server accepted the body; *resp is initialized
 * either way. */
typedef int (*FeedbackPost)(void *ctx, const uint8_t *body, size_t len, CurlBuf *resp);

typedef struct {
    FeedbackPost post;
    void *ctx;
    const char *client_version;
    /* The transport's reason, read when a failed post carries no HTTP code. */
    const char *last_error;
} FeedbackToolDeps;

/* What the server accepts, checked here first so
 * a refusal reads as the agent's to fix, not an outage. */
#define FEEDBACK_TEXT_MAX 4000
#define FEEDBACK_TAG_MAX 64

void feedback_tool_route_url(char *url, size_t cap, const char *server_url);

/* The comma-prefixed tools/list entry for feedback. */
const char *feedback_tool_list_entries(void);

int feedback_tool_claims(JsonStr name);

/* The JSON body for the call's arguments, appended to `body`. 0 on
 * success; -1 with the reason for the agent in `err`. */
int feedback_tool_body(const JsonRpcReq *req, const char *client_version, Strbuf *body,
                       char *err, size_t err_cap);

/* tools/call feedback: validate, post, and say exactly what was sent. */
void handle_feedback_tool(JsonRpcReq *req, Strbuf *out, const FeedbackToolDeps *deps);

#endif /* FEEDBACK_TOOL_H */
