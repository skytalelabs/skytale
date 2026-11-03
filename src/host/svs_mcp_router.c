/* See svs_mcp_router.h. */
#include "svs_mcp_router.h"

#include <stdio.h>
#include <string.h>

#include "client_product.h"
#include "mcp_catalog_svs.h"
#include "mcp_text_note.h"
#include "planner_reply.h"
#include "mcp_tool_args.h"
#include "svs_path_arg.h"

#define PRODUCT CLIENT_PRODUCT_SVS

/* serverInfo names the scanner and the release this process runs. */
static void method_initialize(const SvsRouter *r, JsonRpcReq *req, Strbuf *out) {
    mcp_result_start(out, req->id);
    sb_adds(out, "{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{\"tools\":{}},"
                 "\"serverInfo\":{\"name\":\"");
    sb_adds(out, client_product_name(PRODUCT));
    sb_adds(out, "\",\"version\":");
    json_emit_cstr(out, r->version ? r->version : "");
    sb_adds(out, "}}");
    mcp_result_end(out);
}

/* The scanner lists only its own tools. */
static void method_tools_list(const SvsRouter *r, JsonRpcReq *req, Strbuf *out) {
    mcp_result_start(out, req->id);
    svs_catalog_tools_json(out, r->host_tools);
    mcp_result_end(out);
}

static void method_null(const SvsRouter *r, JsonRpcReq *req, Strbuf *out) {
    (void)r;
    mcp_result_start(out, req->id);
    sb_adds(out, "null");
    mcp_result_end(out);
}

/* ---------------------------------------------------------- local tools */

/* Always uploads: the upload's own key verification round trip is the
 * active-session check. */
static void tool_connect(const SvsRouter *r, JsonRpcReq *req, Strbuf *out) {
    char err[256] = {0};
    if (r->ensure_keys(r->ctx, err, sizeof(err)) != 0) {
        mcp_tool_text(out, req->id, err);
        return;
    }
    if (r->send_keys(r->ctx) != 0) {
        char msg[600];
        (void)snprintf(msg, sizeof(msg), "Error: %s",
                       r->last_error[0] ? r->last_error : "failed to send keys");
        mcp_tool_text(out, req->id, msg);
        return;
    }
    mcp_tool_text(out, req->id, "Encrypted session established.");
}

static void tool_health(const SvsRouter *r, JsonRpcReq *req, Strbuf *out) {
    long t0 = r->now_ms(r->ctx);
    ServerProbe probe = r->probe_up(r->ctx);
    long ms = r->now_ms(r->ctx) - t0;
    char msg[256];
    (void)snprintf(msg, sizeof(msg),
                   "server: %s\nencryption_local: %s\nkeys_hash_cached: %s\nlatency: %ldms",
                   server_probe_word(probe),
                   r->has_private_key ? "ready" : "not ready",
                   r->keys_hash_cached ? "yes" : "no", ms);
    mcp_tool_text(out, req->id, msg);
}

static void tool_info(const SvsRouter *r, JsonRpcReq *req, Strbuf *out) {
    McpInfoState state = {.has_local_keys = r->has_private_key,
                          .keys_uploaded = r->keys_uploaded, .version = r->version,
                          .update_pending = r->update_pending,
                          .snapshot_id = r->data_source.id,
                          .pull_digest = r->data_source.digest,
                          .pulled_at = r->data_source.pulled_at,
                          .ledger_status = snapshot_ledger_status(r->ledger)};
    char msg[8192];
    int n = svs_catalog_info_text(msg, sizeof(msg), &state);
    mcp_text_result(out, req->id, msg, (size_t)n);
}

/* ------------------------------------------------------------ forwarded */

static void relay_to_planner(const SvsRouter *r, JsonRpcReq *req, const char *line,
                             size_t len, Strbuf *out) {
    char err[256];
    size_t before = out->len;
    if (r->forward(r->ctx, line, len, out, err, sizeof(err)) == 0) {
        /* The response line is the planner's; the stream owes it a newline. */
        if (out->len > before && out->buf[out->len - 1] == '\n') out->len--;
        if (planner_reply_ok(out->buf + before, out->len - before, req->id)) return;
        (void)snprintf(err, sizeof(err), "the planner's answer was not a reply to this request");
    }
    out->len = before;
    mcp_error(out, req->id, -32603, err[0] ? err : "planner unavailable");
}

/* The planner reads the index the host loads, so a tool that needs one is
 * answered here when there is none: the planner would only report its own
 * empty state, without the verdict or the remedy. */
static void relay_index_tool(const SvsRouter *r, JsonRpcReq *req, const char *line,
                             size_t len, Strbuf *out) {
    const char *why = r->index_error(r->ctx);
    if (why) mcp_text_result(out, req->id, why, strlen(why));
    else relay_to_planner(r, req, line, len, out);
}

/* audit and scan, with a 'path' argument read here first (svs_path_arg.h):
 * the planner can open no file.
 *
 * The ledger note rides back on the answer rather than on the info tool
 * alone: a model running an audit reads the audit, not the install's
 * self-description, and "this verdict has no independent reference" is
 * part of the verdict. The planner cannot add it -- it has no network
 * and so no ledger -- so the host does, on the way out
 * (mcp_text_note.h). */
static void relay_with_path(const SvsRouter *r, JsonRpcReq *req, const char *line, size_t len,
                            int is_audit, Strbuf *out) {
    Strbuf call;
    sb_init(&call);
    size_t before = out->len;
    SvsPathArg arg = svs_path_arg_inline(line, len, req, is_audit, &call, out);
    if (arg == SVS_PATH_ARG_NONE) relay_index_tool(r, req, line, len, out);
    else if (arg == SVS_PATH_ARG_INLINED) relay_index_tool(r, req, call.buf, call.len, out);
    sb_free(&call);
    (void)mcp_text_note_append(out, before, snapshot_ledger_note_escaped(r->ledger));
}

static void method_tools_call(const SvsRouter *r, JsonRpcReq *req, Strbuf *out,
                              const char *line, size_t len) {
    json_parse_tool_params(req);
    const SvsToolRow *row = svs_catalog_tool_find(req->param_name);
    if (!row) {
        if (r->host_claims(req->param_name)) r->host_tool(r->ctx, req, out);
        else mcp_error(out, req->id, -32601, "Unknown tool");
        return;
    }
    switch (row->id) {
    case MCP_TOOL_AUDIT: relay_with_path(r, req, line, len, 1, out); break;
    case MCP_TOOL_SCAN: relay_with_path(r, req, line, len, 0, out); break;
    case MCP_TOOL_GET:
    case MCP_TOOL_EXPAND: relay_index_tool(r, req, line, len, out); break;
    case MCP_TOOL_CONNECT: tool_connect(r, req, out); break;
    case MCP_TOOL_HEALTH: tool_health(r, req, out); break;
    default: tool_info(r, req, out); break;   /* MCP_TOOL_INFO */
    }
}

void svs_router_handle_line(const SvsRouter *r, const char *line, size_t len, Strbuf *out) {
    JsonRpcReq req;
    if (json_parse_rpc(line, len, &req) != 0) {
        mcp_error(out, 0, -32700, "Parse error");
        sb_addc(out, '\n');
        return;
    }
    if (req.id < 0) return;
    if (json_str_eq(req.method, "initialize")) method_initialize(r, &req, out);
    else if (json_str_eq(req.method, "tools/list")) method_tools_list(r, &req, out);
    else if (json_str_eq(req.method, "tools/call")) method_tools_call(r, &req, out, line, len);
    else if (json_str_eq(req.method, "notifications/initialized") ||
             json_str_eq(req.method, "notifications/cancelled")) method_null(r, &req, out);
    else mcp_error(out, req.id, -32601, "Method not found");
    sb_addc(out, '\n');
}
