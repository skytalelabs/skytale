#include "json_rpc.h"

#include <string.h>

#include "json_walk.h"

/* The defaults a handler reads when the tool call names none of them. */
static void rpc_defaults(JsonRpcReq *req) {
    memset(req, 0, sizeof(*req));
    req->id = -1;
    req->param_depth = -1;
}

/* Record the span of one value without decoding it: params and
 * arguments are re-scanned later, by the tool the method names. */
static const char *capture_raw(const char *p, const char *end, JsonStr *out) {
    const char *past = json_skip_value(p, end);
    if (!past) return NULL;
    out->ptr = p;
    out->len = (size_t)(past - p);
    return past;
}

static const char *rpc_member(void *ctx, JsonStr key, const char *p,
                              const char *end) {
    JsonRpcReq *req = (JsonRpcReq *)ctx;
    if (json_str_eq(key, "id")) return json_parse_int(p, end, &req->id);
    if (json_str_eq(key, "method")) return json_parse_string(p, end, &req->method);
    if (json_str_eq(key, "params")) return capture_raw(p, end, &req->params_raw);
    return json_skip_value(p, end);
}

int json_parse_rpc(const char *buf, size_t len, JsonRpcReq *req) {
    rpc_defaults(req);
    /* A buffer that runs out before the closing brace is truncated or
     * malformed input and must not read as a valid request. */
    JsonObjectEnd end = json_object_members(buf, buf + len, rpc_member, req);
    return end == JSON_OBJECT_CLOSED ? 0 : -1;
}

JsonStr *json_string_param(JsonRpcReq *req, JsonStr key) {
    static const struct { const char *name; size_t off; } ROWS[] = {
        {"language", offsetof(JsonRpcReq, param_language)},
        {"manifest", offsetof(JsonRpcReq, param_manifest)},
        {"path", offsetof(JsonRpcReq, param_path)},
        {"filename", offsetof(JsonRpcReq, param_filename)},
        {"symbols", offsetof(JsonRpcReq, param_symbols)},
        {"diff", offsetof(JsonRpcReq, param_diff)},
        {"format", offsetof(JsonRpcReq, param_format)},
        {"handle", offsetof(JsonRpcReq, param_handle)},
        {"edge", offsetof(JsonRpcReq, param_edge)},
        {"code", offsetof(JsonRpcReq, param_code)},
        {"part", offsetof(JsonRpcReq, param_part)},
        {"kind", offsetof(JsonRpcReq, param_kind)},
        {"text", offsetof(JsonRpcReq, param_text)},
        {"reply_to", offsetof(JsonRpcReq, param_reply_to)},
    };
    for (size_t i = 0; i < sizeof(ROWS) / sizeof(ROWS[0]); i++)
        if (json_str_eq(key, ROWS[i].name)) return (JsonStr *)((char *)req + ROWS[i].off);
    return NULL;
}


/* One argument of the tools/call arguments object. A key the table does
 * not name is skipped; a key it does name but of the wrong type
 * abandons the object, leaving the defaults in place. */
static const char *argument_member(void *ctx, JsonStr key, const char *p,
                                   const char *end) {
    JsonRpcReq *req = (JsonRpcReq *)ctx;
    JsonStr *str = json_string_param(req, key);
    if (str) return json_parse_string(p, end, str);
    return json_skip_value(p, end);
}

typedef struct {
    JsonRpcReq *req;
    JsonStr arguments_raw;
} ToolParamsScan;

static const char *tool_member(void *ctx, JsonStr key, const char *p,
                               const char *end) {
    ToolParamsScan *scan = (ToolParamsScan *)ctx;
    if (json_str_eq(key, "name"))
        return json_parse_string(p, end, &scan->req->param_name);
    if (json_str_eq(key, "arguments"))
        return capture_raw(p, end, &scan->arguments_raw);
    return json_skip_value(p, end);
}

void json_parse_tool_params(JsonRpcReq *req) {
    ToolParamsScan scan = {req, {NULL, 0}};
    const char *params = req->params_raw.ptr;
    if (json_object_members(params, params + req->params_raw.len,
                            tool_member, &scan) == JSON_OBJECT_MALFORMED)
        return;
    if (!scan.arguments_raw.ptr) return;
    json_object_members(scan.arguments_raw.ptr,
                        scan.arguments_raw.ptr + scan.arguments_raw.len,
                        argument_member, req);
}
