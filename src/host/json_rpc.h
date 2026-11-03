/*
 * The JSON-RPC request the MCP host sends, and the two scans that fill
 * it.
 *
 * Only the shapes MCP actually sends are read:
 *   {"jsonrpc":"2.0","id":N,"method":"...","params":{...}}
 *   params for tools/call: {"name":"tool","arguments":{...}}
 *
 * Every field is a view into the caller's buffer, which must outlive the
 * request, and carries its escape sequences verbatim -- json_str_dup
 * decodes one.
 */
#ifndef SKYTALE_JSON_RPC_H
#define SKYTALE_JSON_RPC_H

#include <stddef.h>
#include <stdint.h>

#include "json_scan.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int64_t id;        /* -1 if notification (no id field) */
    JsonStr method;
    JsonStr params_raw; /* raw JSON string of the params object */

    JsonStr param_name;      /* tool name from tools/call */

    /* Tool-call arguments, filled by json_parse_tool_params from the key
     * table in json_rpc.c; a field the call does not carry keeps its
     * default. */

    /* audit tool params */
    JsonStr param_manifest;
    JsonStr param_path;      /* a manifest file read here, in place of param_manifest */
    JsonStr param_filename;
    JsonStr param_symbols;   /* comma-separated qualified names the code calls */
    JsonStr param_diff;      /* a unified diff, audited for what it adds */
    JsonStr param_format;    /* "sarif"; empty or anything else is the JSON document */
    /* Dependency levels to follow past the manifest's own pins. -1 is
     * "the call named none", so the audit substitutes AUDIT_DEPTH_DEFAULT
     * and an explicit 0 still means "the manifest alone". */
    int64_t param_depth;

    /* expand and get tool params */
    JsonStr param_handle;
    JsonStr param_edge;
    JsonStr param_part;

    /* scan tool params (filename is shared with audit) */
    JsonStr param_code;
    JsonStr param_language;

    /* feedback tool params */
    JsonStr param_kind;
    JsonStr param_text;
    JsonStr param_reply_to;

} JsonRpcReq;

/* Parse the top-level JSON-RPC request object. 0 on success, -1 when the
 * document is malformed or truncated. */
int json_parse_rpc(const char *buf, size_t len, JsonRpcReq *req);

/* Fill the tool-call fields from req->params_raw. A member the parser
 * does not know, or one of the wrong type, is skipped rather than
 * reported: the handler reads the defaults json_parse_rpc set. */
void json_parse_tool_params(JsonRpcReq *req);

/* The request field one tool argument fills, or NULL when it fills
 * none. */
JsonStr *json_string_param(JsonRpcReq *req, JsonStr key);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_JSON_RPC_H */
