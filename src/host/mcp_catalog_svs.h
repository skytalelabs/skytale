/*
 * What the scanner's MCP server tells a client about itself: the tools/list
 * catalogue and the info tool's text. Prose only, kept apart from the
 * handlers so the words can be read, edited and tested without a running
 * client. The handlers gather the live facts (key state, version) and pass
 * them in; nothing here reads a file or a global.
 *
 * The tool table is the one definition of which tools the scanner has: the
 * catalogue emits its rows and the router dispatches them.
 */
#ifndef SKYTALE_MCP_CATALOG_SVS_H
#define SKYTALE_MCP_CATALOG_SVS_H

#include <stddef.h>

#include "json_scan.h"
#include "strbuf.h"

typedef enum {
    MCP_TOOL_GET = 0,
    MCP_TOOL_EXPAND,
    MCP_TOOL_AUDIT,
    MCP_TOOL_SCAN,
    MCP_TOOL_CONNECT,
    MCP_TOOL_INFO,
    MCP_TOOL_HEALTH,
    MCP_SVS_TOOL_COUNT,
} McpToolId;

/* The document's JSON Schema, for the tool's outputSchema in tools/list. */
#define AUDIT_JSON_OUTPUT_SCHEMA \
    "{\"type\":\"object\",\"required\":[\"schema\",\"format\",\"summary\",\"pins\"]," \
    "\"properties\":{" \
    "\"schema\":{\"type\":\"string\"}," \
    "\"format\":{\"type\":[\"string\",\"null\"]}," \
    "\"error\":{\"type\":\"string\"},\"note\":{\"type\":\"string\"}," \
    "\"summary\":{\"type\":\"object\",\"properties\":{" \
    "\"pins\":{\"type\":\"integer\"},\"affected\":{\"type\":\"integer\"}," \
    "\"exploited\":{\"type\":\"integer\"}," \
    "\"unreachable\":{\"type\":\"integer\"}," \
    "\"clean\":{\"type\":\"integer\"},\"no_record\":{\"type\":\"integer\"}," \
    "\"error\":{\"type\":\"integer\"}," \
    "\"skipped\":{\"type\":\"integer\"},\"transitive\":{\"type\":\"integer\"}," \
    "\"skipped_reasons\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{" \
    "\"reason\":{\"type\":\"string\"},\"count\":{\"type\":\"integer\"}}}}," \
    "\"over_limit\":{\"type\":\"integer\"}}}," \
    "\"diff\":{\"type\":\"object\",\"properties\":{" \
    "\"files\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{" \
    "\"path\":{\"type\":\"string\"},\"format\":{\"type\":[\"string\",\"null\"]}," \
    "\"added_lines\":{\"type\":\"integer\"},\"pins\":{\"type\":\"integer\"}," \
    "\"note\":{\"type\":[\"string\",\"null\"]}}}}}}," \
    "\"pins\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{" \
    "\"ecosystem\":{\"type\":\"string\"},\"name\":{\"type\":\"string\"}," \
    "\"version\":{\"type\":\"string\"}," \
    "\"status\":{\"enum\":[\"affected\",\"unreachable\",\"clean\",\"error\",\"skipped\"]}," \
    "\"reason\":{\"type\":[\"string\",\"null\"]}," \
    "\"relationship\":{\"enum\":[\"direct\",\"indirect\",\"unknown\"]}," \
    "\"via\":{\"type\":[\"array\",\"null\"],\"items\":{\"type\":\"string\"}}," \
    "\"file\":{\"type\":\"string\"},\"line\":{\"type\":\"integer\"}," \
    "\"depth\":{\"type\":\"integer\"}," \
    "\"advisories\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{" \
    "\"id\":{\"type\":\"string\"},\"severity\":{\"type\":[\"string\",\"null\"]}," \
    "\"fixed_in\":{\"type\":[\"string\",\"null\"]}," \
    "\"reachable\":{\"type\":\"boolean\"}," \
    "\"handle\":{\"type\":[\"string\",\"null\"]}," \
    "\"summary\":{\"type\":[\"string\",\"null\"]}," \
    "\"aliases\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}," \
    "\"malware\":{\"type\":\"boolean\"}," \
    "\"exploitation\":{\"type\":\"object\",\"properties\":{" \
    "\"kev\":{\"type\":\"boolean\"}," \
    "\"ssvc\":{\"type\":\"object\",\"properties\":{" \
    "\"active\":{\"type\":\"boolean\"},\"poc\":{\"type\":\"boolean\"}," \
    "\"automatable\":{\"type\":\"boolean\"}}}," \
    "\"metasploit\":{\"type\":\"boolean\"},\"nuclei\":{\"type\":\"boolean\"}," \
    "\"pocs\":{\"type\":\"integer\"}," \
    "\"epss\":{\"type\":[\"integer\",\"null\"]}," \
    "\"epss_percentile\":{\"type\":[\"integer\",\"null\"]}}}}}}," \
    "\"more_advisories\":{\"type\":\"integer\"}," \
    "\"upgrade\":{\"type\":\"object\",\"properties\":{" \
    "\"fixed\":{\"type\":[\"string\",\"null\"]},\"unfixed\":{\"type\":\"integer\"}}}}}}}}"

/* Appends one tool's tools/list entry. */
typedef void (*SvsToolDescribe)(Strbuf *out);

typedef struct {
    const char *name;
    McpToolId id;
    SvsToolDescribe describe;
} SvsToolRow;

/* The row for this tool name, or NULL. */
const SvsToolRow *svs_catalog_tool_find(JsonStr name);

/* Appends the tools/list result object, {"tools":[...]}, to out;
 * `usage_tools` is the get_usage entry, leading comma included. */
void svs_catalog_tools_json(Strbuf *out, const char *usage_tools);

/* What the info text reports about this install. */
typedef struct {
    int has_local_keys;       /* private_ctx.bin exists */
    int keys_uploaded;        /* a keys hash is cached, so the server has the keys */
    const char *version;      /* the installed release */
    int update_pending;       /* an update landed mid-session */
    /* The data behind the served index, as /snapshot published it. NULL or
     * "" for each the server did not publish, and the text says so: only
     * the scanner reports them, since only it answers from one dataset. */
    const char *snapshot_id;
    const char *pull_digest;  /* content digest of the advisory pull */
    const char *pulled_at;    /* when that pull fetched its feeds */
    /* Whether the snapshot above has a signed record in the public
     * ledger, as snapshot_ledger_status spells it. NULL reads as "not
     * checked", which is what a client with no ledger check does. */
    const char *ledger_status;
} McpInfoState;

/* Writes the info tool's text into out. Returns its length, or -1 when it
 * does not fit in cap. */
int svs_catalog_info_text(char *out, size_t cap, const McpInfoState *st);

/* Passages of the info text, defined once, by name. */
extern const char INFO_KEYS_TO_UPLOAD[];
extern const char INFO_UPLOAD_TO_STEPS[];
extern const char INFO_VERSION_TO_STATUS[];

/* The info text: `parts` joined in order. Refused whole, not truncated,
 * when it does not fit; -1 then, else the length. */
int mcp_info_join(char *out, size_t cap, const char *const *parts, size_t n);

#endif /* SKYTALE_MCP_CATALOG_SVS_H */
