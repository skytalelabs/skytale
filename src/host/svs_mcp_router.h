/* The scanner host's MCP surface: one JSON-RPC line in, one response line
 * out.
 *
 * The host answers on its own what needs only its own state: initialize,
 * tools/list (the scanner's catalogue), and the tools info, health, connect,
 * get_usage and feedback. The four tools that read the index -- audit, scan,
 * get, expand -- are forwarded to the planner as the raw request line, audit
 * and scan with a 'path' argument read here first (svs_path_arg.h). The
 * planner's response line is relayed unchanged only when it is a JSON-RPC
 * reply to that request (planner_reply.h); anything else is replaced by an
 * error. Before forwarding the host makes sure there is an index to read:
 * without one the tool is answered here, with the reason.
 *
 * Every live fact is a value and every action a callable, bound by the
 * caller per line.
 */
#ifndef SKYTALE_SVS_MCP_ROUTER_H
#define SKYTALE_SVS_MCP_ROUTER_H

#include <stddef.h>

#include "json_rpc.h"
#include "mcp_response.h"
#include "server_probe.h"
#include "snapshot_ledger.h"
#include "snapshot_state.h"

typedef struct {
    const char *data_dir;
    /* What the last /snapshot said about the advisory data behind the
     * index: its snapshot id, the pull's content digest and when that pull
     * fetched its feeds. Each field "" when there is none yet. */
    SnapshotProvenance data_source;
    /* Whether that snapshot has a verified record in the public ledger.
     * A miss is reported, never a refusal: it says the answer has no
     * independent reference, not that it is wrong. */
    SnapshotLedgerVerdict ledger;
    int has_private_key;        /* private_ctx.bin exists */
    int keys_hash_cached;       /* an X-Keys-Hash is in memory to stamp on /hop */
    int keys_uploaded;          /* the keys hash cache file exists */
    int update_pending;         /* an update landed mid-session */
    const char *version;
    const char *host_tools;     /* get_usage's and feedback's catalogue entries */
    const char *last_error;     /* read after a failed send_keys */
    /* One authed probe of the server, whose verdict health reports: a
     * refused key is its own answer, not an unreachable server. */
    ServerProbe (*probe_up)(void *ctx);
    long (*now_ms)(void *ctx);
    /* 0 when the local keys are ready; the user-facing error in err otherwise. */
    int (*ensure_keys)(void *ctx, char *err, size_t err_len);
    int (*send_keys)(void *ctx);
    int (*host_claims)(JsonStr name);
    /* NULL when the index the four forwarded tools read is loaded -- loading
     * it again first if it is not -- else why they cannot run, for the user. */
    const char *(*index_error)(void *ctx);
    void (*host_tool)(void *ctx, JsonRpcReq *req, Strbuf *out);
    /* Run `line` as a planner call: 0 with its response line appended to
     * out, -1 with the reason in err. */
    int (*forward)(void *ctx, const char *line, size_t len, Strbuf *out, char *err,
                   size_t err_cap);
    void *ctx;
} SvsRouter;

/* Answers one JSON-RPC line, appending the response and its newline to
 * out. A notification (no id) appends nothing. */
void svs_router_handle_line(const SvsRouter *r, const char *line, size_t len, Strbuf *out);

#endif /* SKYTALE_SVS_MCP_ROUTER_H */
