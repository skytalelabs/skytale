/* The scanner host's functions: what svs_host_net.c lets its neighbours call.
 * The state they act on is the SvsHost (svs_host.h). */
#ifndef SKYTALE_SVS_HOST_NET_H
#define SKYTALE_SVS_HOST_NET_H

#include <stddef.h>
#include <stdint.h>

#include "json_rpc.h"
#include "mcp_response.h"
#include "server_probe.h"
#include "svs_host.h"

/* Identity and paths are h->identity, filled by the caller before this.
 * Fixes the egress policy, wires the hop transport, the warmup pipeline and
 * the ladder. The planner is not started. 0, or -1 when the
 * ladder or its transfers could not be created. */
int svs_host_init(SvsHost *h, const EgressPolicyEnv *policy);

/* Start the planner at `path`, send INIT (this host's switches, a fresh
 * handle key) and return once it is ready; the warmup is loaded separately
 * by svs_host_load_index. 0 on success, -1 on failure. */
int svs_host_start_planner(SvsHost *h, const char *path);

/* Fetch the warmup (the planner receives it through the load hook) and mark
 * the index loaded. Returns warmup_load.h's verdict. */
WarmupLoadStatus svs_host_load_index(SvsHost *h);

/* Check the loaded snapshot against the published ledger
 * (snapshot_ledger.h): two GETs on the release site, once per session.
 * UNCHECKED with no snapshot fetched, in --offline, where the client
 * sends nothing at all, and while h->snapshot_pubkey is the placeholder
 * the repository ships. */
SnapshotLedgerVerdict svs_host_check_ledger(SvsHost *h);

/* What --offline gets instead of the missing-index remedy: no repair can
 * help, because the index the scanner reads lives on the service and
 * there is no local copy to repair. */
#define SVS_OFFLINE_INDEX_TEXT \
    "Error: --offline sends no request, and the scanner reads the index from the Skytale " \
    "service; there is no offline vulnerability database. Re-run without --offline."

/* The index the forwarded tools need, loaded: a no-op once it is, another
 * load attempt when it is not, because the server may have been down at
 * startup -- but never another handshake once the server has refused the
 * key. 0, or -1 with the user-facing verdict in h->index_error. */
int svs_host_require_index(SvsHost *h);


/* Where the planner lives for an executable in `exe_dir`: beside it, else
 * in lib/ beside it. The first that exists is chosen; neither existing yields the
 * beside-it path, so the start failure names it. */
void svs_host_planner_path(const char *exe_dir, char *out, size_t out_len);

/* The key lifecycle bound to this host (verify step included). */
KeysLifecycle svs_host_keys(SvsHost *h);

/* This build's release string, X-Client-Version's value. */
const char *svs_host_version(void);

/* The loader every warmup entry point goes through. */
WarmupLoad svs_host_loader(SvsHost *h);

long svs_host_now_ms(void *ctx);

/* What an authed GET of the server's /up answers: the server, the key, or
 * neither (server_probe.h). */
ServerProbe svs_host_probe_up(void *ctx);

/* The selector the planner built for the key check (for_keys) or for
 * --check-hop, or NULL before the warmup loaded. */
const int64_t *svs_host_check_selector(const SvsHost *h, int for_keys);

/* The router's host-tool binding: get_usage and feedback, answered over
 * this host's transport. */
int svs_host_tool_claims(JsonStr name);
void svs_host_tool(void *ctx, JsonRpcReq *req, Strbuf *out);

#endif /* SKYTALE_SVS_HOST_NET_H */
