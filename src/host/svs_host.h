/* The scanner's open half, as one value: everything that touches your keys,
 * your files or the network.
 *
 * `skytale` is two executables. This one (the host)
 * holds the API key, the encryption keys and every connection, and is the
 * source you compile. The other (the planner) holds the dataset-specific
 * logic; it is started in a sandbox (planner_sandbox.h) and can only ask
 * the host, over planner_pipe.h, to encrypt and send selectors it names
 * and to hand back what returns. This header is the host's state and
 * the wiring between its modules; what each module does is in its own header.
 *
 * The planner is looked up as `skytale-planner` beside this executable, else
 * in the lib/ folder beside it.
 */
#ifndef SKYTALE_SVS_HOST_H
#define SKYTALE_SVS_HOST_H

#include <stddef.h>
#include <stdio.h>

#include "auto_update.h"
#include "backoff_delay.h"
#include "client_identity.h"
#include "egress_policy_env.h"
#include "feedback_tool.h"
#include "hop_ladder.h"
#include "hop_transport.h"
#include "http_egress.h"
#include "install_uuid.h"
#include "keys_lifecycle.h"
#include "planner_call.h"
#include "planner_link.h"
#include "snapshot_ledger.h"
#include "snapshot_state.h"
#include "timing_clock.h"
#include "usage_tool.h"
#include "warmup_load.h"

#define SVS_PLANNER_NAME "skytale-planner"
#define SVS_HOST_TOOLS_CAP 2048

/* One transfer; egress_perform in the shipped host. The host's own GETs and
 * the key upload go through it, so a caller may supply its own. */
typedef CURLcode (*SvsPerform)(const EgressRequest *req, CurlBuf *resp);

typedef struct {
    ClientIdentity identity;    /* paths, server url, api key, install uuid */
    char last_error[512];       /* the transport leaves its reason here */
    char index_error[WARMUP_LOAD_TEXT_CAP];  /* why a tool got no index, for the user */
    FILE *out;                  /* the original stdout, before any library init */
    FILE *err;                  /* the original stderr */
    UsageToolDeps usage;        /* the allowance readout over this host's transport */
    FeedbackToolDeps feedback;  /* the feedback post over this host's transport */
    char host_tools[SVS_HOST_TOOLS_CAP];  /* get_usage's and feedback's tools/list entries */
    SnapshotState snapshot;
    /* Whether the snapshot this session is pinned to has a verified
     * public record. Decided once, after the index loads. */
    SnapshotLedgerVerdict ledger;
    /* The key that record must verify under: SKYTALE_SNAPSHOT_PUBKEY_PEM,
     * set where the host is composed, so nothing below here reaches for a
     * compiled-in constant of its own. */
    const char *snapshot_pubkey;
    HopTransport hop;
    BackoffDelay backoff;
    WarmupFetch warmup;
    TimingClock timing;
    EgressMulti *multi;         /* the ladder's concurrent transfers */
    PlannerLink link;
    HopLadder *ladder;
    PlannerCaller caller;
    AutoUpdate auto_update;
    EgressPolicyEnv policy;
    SvsPerform perform;         /* NULL until svs_host_init: egress_perform */
    InstallUuidEntropy entropy; /* NULL until svs_host_init: install_uuid_urandom */
    int offline;                /* --offline: the egress policy refuses every request */
} SvsHost;

#endif /* SKYTALE_SVS_HOST_H */
