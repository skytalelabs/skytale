/*
 * skytale, the open half: the MCP stdio server and the
 * command-line modes, with every key, file and connection in this process
 * and the dataset-specific logic in the sandboxed planner (svs_host.h).
 */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "auto_update.h"
#include "client_config.h"
#include "client_paths.h"
#include "client_process_env.h"
#include "device_id.h"
#include "dump_guard.h"
#include "egress_policy_env.h"
#include "install_uuid.h"
#include "keys_hash_cache.h"
#include "self_update.h"
#include "snapshot_pubkey.h"
#include "svs_host_main.h"
#include "uninstall.h"

#include "client_product.h"
#include "svs_host_modes.h"
#include "svs_host_net.h"
#include "svs_mcp_router.h"

#define PRODUCT CLIENT_PRODUCT_SVS
/* The updater and the releases allowlist accept only SKYTALE_PRODUCT's
 * release, so a host built without it would refuse its own update check. */
_Static_assert(SKYTALE_PRODUCT == PRODUCT, "build with -DSKYTALE_PRODUCT=CLIENT_PRODUCT_SVS");

/* The one server the scanner talks to. No flag, config line or variable
 * changes it. */
#define SVS_SERVER_URL "https://api.skytalelabs.com"

/* Config and data dir into the process identity, with SVS_SERVER_URL. */
static void load_settings(const char *home, const char *env_api_key, ClientConfig *cfg,
                          SvsHost *h) {
    char data_dir[sizeof h->identity.data_dir];
    (void)snprintf(data_dir, sizeof(data_dir), "%s/data", home);
    client_config_load(home, cfg);
    client_identity_set_paths(&h->identity, data_dir, SVS_SERVER_URL,
                              client_config_api_key(cfg, env_api_key));
    if (!h->identity.api_key[0])
        (void)fprintf(stderr, "skytale: warning: no API key in SKYTALE_API_KEY or %s, "
                        "server requests will fail\n", client_config_path(CLIENT_PRODUCT_SVS));
}


int svs_host_published_release(void *ctx, const char *platform, char *out, size_t out_len) {
    const SvsUpdateProc *u = ctx;
    char url[600];
    self_update_url(client_product_name(PRODUCT), platform, url, sizeof(url));
    EgressRequest req = {0};
    req.url = url;
    req.timeout_s = 3;
    CurlBuf resp;
    CURLcode res = u->perform(&req, &resp);
    if (res != CURLE_OK || resp.http_code < 200 || resp.http_code >= 300 || !resp.data) {
        curlbuf_free(&resp);
        return -1;
    }
    self_update_release_from_body((const char *)resp.data, resp.len, out, out_len);
    curlbuf_free(&resp);
    return out[0] ? 0 : -1;
}

int svs_host_search_usable(const SvsHost *h) {
    return h->warmup.loaded && !version_compat_check_refused(&h->warmup.compat);
}

/* A client with no loaded index, or one the server refuses, updates in the
 * foreground: a background install would leave it broken meanwhile. */
static void start_auto_update(SvsHost *h, const SvsUpdateProc *up, int enabled) {
    int usable = svs_host_search_usable(h);
    AutoUpdateDeps deps = auto_update_process_deps(&up->proc, svs_host_published_release,
                                                   svs_host_now_ms);
    (void)auto_update_start(&h->auto_update, up->proc.exe_dir, enabled, usable, &deps);
}

/* ---------------------------------------------------------------- MCP */

static int forward_to_planner(void *ctx, const char *line, size_t len, Strbuf *out, char *err,
                              size_t err_cap) {
    SvsHost *h = ctx;
    const PlannerCallRequest req = {line, len, (uint8_t)auto_update_pending(&h->auto_update)};
    const PlannerCallReply reply = {out, err, err_cap};
    return planner_caller_call(&h->caller, &req, &reply);
}

static int router_ensure_keys(void *ctx, char *err, size_t err_len) {
    return keys_lifecycle_ensure(svs_host_keys(ctx), err, err_len);
}

static int router_send_keys(void *ctx) {
    return keys_lifecycle_send(svs_host_keys(ctx));
}

static const char *router_index_error(void *ctx) {
    SvsHost *h = ctx;
    return svs_host_require_index(h) == 0 ? NULL : h->index_error;
}

/* Bound per line: key state, the update flag and the served snapshot all
 * change mid-session (a /hop 409 refetches /snapshot). */
static SvsRouter bind_router(SvsHost *h) {
    char pk_path[600];
    (void)snprintf(pk_path, sizeof(pk_path), "%s/private_ctx.bin", h->identity.data_dir);
    struct stat st;
    KeysHashCache cache;
    keys_hash_cache_init(&cache, h->identity.data_dir);
    SnapshotProvenance source;
    (void)snapshot_state_provenance_copy(&h->snapshot, &source);
    return (SvsRouter){
        .data_source = source,
        .ledger = h->ledger,
        .data_dir = h->identity.data_dir, .has_private_key = stat(pk_path, &st) == 0,
        .keys_hash_cached = h->identity.keys_hash[0] != '\0',
        .keys_uploaded = keys_hash_cache_exists(&cache),
        .update_pending = auto_update_pending(&h->auto_update), .version = svs_host_version(),
        .host_tools = h->host_tools, .last_error = h->last_error,
        .probe_up = svs_host_probe_up, .now_ms = svs_host_now_ms,
        .ensure_keys = router_ensure_keys, .send_keys = router_send_keys,
        .host_claims = svs_host_tool_claims, .host_tool = svs_host_tool,
        .index_error = router_index_error,
        .forward = forward_to_planner, .ctx = h};
}

static int run_mcp(SvsHost *h) {
    (void)setvbuf(stdin, NULL, _IONBF, 0);
    (void)fprintf(h->err, "skytale: MCP server ready\n");
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, stdin)) > 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) n--;
        if (n == 0) continue;
        SvsRouter r = bind_router(h);
        Strbuf out;
        sb_init(&out);
        svs_router_handle_line(&r, line, (size_t)n, &out);
        if (out.len) {
            (void)fwrite(out.buf, 1, out.len, h->out);
            (void)fflush(h->out);
        }
        sb_free(&out);
        auto_update_tick(&h->auto_update);
    }
    free(line);
    return 0;
}

/* The modes that run once the index is loaded. */
int svs_host_run_mode(SvsHost *h, const SvsCli *cli, SvsMode mode) {
    switch (mode) {
    case SVS_MODE_COMPAT: return svs_run_compat(h);
    case SVS_MODE_VERIFY: return svs_run_verify(h);
    case SVS_MODE_CHECK_HOP: return svs_run_check_hop(h, cli->check_hop);
    case SVS_MODE_AUDIT: return svs_run_audit(h, cli);
    case SVS_MODE_KNOWN_ANSWERS: return svs_run_known_answers(h);
    case SVS_MODE_MCP: return run_mcp(h);
    default:
        (void)fprintf(h->err, "%s: unknown mode\n", client_product_name(PRODUCT));
        return 1;
    }
}

/* Planner up and the index through to it. */
static int start_search(SvsHost *h, const SvsCli *cli, const char *exe_dir) {
    char planner[1200], canonical[PATH_MAX];
    svs_host_planner_path(exe_dir, planner, sizeof(planner));
    /* The sandbox profile names the planner by its real path: through a
     * symlinked directory (macOS /var, /tmp) it would refuse to run it. */
    if (realpath(planner, canonical)) (void)snprintf(planner, sizeof(planner), "%s", canonical);
    if (svs_host_start_planner(h, planner) != 0) {
        (void)fprintf(h->err, "skytale: cannot start the planner at %s\n", planner);
        return 1;
    }
    if (!cli->offline) {
        (void)svs_host_load_index(h);
        /* Once, here: the session is pinned to one snapshot, so a check
         * per audit would put a request on the release site for every
         * file a user scans. */
        h->ledger = svs_host_check_ledger(h);
    }
    return 0;
}

/* Everything after the host exists: its identity, the egress policy, then
 * the one mode. */
static int run_host(SvsHost *h, const SvsCli *cli, SvsMode mode, const ClientProcessEnv *env,
                    char *argv[], char *envp[]) {
    const char *product = client_product_name(PRODUCT);
    char home[512], exe_dir[512] = {0};
    client_resolve_skytale_home(env->skytale_home, env->home, product, home, sizeof(home));
    ClientConfig cfg;
    load_settings(home, env->api_key, &cfg, h);
    h->offline = cli->offline;
    h->snapshot_pubkey = SKYTALE_SNAPSHOT_PUBKEY_PEM;
    /* The directory just resolved is the one removed, so a SKYTALE_HOME
     * install uninstalls itself rather than ~/.<product>. */
    if (mode == SVS_MODE_UNINSTALL) return uninstall_from_env(product, home, env, h->out);
    if (mode == SVS_MODE_REPAIR) return svs_run_repair(h->identity.data_dir);
    if (install_uuid_resolve(cfg.uuid, h->identity.data_dir, h->entropy,
                             h->identity.uuid, sizeof(h->identity.uuid), h->err) != 0)
        return 1;
    uint32_t jitter_seed = 0;
    if (h->entropy((unsigned char *)&jitter_seed, sizeof(jitter_seed)) != 0) return 1;
    const EgressPolicyEnv policy = egress_policy_env_from_process(jitter_seed);
    if (svs_host_init(h, &policy) != 0) return 1;
    int rc;
    if (mode == SVS_MODE_REFRESH_KEYS) {
        rc = svs_run_refresh_keys(h);
    } else if (mode == SVS_MODE_USAGE) {
        egress_global_init();
        rc = usage_cli(&h->usage);
    } else {
        client_resolve_exe_dir(home, exe_dir, sizeof(exe_dir));
        rc = start_search(h, cli, exe_dir);
        if (rc == 0) {
            const SvsUpdateProc up = {{product, h->identity.data_dir, exe_dir, argv, envp, h->err},
                                   h->perform};
            int quiet = cli->offline;
            start_auto_update(h, &up, auto_update_enabled(env->no_update, cfg.auto_update) && !quiet);
            rc = svs_host_run_mode(h, cli, mode);
        }
        planner_link_stop(&h->link);
    }
    egress_global_cleanup();
    return rc;
}

int svs_host_main_run(int argc, char *argv[], char *envp[], SvsPerform perform,
                      InstallUuidEntropy entropy) {
    SvsCli cli;
    svs_cli_parse(argc, argv, &cli);
    if (svs_cli_early_exit(&cli, svs_host_version())) return 0;
    SvsMode mode = svs_cli_mode(&cli);
    const ClientProcessEnv env = client_process_env_from_process();
    if (mode == SVS_MODE_SETUP) return svs_run_setup(device_id_username(env.user, env.logname));
    char cli_err[128];
    if (svs_cli_validate(&cli, cli_err, sizeof(cli_err)) != 0) {
        (void)fprintf(stderr, "%s\n", cli_err);
        return 1;
    }
    SvsHost *h = calloc(1, sizeof(*h));
    if (!h) return 1;
    /* The original descriptors, before any library init can disturb stdio. */
    h->out = fdopen(dup(STDOUT_FILENO), "w");
    h->err = fdopen(dup(STDERR_FILENO), "w");
    h->perform = perform;
    h->entropy = entropy;
    int rc = run_host(h, &cli, mode, &env, argv, envp);
    (void)fclose(h->out);
    (void)fclose(h->err);
    free(h);
    return rc;
}

/* The hardening sits here rather than in main(): this is the first
 * statement of the run in every build, and the harness builds (which
 * compile main out) reach it too, so the guard is exercised by the host
 * tests instead of only by the shipped binary. */
int svs_host_main_entry(int argc, char *argv[], char *envp[]) {
    (void)dump_guard_apply();  /* before any key material can exist to dump */
    return svs_host_main_run(argc, argv, envp, egress_perform, install_uuid_urandom);
}

#ifndef SKYTALE_NO_MAIN
int main(int argc, char *argv[], char *envp[]) {
    return svs_host_main_entry(argc, argv, envp);
}
#endif
