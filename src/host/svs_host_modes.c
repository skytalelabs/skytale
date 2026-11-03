/* See svs_host_modes.h. */
#include "svs_host_modes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "device_id.h"
#include "hop_probe.h"
#include "hop_transport.h"
#include "json_scan.h"
#include "json_walk.h"
#include "keys_hash_cache.h"
#include "machine_id.h"
#include "mcp_response.h"
#include "snapshot_ledger.h"
#include "svs_host_net.h"
#include "warmup_cache.h"
#include "warmup_fetch.h"

/* ------------------------------------------------------------- setup */

int svs_run_setup(const char *user) {
    char device_id[65];
    device_id_compute(device_id, machine_id_read, user);
    printf("%s\n", device_id);
    return 0;
}

int svs_run_repair(const char *data_dir) {
    (void)fprintf(stderr, "Clearing the cached index...\n");
    warmup_cache_repair_dir(data_dir);
    (void)fprintf(stderr, "Cache cleared. The index downloads again when the scanner next starts.\n");
    return 0;
}

/* ---------------------------------------------------------- key modes */

/* keys_lifecycle_ensure with its failure (it always says why) on stderr.
 * `prefix` names the mode. */
static int ensure_keys_or_report(SvsHost *h, const char *prefix) {
    char msg[256] = {0};
    if (keys_lifecycle_ensure(svs_host_keys(h), msg, sizeof(msg)) == 0) return 0;
    (void)fprintf(h->err, "%s%s\n", prefix, msg);
    return -1;
}

/* Dropping the private key and the keys-hash cache makes ensure regenerate
 * and re-upload from a clean slate: the 410 recovery path, forced. */
int svs_run_refresh_keys(SvsHost *h) {
    char path[600];
    (void)snprintf(path, sizeof(path), "%s/private_ctx.bin", h->identity.data_dir);
    unlink(path);
    KeysHashCache cache;
    keys_hash_cache_init(&cache, h->identity.data_dir);
    keys_hash_cache_clear(&cache);
    if (ensure_keys_or_report(h, "skytale: refresh-keys failed: ") != 0)
        return 1;
    (void)fprintf(h->err, "Encryption keys regenerated and uploaded.\n");
    return 0;
}

int svs_run_verify(SvsHost *h) {
    if (ensure_keys_or_report(h, "verify failed: ") != 0) return 1;
    if (keys_lifecycle_send(svs_host_keys(h)) != 0) {
        (void)fprintf(h->err, "verify failed: %s\n",
                h->last_error[0] ? h->last_error : "key upload failed");
        return 1;
    }
    (void)fprintf(h->out, "verify ok\n");
    return 0;
}

int svs_run_compat(SvsHost *h) {
    const VersionCompatCheck *c = &h->warmup.compat;
    if (!c->checked)
        (void)fprintf(h->out, "unknown: /snapshot unreachable\n");
    else
        (void)fprintf(h->out, "%s: %s\n", c->verdict.code == COMPAT_OK ? "compatible" : "incompatible",
                c->verdict.detail);
    warmup_fetch_print_last_update_event(h->identity.data_dir, h->out);
    return c->checked && c->verdict.code == COMPAT_OK ? 0 : 1;
}

static int hop_fetch_bytes(void *ctx, const uint8_t *ct, size_t ct_len, uint8_t **out,
                           size_t *out_len) {
    return hop_transport_fetch((HopTransport *)ctx, ct, ct_len, out, out_len);
}

int svs_run_check_hop(SvsHost *h, int rounds) {
    if (ensure_keys_or_report(h, "") != 0) return 1;
    const int64_t *sel = svs_host_check_selector(h, 0);
    if (!sel) {
        (void)fprintf(h->err, "check-hop: the index is not loaded\n");
        return 1;
    }
    int pass = 0, fail = 0;
    for (int r = 1; r <= rounds; r++) {
        HopRoundtrip rt = hop_probe(sel, HOP_ROUNDTRIP_MIN_ZEROS, hop_fetch_bytes, &h->hop);
        char line[128];
        hop_probe_line(&rt, r, line, sizeof(line));
        (void)fprintf(h->out, "%s\n", line);
        if (rt.stage == HOP_ROUNDTRIP_OK) pass++; else fail++;
    }
    (void)fprintf(h->out, "check-hop: %d passed, %d failed out of %d\n", pass, fail, rounds);
    return fail > 0 ? 1 : 0;
}

/* -------------------------------------------------------------- audit */

static int read_all(const char *path, Strbuf *sb) {
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
    if (!f) return 0;
    char chunk[8192];
    size_t got;
    while ((got = fread(chunk, 1, sizeof(chunk), f)) > 0) sb_add(sb, chunk, got);
    int ok = !ferror(f);
    if (f != stdin) (void)fclose(f);
    return ok;
}

/* The planner's planner/audit_cli request for this file: the same arguments
 * the audit tool takes, plus the output format the command line asked for. */
static void audit_request(Strbuf *req, const Strbuf *manifest, const char *path, const SvsCli *cli) {
    const char *slash = strrchr(path, '/');
    const char *name = strcmp(path, "-") == 0 ? "" : slash ? slash + 1 : path;
    sb_adds(req, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"planner/audit_cli\",\"params\":"
                 "{\"name\":\"audit\",\"arguments\":{\"manifest\":");
    json_emit_str(req, manifest->buf ? manifest->buf : "", manifest->len);
    sb_adds(req, ",\"filename\":");
    json_emit_cstr(req, name);
    sb_adds(req, cli->sarif ? ",\"format\":\"sarif\"" : cli->json ? ",\"format\":\"json\"" : ",\"format\":\"text\"");
    sb_adds(req, "}}}");
}

/* {"exit_code":N,"report":"..."} -> the report on stdout, N returned; 1
 * when the answer is not that shape. */
static int print_cli_answer(FILE *out, const Strbuf *doc_text) {
    JsonStr doc = {doc_text->buf, doc_text->len}, code, report;
    int64_t n = 1;
    if (!json_walk_find(doc, "exit_code", &code) || !json_parse_int(code.ptr, code.ptr + code.len, &n) ||
        !json_walk_find(doc, "report", &report) || report.len < 2 || report.ptr[0] != '"')
        return -1;
    char *text = json_str_dup((JsonStr){report.ptr + 1, report.len - 2});
    (void)fprintf(out, "%s\n", text);
    free(text);
    return (int)n;
}

/* One command-line method through the planner: its report on stdout and
 * the status it named, or SVS_EXIT_INCOMPLETE with `what` on stderr when
 * the planner died or did not answer that shape -- a run that produced no
 * report is not a finding. The audit and the known-answer checks differ in
 * the request they send and nowhere else. */
static int run_cli_method(SvsHost *h, const Strbuf *req, const char *what) {
    Strbuf resp, text;
    sb_init(&resp); sb_init(&text);
    char err[256];
    int rc = SVS_EXIT_INCOMPLETE;
    const PlannerCallRequest call = {req->buf, req->len,
                                     (uint8_t)auto_update_pending(&h->auto_update)};
    const PlannerCallReply reply = {&resp, err, sizeof(err)};
    if (planner_caller_call(&h->caller, &call, &reply) != 0) {
        (void)fprintf(h->err, "%s failed: %s\n", what, err);
        goto done;
    }
    sb_cstr(&resp);
    int code = mcp_result_text(&resp, &text) ? print_cli_answer(h->out, &text) : -1;
    if (code < 0) {
        (void)fprintf(h->err, "%s failed: %s\n", what, resp.buf);
        goto done;
    }
    rc = code;
done:
    sb_free(&resp); sb_free(&text);
    return rc;
}

/* The same sentence the MCP answers carry, said on the command line too:
 * a report read without it looks independently corroborated. A
 * machine-readable report (--json, --sarif) takes it on stderr instead,
 * because a trailing sentence would make the document unparseable and
 * dropping it is not the alternative. */
static void print_ledger_note(SvsHost *h, const SvsCli *cli) {
    const char *note = snapshot_ledger_note(h->ledger);
    if (note) (void)fprintf(cli->json || cli->sarif ? h->err : h->out, "%s\n", note);
}

int svs_run_audit(SvsHost *h, const SvsCli *cli) {
    /* The index first, as the MCP tools do (svs_mcp_router index_error):
     * without one every pin can only error, and a large manifest did not
     * even get that far -- the planner built a hop body the egress guard
     * aborted the process over (project-er59sg). */
    if (svs_host_require_index(h) != 0) {
        (void)fprintf(h->err, "%s\n", h->index_error);
        return SVS_EXIT_INCOMPLETE;
    }
    Strbuf manifest, req;
    sb_init(&manifest); sb_init(&req);
    int rc = SVS_EXIT_INCOMPLETE;
    if (!read_all(cli->audit, &manifest)) {
        (void)fprintf(h->err, "cannot read %s\n", cli->audit);
        goto done;
    }
    audit_request(&req, &manifest, cli->audit, cli);
    rc = run_cli_method(h, &req, "audit");
    print_ledger_note(h, cli);
done:
    sb_free(&manifest); sb_free(&req);
    return rc;
}

int svs_run_known_answers(SvsHost *h) {
    Strbuf req;
    sb_init(&req);
    sb_adds(&req, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"planner/known_answers\","
                  "\"params\":{}}");
    int rc = run_cli_method(h, &req, "known-answers");
    sb_free(&req);
    return rc;
}
