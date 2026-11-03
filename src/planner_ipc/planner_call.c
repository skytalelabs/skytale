/* See planner_call.h. */
#include "planner_call.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LADDER_TICK_MS 20

typedef struct {
    uint32_t call_id;
    uint32_t hops;              /* asked for so far */
    int finished;
    int drifted;                /* the snapshot changed under the call */
    int closed;                 /* the planner's pipe closed under the call */
    Strbuf *out;
    char *err;
    size_t err_cap;
} CallState;

void planner_caller_init(PlannerCaller *c, PlannerLink *link, HopLadder *ladder) {
    memset(c, 0, sizeof(*c));
    c->link = link;
    c->ladder = ladder;
    c->hop_cap = PLANNER_CALL_HOP_CAP;
}

static int refuse(CallState *st, const char *why) {
    (void)snprintf(st->err, st->err_cap, "%s", why);
    return -1;
}

static int answer_failed(const PlannerCaller *c, uint32_t hop_id, const char *why) {
    PlannerHopDone d = {.hop_id = hop_id, .status = PLANNER_HOP_FAILED, .err = why};
    return planner_send_hop_done(c->link->proc.to_planner, &d);
}

/* Take a hop the planner asked for. -1 when the planner broke the rules. */
static int serve_hop(PlannerCaller *c, CallState *st, uint32_t hop_id, const int64_t *sel,
                     uint32_t sel_len) {
    if (st->hops >= c->hop_cap) {
        char why[128];
        (void)snprintf(why, sizeof(why), "hop limit reached: one call may use %u hops",
                       (unsigned)c->hop_cap);
        return answer_failed(c, hop_id, why) == 0 ? 0 : refuse(st, "planner pipe write failed");
    }
    st->hops++;
    int rc = hop_ladder_submit(c->ladder, hop_id, sel, sel_len);
    if (rc == -2) return refuse(st, "planner reused a hop id that is still in flight");
    if (rc == -1 && answer_failed(c, hop_id, "too many hops in flight") != 0)
        return refuse(st, "planner pipe write failed");
    return 0;
}

/* A 409 says the planner's tables no longer match the server's snapshot.
 * Reloading them under the running call would free the tables its sessions
 * point into, so the call ends here and the restart loads the new snapshot. */
static int send_done(PlannerCaller *c, CallState *st, const HopLadderDone *h) {
    if (h->http_code == HOP_LADDER_SNAPSHOT_CHANGED) {
        st->drifted = 1;
        return refuse(st, "the index changed during this call");
    }
    PlannerHopDone d = {
        .hop_id = h->hop_id, .status = h->status, .http_code = h->http_code,
        .attempts = h->attempts, .err = h->err,
        .vec_len = h->status == PLANNER_HOP_OK ? (uint32_t)VEC_LEN : 0,
        .vec = h->status == PLANNER_HOP_OK ? h->vec : NULL,
    };
    return planner_send_hop_done(c->link->proc.to_planner, &d) == 0
               ? 0 : refuse(st, "planner pipe write failed");
}

static int take_result(CallState *st, const PlannerFrame *f) {
    PlannerResult r;
    if (planner_parse_result(f, &r) != 0) return refuse(st, "planner sent a malformed result");
    if (r.call_id != st->call_id) return refuse(st, "planner answered a different call");
    sb_add(st->out, r.response, r.response_len);
    st->finished = 1;
    return 0;
}

static int handle_frame(PlannerCaller *c, CallState *st, const PlannerFrame *f) {
    if (f->type == PLANNER_RESULT) return take_result(st, f);
    PlannerHop h;
    if (f->type != PLANNER_HOP || planner_parse_hop(f, &h) != 0)
        return refuse(st, "planner sent a frame it should not have");
    return serve_hop(c, st, h.hop_id, h.sel, h.sel_len);
}

static int serve_queued(PlannerCaller *c, CallState *st) {
    QueuedHop q;
    while (planner_link_take_queued(c->link, &q)) {
        int rc = serve_hop(c, st, q.hop_id, q.sel, q.sel_len);
        free(q.sel);
        if (rc != 0) return rc;
    }
    return 0;
}

/* The planner's next frame if one arrives within timeout_ms. */
static int read_one(PlannerCaller *c, CallState *st, int timeout_ms) {
    PlannerFrame f;
    int got = planner_link_next_frame(c->link, &f, timeout_ms);
    if (got < 0) {
        st->closed = 1;
        return refuse(st, "planner stopped responding");
    }
    if (got == 0) return 0;
    int rc = handle_frame(c, st, &f);
    planner_frame_free(&f);
    return rc;
}

/* One turn: the planner's next frame if it has one, then a tick of the
 * transfers, answering whatever settled. */
static int step(PlannerCaller *c, CallState *st, HopLadderDone *done) {
    if (serve_queued(c, st) != 0) return -1;
    int busy = hop_ladder_pending(c->ladder) > 0;
    if (read_one(c, st, busy ? 0 : -1) != 0) return -1;
    if (st->finished) return 0;
    while (hop_ladder_pending(c->ladder) > 0 &&
           hop_ladder_poll(c->ladder, done, LADDER_TICK_MS))
        if (send_done(c, st, done) != 0) return -1;
    return 0;
}

static int run_call(PlannerCaller *c, CallState *st, const PlannerCallRequest *req) {
    st->err[0] = '\0';
    if (!c->link->alive) {
        (void)planner_link_restart(c->link);
        if (!c->link->alive) return refuse(st, "the planner is not running");
    }
    HopLadderDone done;
    int rc = planner_send_call(c->link->proc.to_planner, st->call_id, req->update_pending,
                               req->line, (uint32_t)req->len) == 0
                 ? 0 : refuse(st, "planner pipe write failed");
    while (rc == 0 && !st->finished) rc = step(c, st, &done);
    hop_ladder_drop_all(c->ladder);
    if (rc != 0) {
        st->out->len = 0;
        /* Reaped before the restart, so the message names the planner that
         * died and not the one that replaces it. */
        if (st->closed) {
            planner_link_stop(c->link);
            planner_exit_append(&c->link->last_exit, st->err, st->err_cap);
        }
        (void)planner_link_restart(c->link);
    }
    return rc;
}

int planner_caller_call(PlannerCaller *c, const PlannerCallRequest *req,
                        const PlannerCallReply *reply) {
    CallState st = {.call_id = ++c->next_call_id, .out = reply->out, .err = reply->err,
                    .err_cap = reply->err_cap};
    int rc = run_call(c, &st, req);
    /* The restart loaded the snapshot that replaced the old one mid-call,
     * so the same request runs once more from the start on it. */
    if (rc != 0 && st.drifted) {
        st = (CallState){.call_id = ++c->next_call_id, .out = reply->out, .err = reply->err,
                         .err_cap = reply->err_cap};
        rc = run_call(c, &st, req);
    }
    return rc;
}
