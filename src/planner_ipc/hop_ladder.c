/* See hop_ladder.h. */
#include "hop_ladder.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hop_rate_limit.h"
#include "hop_transient.h"

typedef struct {
    int active;
    int posted;                 /* a transfer is on the wire for this slot */
    int waiting;                /* sealed, held back for room on the wire */
    int ready;                  /* settled; waiting to be handed back */
    uint32_t hop_id;
    uint8_t *ct;
    size_t ct_len;
    CurlBuf resp;
    long start_ms;
    uint32_t attempts;
    int drift_retries, transient, decrypt_retries;
    long transient_waited_ms;   /* what the 0/502/503/504 waits cost this hop */
    int rate_retries;           /* 429s waited out */
    long rate_waited_ms;        /* what those waits cost this hop */
    unsigned keys_epoch;               /* the key upload generation this post saw */
    uint8_t status;
    int32_t http_code;
    char err[HOP_LADDER_ERR_CAP];
    int64_t vec[VEC_LEN];
} HopSlot;

struct HopLadder {
    HopLadderDeps d;
    HopSlot slots[HOP_LADDER_SLOTS];
    unsigned keys_epoch;               /* bumped by each key upload that ran */
    int keys_ready;                    /* ensure_keys passed since the ladder was idle */
    /* A hop was refused for rate. Outlives each call on purpose: the key's
     * ceiling does, and an audit submits one call per pin. */
    int throttled;
};

HopLadder *hop_ladder_new(const HopLadderDeps *deps) {
    HopLadder *l = calloc(1, sizeof(*l));
    if (l) l->d = *deps;
    return l;
}

static void release(HopLadder *l, HopSlot *s) {
    if (s->ct) l->d.free_sealed(l->d.ctx, s->ct);
    free(s->resp.data);
    s->ct = NULL;
    s->active = s->posted = s->waiting = s->ready = 0;
}


static void clear_resp(HopSlot *s) {
    free(s->resp.data);
    memset(&s->resp, 0, sizeof(s->resp));
}

/* Settle the hop without a page. */
static void fail(HopSlot *s, uint8_t status, long code, const char *msg) {
    s->status = status;
    s->http_code = (int32_t)code;
    (void)snprintf(s->err, sizeof(s->err), "%s", msg);
    s->ready = 1;
    s->posted = 0;
}

static void fail_reply(HopLadder *l, HopSlot *s, long code, const char *fallback) {
    char msg[HOP_LADDER_ERR_CAP];
    const HopReply reply = {s->resp.data, s->resp.len, code, fallback};
    l->d.describe(l->d.ctx, &reply, msg, sizeof(msg));
    fail(s, PLANNER_HOP_FAILED, code, msg);
}

/* Stale keys: one upload, then repost.
 * 1 when the hop should be posted again; 0 when it has settled. */
static int recover_keys(HopLadder *l, HopSlot *s) {
    if (s->drift_retries > 0) {
        fail_reply(l, s, HOP_LADDER_KEYS_STALE, "snapshot drift unresolved");
        return 0;
    }
    s->drift_retries++;
    /* Single flight: another hop that failed the same way already ran the
     * upload since this one was posted. */
    if (s->keys_epoch != l->keys_epoch) return 1;
    char why[HOP_LADDER_ERR_CAP] = "";
    if (l->d.resend_keys(l->d.ctx, why, sizeof(why)) != 0) {
        /* The upload's own refusal outranks the status that asked for it: a
         * uuid the server will not take is cured in the config file, and
         * "key upload failed (HTTP 410)" sends the reader to the hop. */
        if (why[0]) fail(s, PLANNER_HOP_FAILED, HOP_LADDER_KEYS_STALE, why);
        else fail_reply(l, s, HOP_LADDER_KEYS_STALE, "key upload failed");
        return 0;
    }
    l->keys_epoch++;
    return 1;
}

/* Spend the wait a plan allowed -- the one the server named, else the
 * caller's jittered schedule -- and charge it to `waited_ms`. 1 when the
 * hop may be posted again, 0 when the wait carried it past its deadline
 * and the caller has already given up on it. */
static int wait_out(HopLadder *l, HopSlot *s, long wait_ms, int attempt, long *waited_ms) {
    long before = l->d.now_ms(l->d.ctx);
    if (wait_ms > 0) l->d.sleep_ms(l->d.ctx, (int)wait_ms);
    else l->d.backoff(l->d.ctx, attempt);
    *waited_ms += l->d.now_ms(l->d.ctx) - before;
    return l->d.now_ms(l->d.ctx) - s->start_ms <= HOP_LADDER_DEADLINE_MS;
}

/* 0 / 502 / 503 / 504: the service is busy, not the selector wrong. Wait
 * and repost within the bounds hop_transient.h sets. */
static int retry_transient(HopLadder *l, HopSlot *s, long code) {
    const HopWaitPlan plan = hop_transient_plan(s->transient, s->transient_waited_ms,
                                                s->resp.retry_after_s);
    if (plan.retry &&
        wait_out(l, s, plan.wait_ms, s->transient++, &s->transient_waited_ms))
        return 1;
    fail_reply(l, s, code, "server error");
    return 0;
}

/* 429: the server is shedding a burst. Wait out the Retry-After it named,
 * or back off with jitter when it named none, and repost the same selector
 * within the bounds hop_rate_limit.h sets. */
static int retry_rate_limited(HopLadder *l, HopSlot *s, long code) {
    const HopRateLimitAsk ask = {
        .retries = s->rate_retries, .waited_ms = s->rate_waited_ms,
        .retry_after_s = s->resp.retry_after_s,
        .body = s->resp.data, .len = s->resp.len};
    const HopRateLimitPlan plan = hop_rate_limit_plan(&ask);
    if (plan.retry) {
        l->throttled = 1;
        if (wait_out(l, s, plan.wait_ms, s->rate_retries++, &s->rate_waited_ms)) return 1;
    }
    fail_reply(l, s, code, "rate limit");
    return 0;
}

/* Judge a reply that is not an answer. 1 when the hop should be posted
 * again (any backoff or recovery already done); 0 when it has settled. */
static int judge_failure(HopLadder *l, HopSlot *s, long code) {
    if (code == 429) return retry_rate_limited(l, s, code);
    if (code == HOP_LADDER_KEYS_STALE) return recover_keys(l, s);
    /* The answer came from another snapshot than the planner's tables were
     * built for; those cannot be swapped under the running call. */
    if (code == HOP_LADDER_SNAPSHOT_CHANGED) {
        fail_reply(l, s, code, "snapshot changed");
        return 0;
    }
    if (hop_transient_is_code(code)) return retry_transient(l, s, code);
    fail_reply(l, s, code, code >= 500 ? "server error" : "request rejected");
    return 0;
}

/* Put the slot's ciphertext on the wire, retrying a post that never started
 * as the transient failure it is. */
static void post_slot(HopLadder *l, int idx) {
    HopSlot *s = &l->slots[idx];
    for (;;) {
        clear_resp(s);
        s->keys_epoch = l->keys_epoch;
        s->attempts++;
        if (l->d.post(l->d.ctx, idx, s->ct, s->ct_len, &s->resp) == 0) {
            s->posted = 1;
            return;
        }
        s->posted = 0;
        if (!judge_failure(l, s, 0)) return;
    }
}

static int on_wire(const HopLadder *l) {
    int n = 0;
    for (int i = 0; i < HOP_LADDER_SLOTS; i++) n += l->slots[i].posted;
    return n;
}

/* Transfers this ladder may have in flight: every slot, until a hop was
 * refused for rate. The planner's window is unchanged -- a hop over the cap
 * is still accepted, it just waits for the wire instead of being refused. */
static int wire_cap(const HopLadder *l) {
    return hop_rate_limit_slots(HOP_LADDER_SLOTS, l->throttled);
}

/* Post the slot, or hold it back for room on the wire. */
static void start_or_wait(HopLadder *l, int idx) {
    if (on_wire(l) >= wire_cap(l)) {
        l->slots[idx].waiting = 1;
        return;
    }
    l->slots[idx].waiting = 0;
    post_slot(l, idx);
}

/* Fill the wire from the hops held back for it. */
static void start_waiting(HopLadder *l) {
    for (int i = 0; i < HOP_LADDER_SLOTS && on_wire(l) < wire_cap(l); i++) {
        if (!l->slots[i].active || !l->slots[i].waiting) continue;
        l->slots[i].waiting = 0;
        post_slot(l, i);
    }
}

int hop_ladder_submit(HopLadder *l, uint32_t hop_id, const int64_t *sel, uint32_t sel_len) {
    int idx = -1;
    for (int i = 0; i < HOP_LADDER_SLOTS; i++) {
        if (l->slots[i].active && l->slots[i].hop_id == hop_id) return -2;
        if (!l->slots[i].active && idx < 0) idx = i;
    }
    if (idx < 0) return -1;
    HopSlot *s = &l->slots[idx];
    memset(s, 0, sizeof(*s));
    s->active = 1;
    s->hop_id = hop_id;
    s->start_ms = l->d.now_ms(l->d.ctx);
    char err[HOP_LADDER_ERR_CAP] = {0};
    if (sel_len != (uint32_t)VEC_LEN) {
        fail(s, PLANNER_HOP_FAILED, 0, "selector has the wrong length");
    } else if (!l->keys_ready && l->d.ensure_keys(l->d.ctx, err, sizeof(err)) != 0) {
        fail(s, PLANNER_HOP_NO_KEYS, 0, err[0] ? err : "encryption keys are not ready");
    } else {
        l->keys_ready = 1;
        s->ct = l->d.seal(l->d.ctx, sel, VEC_LEN, &s->ct_len);
        if (!s->ct) fail(s, PLANNER_HOP_FAILED, 0, "selector could not be encrypted");
        else start_or_wait(l, idx);
    }
    return 0;
}

int hop_ladder_pending(const HopLadder *l) {
    int n = 0;
    for (int i = 0; i < HOP_LADDER_SLOTS; i++) n += l->slots[i].active;
    return n;
}

/* A 2xx: decrypt it, or spend the one extra attempt on a body that will
 * not. */
static void settle_ok(HopLadder *l, int idx) {
    HopSlot *s = &l->slots[idx];
    if (l->d.open(l->d.ctx, s->resp.data, s->resp.len, s->vec) == 0) {
        s->status = PLANNER_HOP_OK;
        s->http_code = (int32_t)s->resp.http_code;
        s->err[0] = '\0';
        s->ready = 1;
        s->posted = 0;
        return;
    }
    if (s->decrypt_retries == 0) {
        s->decrypt_retries++;
        l->d.backoff(l->d.ctx, 1);
        post_slot(l, idx);
        return;
    }
    fail_reply(l, s, s->resp.http_code, "response could not be decrypted");
}

static void complete(HopLadder *l, int idx) {
    HopSlot *s = &l->slots[idx];
    s->posted = 0;
    long code = s->resp.http_code;
    if (code >= 200 && code < 300) {
        settle_ok(l, idx);
    } else if (judge_failure(l, s, code)) {
        post_slot(l, idx);
    }
}

static int take_ready(HopLadder *l, HopLadderDone *out) {
    for (int i = 0; i < HOP_LADDER_SLOTS; i++) {
        HopSlot *s = &l->slots[i];
        if (!s->active || !s->ready) continue;
        out->hop_id = s->hop_id;
        out->status = s->status;
        out->http_code = s->http_code;
        out->attempts = s->attempts;
        memcpy(out->err, s->err, sizeof(out->err));
        if (s->status == PLANNER_HOP_OK) memcpy(out->vec, s->vec, sizeof(out->vec));
        release(l, s);
        if (!hop_ladder_pending(l)) l->keys_ready = 0;
        return 1;
    }
    return 0;
}

int hop_ladder_poll(HopLadder *l, HopLadderDone *out, long wait_ms) {
    start_waiting(l);
    if (take_ready(l, out)) return 1;
    int slot;
    if (l->d.inflight(l->d.ctx) > 0 && l->d.next(l->d.ctx, &slot, wait_ms) &&
        slot >= 0 && slot < HOP_LADDER_SLOTS && l->slots[slot].posted)
        complete(l, slot);
    return take_ready(l, out);
}

void hop_ladder_drop_all(HopLadder *l) {
    l->d.abandon(l->d.ctx);
    for (int i = 0; i < HOP_LADDER_SLOTS; i++)
        if (l->slots[i].active) release(l, &l->slots[i]);
    l->keys_ready = 0;
}
