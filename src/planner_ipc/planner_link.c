/* See planner_link.h. */
#include "planner_link.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int start_thread_system(pthread_t *t, void *(*main)(void *), void *arg) {
    return pthread_create(t, NULL, main, arg);
}

const PlannerLinkOps PLANNER_LINK_SYSTEM = {
    .alloc = malloc, .dup_fd = dup, .start_thread = start_thread_system,
    .spawn = planner_spawn, .reap = planner_reap};

static int64_t *copy_sel(const PlannerLink *l, const int64_t *src, uint32_t n) {
    int64_t *p = l->ops.alloc((n ? n : 1) * sizeof(*p));
    if (p && n) memcpy(p, src, n * sizeof(*p));
    return p;
}

static void clear_verify(PlannerLink *l) {
    free(l->keys_check_sel);
    free(l->hop_check_sel);
    l->keys_check_sel = l->hop_check_sel = NULL;
    l->sel_len = 0;
}

static void clear_queue(PlannerLink *l) {
    for (int i = 0; i < l->queued; i++) free(l->queue[i].sel);
    l->queued = 0;
}

static void *reader_main(void *arg) {
    PlannerLink *l = arg;
    PlannerFrame f;
    int full = 0;
    while (!full && planner_frame_read(l->reader_fd, &f) == 0) {
        pthread_mutex_lock(&l->lock);
        full = l->inbox_n == PLANNER_INBOX_CAP;
        if (!full) {
            l->inbox[(l->inbox_head + l->inbox_n++) % PLANNER_INBOX_CAP] = f;
            pthread_cond_signal(&l->arrived);
        }
        pthread_mutex_unlock(&l->lock);
        if (full) planner_frame_free(&f);
    }
    (void)close(l->reader_fd);
    pthread_mutex_lock(&l->lock);
    l->last_exit.cause = full ? PLANNER_CLOSE_FLOOD : PLANNER_CLOSE_STREAM_END;
    l->inbox_closed = 1;
    pthread_cond_broadcast(&l->arrived);
    pthread_mutex_unlock(&l->lock);
    return NULL;
}

static int start_reader(PlannerLink *l) {
    l->reader_fd = l->ops.dup_fd(l->proc.from_planner);
    if (l->reader_fd < 0) return -1;
    l->inbox_head = l->inbox_n = l->inbox_closed = 0;
    l->last_exit = (PlannerExit){.wait_status = -1};
    if (l->ops.start_thread(&l->reader, reader_main, l) != 0) {
        (void)close(l->reader_fd);
        return -1;
    }
    l->reader_running = 1;
    return 0;
}

static void stop_reader(PlannerLink *l) {
    if (!l->reader_running) return;
    (void)pthread_join(l->reader, NULL);
    l->reader_running = 0;
    for (int i = 0; i < l->inbox_n; i++)
        planner_frame_free(&l->inbox[(l->inbox_head + i) % PLANNER_INBOX_CAP]);
    l->inbox_n = 0;
}

int planner_link_next_frame(PlannerLink *l, PlannerFrame *f, int timeout_ms) {
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += timeout_ms / 1000;
    until.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (until.tv_nsec >= 1000000000L) {
        until.tv_sec++;
        until.tv_nsec -= 1000000000L;
    }
    int rc;
    pthread_mutex_lock(&l->lock);
    while (l->inbox_n == 0 && !l->inbox_closed) {
        if (timeout_ms < 0) {
            pthread_cond_wait(&l->arrived, &l->lock);
        } else if (pthread_cond_timedwait(&l->arrived, &l->lock, &until) == ETIMEDOUT) {
            break;
        }
    }
    if (l->inbox_n > 0) {
        *f = l->inbox[l->inbox_head];
        l->last_exit.last_type = f->type;
        l->inbox_head = (l->inbox_head + 1) % PLANNER_INBOX_CAP;
        l->inbox_n--;
        rc = 1;
    } else {
        rc = l->inbox_closed ? -1 : 0;
    }
    pthread_mutex_unlock(&l->lock);
    return rc;
}

static int start_process(PlannerLink *l) {
    if (l->ops.spawn(l->path, &l->proc) != 0) return -1;
    l->alive = 1;
    if (start_reader(l) != 0) goto fail;
    if (planner_send_init(l->proc.to_planner, &l->init) != 0) goto fail;
    PlannerFrame f;
    if (planner_link_next_frame(l, &f, -1) != 1) goto fail;
    int ready = f.type == PLANNER_READY;
    planner_frame_free(&f);
    if (!ready) goto fail;
    return 0;
fail:
    planner_link_stop(l);
    return -1;
}

int planner_link_start(PlannerLink *l, const char *path, const PlannerInit *init,
                       int (*entropy)(uint8_t *out, size_t len)) {
    return planner_link_start_with(l, path, init, entropy, &PLANNER_LINK_SYSTEM);
}

int planner_link_start_with(PlannerLink *l, const char *path, const PlannerInit *init,
                            int (*entropy)(uint8_t *out, size_t len), const PlannerLinkOps *ops) {
    (void)signal(SIGPIPE, SIG_IGN);
    memset(l, 0, sizeof(*l));
    l->ops = *ops;
    pthread_mutex_init(&l->lock, NULL);
    pthread_cond_init(&l->arrived, NULL);
    (void)snprintf(l->path, sizeof(l->path), "%s", path);
    l->init = *init;
    l->entropy = entropy;
    return start_process(l);
}

void planner_link_stop(PlannerLink *l) {
    if (l->alive) {
        (void)l->ops.reap(&l->proc);
        l->last_exit.wait_status = l->proc.wait_status;
    }
    l->alive = 0;
    stop_reader(l);
    clear_queue(l);
    clear_verify(l);
}

static int queue_hop(PlannerLink *l, const PlannerFrame *f) {
    PlannerHop h;
    if (planner_parse_hop(f, &h) != 0 || l->queued == PLANNER_LINK_QUEUE) return -1;
    int64_t *sel = copy_sel(l, h.sel, h.sel_len);
    if (!sel) return -1;
    l->queue[l->queued++] = (QueuedHop){h.hop_id, h.sel_len, sel};
    return 0;
}

static int keep_verify(PlannerLink *l, const PlannerWarmupDone *d) {
    clear_verify(l);
    if (d->rc < 0) return 0;
    l->keys_check_sel = copy_sel(l, d->keys_check_sel, d->sel_len);
    l->hop_check_sel = copy_sel(l, d->hop_check_sel, d->sel_len);
    if (!l->keys_check_sel || !l->hop_check_sel) return -1;
    l->sel_len = d->sel_len;
    return 0;
}

/* Frames until the WARMUP_DONE; a HOP on the way is queued. */
static int await_warmup_done(PlannerLink *l) {
    for (;;) {
        PlannerFrame f;
        if (planner_link_next_frame(l, &f, -1) != 1) return -1;
        if (f.type == PLANNER_WARMUP_DONE) {
            PlannerWarmupDone d;
            int rc = -1;
            if (planner_parse_warmup_done(&f, &d) == 0 && keep_verify(l, &d) == 0) rc = d.rc;
            planner_frame_free(&f);
            return rc;
        }
        int ok = f.type == PLANNER_HOP && queue_hop(l, &f) == 0;
        planner_frame_free(&f);
        if (!ok) return -1;
    }
}

int planner_link_load_warmup(PlannerLink *l, const uint8_t key[PLANNER_KEY_LEN],
                             const uint8_t *blob, uint32_t len) {
    if (!l->alive) return -1;
    return planner_send_warmup(l->proc.to_planner, key, blob, len) == 0
               ? await_warmup_done(l) : -1;
}

int planner_link_take_queued(PlannerLink *l, QueuedHop *out) {
    if (l->queued == 0) return 0;
    *out = l->queue[0];
    memmove(&l->queue[0], &l->queue[1], (size_t)(l->queued - 1) * sizeof(l->queue[0]));
    l->queued--;
    return 1;
}

int planner_link_restart(PlannerLink *l) {
    planner_link_stop(l);
    if (l->entropy(l->init.mint_key, PLANNER_KEY_LEN) != 0) return -1;
    if (start_process(l) != 0) return -1;
    if (l->reload && l->reload(l->reload_ctx) != 0) {
        planner_link_stop(l);
        return -1;
    }
    return 0;
}
