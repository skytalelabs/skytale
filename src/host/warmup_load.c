#include "warmup_load.h"

#include <stdio.h>

#include "compat_check.h"
#include "snapshot_state.h"
#include "usage_notice.h"
#include "version_compat_check.h"
#include "warmup_part.h"

/* One narration line. A WarmupFetch with no sink is a silent load, the
 * same contract warmup_fetch.h's own notes carry. */
static void note(const WarmupLoad *wl, const char *line) {
    if (wl->fetch->err) (void)fputs(line, wl->fetch->err);
}

/* A blob longer than a warmup header is already on disk, so the GET can be
 * skipped; whether it is the RIGHT blob is the decrypt's verdict. */
static int complete_on_disk(const char *path) {
    return warmup_part_size(path) > WARMUP_PART_MIN_BYTES;
}

/* The narration's name for the index. */
static const char *index_name(const WarmupLoad *wl) {
    (void)wl;
    return "index";
}

void warmup_load_init(WarmupLoad *wl, WarmupFetch *fetch, const TimingClock *timing) {
    wl->fetch = fetch;
    wl->timing = timing;
}

/* One verdict line of its own, the shape both refusals below narrate in. */
static void note_line(const WarmupLoad *wl, const char *line) {
    note(wl, line);
    note(wl, "\n");
}

/* The one handshake failure a repair cannot fix: the install is sound and
 * the credential is not, so the line names both places a key is set and
 * where to claim one. The process reads its key at startup, hence the
 * restart. */
static void key_refused_text(const WarmupLoad *wl, char *out, size_t out_len) {
    (void)snprintf(out, out_len,
                   "Error: the server refused this API key. Set SKYTALE_API_KEY, or the "
                   "api_key line in %s, then start %s again. Claim a key at "
                   "https://skytalelabs.com.",
                   client_config_path(wl->fetch->product),
                   client_product_name(wl->fetch->product));
}

/* Why the handshake failed, in the words the reader gets: a spent
 * allowance and a refused key are both the server's own refusal of the
 * session's first request, and calling either an unreachable /snapshot
 * reads as a broken install. */
static WarmupLoadStatus no_snapshot(const WarmupLoad *wl) {
    char line[WARMUP_LOAD_TEXT_CAP];
    if (usage_notice_refusal(&wl->fetch->usage, line, sizeof(line))) {
        note_line(wl, line);
        return WARMUP_LOAD_USAGE_REFUSED;
    }
    if (wl->fetch->key_refused) {
        key_refused_text(wl, line, sizeof(line));
        note_line(wl, line);
        return WARMUP_LOAD_KEY_REFUSED;
    }
    /* The reason the retries ran out on, so a load that errors every pin
     * of an audit says which failure it was (project-eeprgc). */
    (void)snprintf(line, sizeof(line), "warning: /snapshot unreachable; %s not loaded (%s)\n",
                   index_name(wl), snapshot_handshake_reason(wl->fetch->last_error));
    note(wl, line);
    return WARMUP_LOAD_NO_SNAPSHOT;
}

/* The handshake every load starts from: /snapshot is the single source of
 * truth for what bundle this server publishes -- it names the warmup file,
 * carries its AES key, and carries the compat tuple, so one GET decides
 * both whether there is an index and whether this binary can read it. */
static WarmupLoadStatus handshake(const WarmupLoad *wl) {
    WarmupFetch *w = wl->fetch;
    if (warmup_fetch_snapshot(w) != 0) return no_snapshot(wl);
    if (!version_compat_check_refused(&w->compat)) return WARMUP_LOAD_OK;
    /* Refuse before the transfer: otherwise an incompatible client
     * downloads the whole warmup only to fail reading it. */
    char line[WARMUP_LOAD_TEXT_CAP];
    (void)snprintf(line, sizeof(line), "%s: incompatible with this server: %s\n",
                   client_product_name(w->product), w->compat.verdict.detail);
    note(wl, line);
    return WARMUP_LOAD_INCOMPATIBLE;
}

/* THE load sequence, the one every entry below shares: the path this
 * snapshot names (warmup_<short>.bin, so a new snapshot invalidates the
 * cache by making the filename not exist), the download
 * when no complete copy is there to reuse, the decrypt, and the re-prune
 * the decrypt's own retry can make necessary. */
static WarmupLoadStatus acquire(const WarmupLoad *wl, int reuse_on_disk) {
    WarmupFetch *w = wl->fetch;
    char warmup_path[1100];
    snapshot_state_warmup_path(w->snapshot, w->data_dir, warmup_path, sizeof(warmup_path));

    if ((!reuse_on_disk || !complete_on_disk(warmup_path))
        && warmup_fetch_download(w, warmup_path) < 0) {
        note(wl, "warning: warmup download failed\n");
        /* Nothing usable landed, and warmup_fetch_load's first attempt
         * would only re-run the same failing GET four more times. */
        if (!complete_on_disk(warmup_path)) return WARMUP_LOAD_FAILED;
    }

    timing_clock_mark(wl->timing, "warmup load start");
    int loaded = warmup_fetch_load(w, warmup_path);
    timing_clock_mark(wl->timing, "warmup loaded");
    if (loaded < 0) return WARMUP_LOAD_FAILED;

    /* A decrypt failure inside the load re-fetches /snapshot, so the path
     * above was computed under the pre-rotation short hash: re-prune the
     * files that rotation stranded. */
    warmup_fetch_cleanup_caches(w);
    return WARMUP_LOAD_OK;
}

WarmupLoadStatus warmup_load_from_server(const WarmupLoad *wl) {
    WarmupLoadStatus st = handshake(wl);
    if (st != WARMUP_LOAD_OK) return st;
    /* Before the new path is touched: drops unkeyed legacy cache names and
     * every file keyed by a superseded snapshot, so disk usage stays
     * bounded across upgrades. */
    warmup_fetch_cleanup_caches(wl->fetch);
    st = acquire(wl, 1);
    if (st == WARMUP_LOAD_OK) return st;
    note(wl, "warning: index failed to load\n");
    return st;
}


WarmupLoadStatus warmup_load_after_drift(const WarmupLoad *wl) {
    WarmupLoadStatus st = handshake(wl);
    return st == WARMUP_LOAD_OK ? acquire(wl, 1) : st;
}

void warmup_load_unavailable_text(const WarmupLoad *wl, char *out, size_t out_len) {
    if (usage_notice_refusal(&wl->fetch->usage, out, out_len)) return;
    if (wl->fetch->key_refused) {
        key_refused_text(wl, out, out_len);
        return;
    }
    const VersionCompatCheck *c = &wl->fetch->compat;
    if (c->checked && c->verdict.code != COMPAT_OK)
        (void)snprintf(out, out_len, "Error: %s not loaded. %s", index_name(wl),
                       c->verdict.detail);
    else
        (void)snprintf(out, out_len, "Error: %s not loaded. Try: %s --repair", index_name(wl),
                       client_product_name(wl->fetch->product));
}
