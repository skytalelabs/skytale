/* The one warmup-load sequence: /snapshot handshake, download, decrypt,
 * cache re-prune -- and the entries that drive it.
 *
 * WHY IT IS A MODULE: every entry, startup and the 409 drift recovery
 * among them, must gate on the compat verdict before pulling the warmup
 * and re-prune the caches after a load, so there is one sequence here and
 * every caller goes through it.
 *
 * Nothing in this module reads a global: the pipeline, its error sink and
 * its collaborators arrive in the WarmupFetch (warmup_fetch.h) and the
 * timing marks in the TimingClock, both handed over at construction. The
 * drift recovery does NOT restamp the /hop channel -- it returns a status
 * and the driver, which owns the channel, restamps.
 */
#ifndef SKYTALE_WARMUP_LOAD_H
#define SKYTALE_WARMUP_LOAD_H

#include <stddef.h>

#include "timing_clock.h"
#include "warmup_fetch.h"

/* Why a caller has no index, which is also what the caller says about it:
 * an unreachable /snapshot and a refused version are reported by this
 * module, the generic failure by the entry that cares. */
typedef enum {
    WARMUP_LOAD_OK = 0,
    WARMUP_LOAD_NO_SNAPSHOT,    /* /snapshot unreachable or unparsable */
    WARMUP_LOAD_INCOMPATIBLE,   /* the server would refuse this binary */
    WARMUP_LOAD_FAILED,         /* download or decrypt ran out of attempts */
    WARMUP_LOAD_USAGE_REFUSED,  /* the account's allowance is spent */
    WARMUP_LOAD_KEY_REFUSED,    /* the server refused the API key itself */
} WarmupLoadStatus;

/* Enough buffer for the longest line this module writes: a compat verdict
 * behind its fixed prefix, or a plan's refusal with the contact URL the
 * reply carried (USAGE_NOTICE_CAP). */
#define WARMUP_LOAD_TEXT_CAP USAGE_NOTICE_CAP

typedef struct {
    WarmupFetch *fetch;         /* the fetch/retry/decrypt ladder and its state */
    const TimingClock *timing;  /* marks around the load; a disabled clock is silent */
} WarmupLoad;

void warmup_load_init(WarmupLoad *wl, WarmupFetch *fetch, const TimingClock *timing);

/* Startup: establish the snapshot identity,
 * refuse early if the server would refuse us, sweep the superseded caches,
 * then acquire. An unreachable /snapshot loads nothing rather than falling
 * back to a snapshot-less filename -- that fallback would be the silent
 * stale-cache reuse the snapshot-keyed filenames exist to prevent. */
WarmupLoadStatus warmup_load_from_server(const WarmupLoad *wl);


/* 409 recovery: a /hop answer stamped with another snapshot than the
 * loaded warmup's. Re-handshake and load the warmup the new snapshot
 * names. The caller must restamp its /hop channel on WARMUP_LOAD_OK so
 * the retry expects the new hash. */
WarmupLoadStatus warmup_load_after_drift(const WarmupLoad *wl);

/* The "no index" verdict for a caller to deliver: a spent allowance gets
 * the plan's refusal and its upgrade link, a refused key gets the two
 * places a key is set and where to claim one, an incompatible pair names
 * the failing field and its remedy, anything else gets the repair hint.
 * The allowance and the key come first because either leaves a working
 * install, which any other line would send the reader to reinstall. */
void warmup_load_unavailable_text(const WarmupLoad *wl, char *out, size_t out_len);

#endif /* SKYTALE_WARMUP_LOAD_H */
