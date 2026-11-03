/* When a run may POST the eval-key blob to /cache again.
 *
 * The blob is 10.3 MB and /cache is rate limited per key (30/h, 200/day).
 * Every pin of an audit asks for the keys again, so a run that reads a
 * refused or already-stored upload as "the keys are missing" re-POSTs the
 * blob per pin: a 6-pin audit uploaded it 15 times and then errored every
 * audit on the account for the rest of the hour.
 *
 * A 429 ends uploads until the Retry-After it named, or for the whole
 * process when it named none: it is the quota answering, and every caller
 * inside that window is handed the refusal instead of digging the quota
 * deeper. An accepted upload may be repeated --
 * a long MCP session whose keys the server later dropped (410) must recover
 * -- but not within KEYS_UPLOAD_MIN_INTERVAL_S of the last one, where a
 * repeat could only re-enter the loop above; inside it a caller verifies
 * what was sent. Other failures are the persistent cooldown's (keys_backoff.h),
 * which also holds the 429's wait across a restart.
 *
 * The value is owned by the composition root (ClientIdentity) and passed
 * in, so a test drives it with no transport.
 */
#ifndef SKYTALE_KEYS_UPLOAD_BUDGET_H
#define SKYTALE_KEYS_UPLOAD_BUDGET_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define KEYS_UPLOAD_MIN_INTERVAL_S 300

/* The allowance the message names. One API key shared across CI runners
 * meets the server's per-key /cache limit (30 an hour, with a daily cap), so the
 * refusal has to be readable without reading this file. */
#define KEYS_UPLOAD_QUOTA_SPENT "the key's hourly key-upload allowance is used up"

typedef struct {
    int attempts;          /* uploads POSTed this run */
    int uploaded;          /* one of them was answered 2xx */
    int refused;           /* one was answered 429 */
    uint64_t uploaded_at;  /* clock of the last 2xx */
    uint64_t resets_at;    /* clock the 429's Retry-After named; 0 when it named none */
} KeysUploadBudget;

#define KEYS_UPLOAD_BUDGET_INIT {0, 0, 0, 0, 0}

/* The refusal a spent allowance is reported with, wherever it is learned:
 * this run's own 429, or the cooldown a prior run left on disk. */
static inline void keys_upload_quota_text(char *out, size_t cap, uint64_t resets_in_s) {
    if (resets_in_s == 0)
        (void)snprintf(out, cap, KEYS_UPLOAD_QUOTA_SPENT "; retry later");
    else
        (void)snprintf(out, cap, KEYS_UPLOAD_QUOTA_SPENT "; resets in %lu min",
                       (unsigned long)((resets_in_s + 59) / 60));
}

/* Count one POSTed upload answered `http_code` at `now`; `retry_after_s` is
 * the Retry-After a 429 carried, 0 when it carried none. */
static inline void keys_upload_budget_record(KeysUploadBudget *b, long http_code,
                                             long retry_after_s, uint64_t now) {
    b->attempts++;
    if (http_code / 100 == 2) {
        b->uploaded = 1;
        b->uploaded_at = now;
    } else if (http_code == 429) {
        b->refused = 1;
        b->resets_at = retry_after_s > 0 ? now + (uint64_t)retry_after_s : 0;
    }
}

/* Nonzero while this run's 429 still stands: until the Retry-After it
 * named, or for the whole run when it named none. */
static inline int keys_upload_budget_refused(const KeysUploadBudget *b, uint64_t now) {
    return b->refused && (b->resets_at == 0 || now < b->resets_at);
}

/* Nonzero when a caller at `now` must not POST. */
static inline int keys_upload_budget_spent(const KeysUploadBudget *b, uint64_t now) {
    return keys_upload_budget_refused(b, now) ||
           (b->uploaded && now - b->uploaded_at < KEYS_UPLOAD_MIN_INTERVAL_S);
}

/* The user-facing reason a refused budget sends nothing. */
static inline void keys_upload_budget_explain(const KeysUploadBudget *b, uint64_t now,
                                              char *out, size_t cap) {
    keys_upload_quota_text(out, cap, b->resets_at > now ? b->resets_at - now : 0);
}

#endif /* SKYTALE_KEYS_UPLOAD_BUDGET_H */
