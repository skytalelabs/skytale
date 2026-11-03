/*
 * Ordered comparison of release strings for the auto-updater.
 *
 * Only the three numeric components decide which release is newer, so
 * build metadata
 * after '+' never triggers an update, and an unparseable candidate is
 * never newer, which is what stops a truncated or rolled-back .version
 * pointer from walking a user backwards.
 */
#ifndef SKYTALE_RELEASE_VERSION_H
#define SKYTALE_RELEASE_VERSION_H

#include <stdio.h>

static inline int release_parse(const char *text, int out[3]) {
    if (!text || !*text) return 0;
    return sscanf(text, "%d.%d.%d", &out[0], &out[1], &out[2]) == 3;
}

static inline int release_is_newer(const char *candidate, const char *current) {
    int a[3], b[3];
    if (!release_parse(candidate, a)) return 0;
    if (!release_parse(current, b)) return 1;
    for (int i = 0; i < 3; i++) {
        if (a[i] != b[i]) return a[i] > b[i];
    }
    return 0;
}

#endif /* SKYTALE_RELEASE_VERSION_H */
