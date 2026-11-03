/*
 * Bounded string building for the client's small paths and URLs.
 *
 * snprintf would do this in one call, but its return value would then
 * need checking at every site. Appending returns the new end offset, so a chain of
 * calls assembles a path with one bounds rule written once.
 */
#ifndef SKYTALE_STR_APPEND_H
#define SKYTALE_STR_APPEND_H

#include <stddef.h>
#include <string.h>

/* Append `src` to `dst` at offset `at`, truncating to fit `cap` (which
 * counts the terminator). Always leaves `dst` NUL-terminated and returns
 * the offset of that terminator, so one call's result is the next call's
 * `at`. Truncation is silent: every caller here builds a path from
 * fixed-shape parts into a buffer sized for them, and a longer one has
 * no valid result to report. `at` is always a previous call's result and
 * `cap` the buffer's size, so neither is range-checked. */
static inline size_t str_append(char *dst, size_t cap, size_t at,
                                const char *src) {
    size_t room = cap - 1 - at;
    size_t n = strlen(src);
    if (n > room) n = room;
    memcpy(dst + at, src, n);
    dst[at + n] = '\0';
    return at + n;
}

#endif /* SKYTALE_STR_APPEND_H */
