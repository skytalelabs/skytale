/*
 * Allocation helpers: abort cleanly on OOM with a diagnostic.
 *
 * Replaces the C antipattern of dereferencing a NULL malloc result.
 * Aborting with a stderr message gives the MCP parent process a clean
 * "out of memory" signal instead of a SIGSEGV from a NULL deref. These
 * do not bound a size: a caller that allocates a length it read off the
 * wire must hold that length to a cap of its own first.
 *
 * libcurl write callbacks must NOT use these -- they need to return a
 * short-write sentinel (0) to libcurl instead of exiting, so the HTTP
 * transfer fails cleanly and the MCP server stays up.
 *
 * No network symbols here.
 */
#ifndef SKYTALE_XALLOC_H
#define SKYTALE_XALLOC_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static inline void xalloc_die(void) {
    fputs("skytale: out of memory\n", stderr);
    fflush(stderr);
    _exit(1);
}

static inline void *xmalloc(size_t n) {
    void *p = malloc(n);
    if (!p) xalloc_die();
    return p;
}

static inline void *xcalloc(size_t n, size_t s) {
    void *p = calloc(n, s);
    if (!p) xalloc_die();
    return p;
}

static inline void *xrealloc(void *p, size_t n) {
    void *r = realloc(p, n);
    if (!r) xalloc_die();
    return r;
}

/* The capacity a doubling array grows to so it can hold `want` elements:
 * 16 at the first growth, doubled after that, so it stays a power of two
 * and a table masked by it stays maskable. */
static inline int xgrow_cap(int cap, int want) {
    int grown = cap > 0 ? cap : 16;
    while (grown < want) grown *= 2;
    return grown;
}

/* `p` resized from `from` to `to` elements of `size` bytes, the new tail
 * zeroed. Arrays that share one capacity grow through this, so the
 * capacity is computed once (xgrow_cap) and an entry past the old end
 * reads as empty rather than as the last occupant of that memory. */
static inline void *xresize(void *p, size_t size, int from, int to) {
    p = xrealloc(p, size * (size_t)to);
    memset((char *)p + size * (size_t)from, 0, size * (size_t)(to - from));
    return p;
}

static inline char *xstrdup(const char *s) {
    char *r = strdup(s);
    if (!r) xalloc_die();
    return r;
}

#endif /* SKYTALE_XALLOC_H */
