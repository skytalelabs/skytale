#include "strbuf.h"

#include <stdlib.h>
#include <string.h>

#include "xalloc.h"

void sb_init(Strbuf *sb) {
    sb->buf = NULL;
    sb->len = 0;
    sb->cap = 0;
}

void sb_ensure(Strbuf *sb, size_t extra) {
    if (sb->len + extra <= sb->cap) return;
    size_t need = sb->len + extra;
    size_t nc = sb->cap ? sb->cap * 2 : 256;
    while (nc < need) nc *= 2;
    sb->buf = (char *)xrealloc(sb->buf, nc);
    sb->cap = nc;
}

void sb_add(Strbuf *sb, const char *s, size_t n) {
    /* memcpy declares both pointers nonnull, so a zero-length add into a
     * buffer that has not allocated yet is UB rather than a no-op. */
    if (n == 0) return;
    sb_ensure(sb, n);
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
}

void sb_adds(Strbuf *sb, const char *s) {
    sb_add(sb, s, strlen(s));
}

void sb_addc(Strbuf *sb, char c) {
    sb_ensure(sb, 1);
    sb->buf[sb->len++] = c;
}

void sb_free(Strbuf *sb) {
    free(sb->buf);
    sb->buf = NULL;
    sb->len = sb->cap = 0;
}

char *sb_cstr(Strbuf *sb) {
    sb_ensure(sb, 1);
    sb->buf[sb->len] = '\0';
    return sb->buf;
}
