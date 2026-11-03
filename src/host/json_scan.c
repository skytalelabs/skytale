#include "json_scan.h"

#include <stdio.h>
#include <string.h>

#include "xalloc.h"

int json_str_eq(JsonStr s, const char *lit) {
    size_t n = strlen(lit);
    return s.len == n && memcmp(s.ptr, lit, n) == 0;
}

/* ----------------------------------------------------------- emitter */

const char *json_escape_seq(unsigned char c, char *hex, size_t hex_size) {
    switch (c) {
    case '"':  return "\\\"";
    case '\\': return "\\\\";
    case '\b': return "\\b";
    case '\f': return "\\f";
    case '\n': return "\\n";
    case '\r': return "\\r";
    case '\t': return "\\t";
    default:   break;
    }
    if (c >= 0x20) return NULL;
    (void)snprintf(hex, hex_size, "\\u%04x", c);
    return hex;
}

void json_emit_escaped(Strbuf *sb, const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        char hex[8];
        const char *esc = json_escape_seq(c, hex, sizeof(hex));
        if (esc) sb_adds(sb, esc);
        else sb_addc(sb, (char)c);
    }
}

void json_emit_str(Strbuf *sb, const char *s, size_t len) {
    sb_addc(sb, '"');
    json_emit_escaped(sb, s, len);
    sb_addc(sb, '"');
}

void json_emit_cstr(Strbuf *sb, const char *s) {
    json_emit_str(sb, s, strlen(s));
}

void json_emit_int(Strbuf *sb, int64_t v) {
    char tmp[32];
    (void)snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
    sb_adds(sb, tmp);
}


/* ----------------------------------------------------------- scanner */

void json_skip_ws(const char **p, const char *end) {
    while (*p < end && (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r'))
        (*p)++;
}

const char *json_parse_string(const char *p, const char *end, JsonStr *s) {
    if (p >= end || *p != '"') return NULL;
    p++;
    s->ptr = p;
    while (p < end) {
        if (*p == '\\') { if (p + 1 >= end) return NULL; p += 2; continue; }
        if (*p == '"') { s->len = (size_t)(p - s->ptr); return p + 1; }
        p++;
    }
    return NULL;
}

/* Past the balanced run opening at p (which holds `open`). An exhausted
 * buffer ends the scan at `end` rather than failing: the callers that
 * care read a truncated document as malformed by their own missing
 * closing brace. */
static const char *skip_balanced(const char *p, const char *end,
                                 char open, char close) {
    p++;
    int depth = 1;
    while (p < end && depth > 0) {
        if (*p == '"') {
            JsonStr ignored;
            p = json_parse_string(p, end, &ignored);
            if (!p) return NULL;
            continue;
        }
        if (*p == open) depth++;
        else if (*p == close) depth--;
        p++;
    }
    return p;
}

/* Past a number, true, false or null: everything up to the first byte
 * that can only belong to the enclosing document. */
static const char *skip_atom(const char *p, const char *end) {
    while (p < end && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
        p++;
    return p;
}

const char *json_skip_value(const char *p, const char *end) {
    json_skip_ws(&p, end);
    if (p >= end) return NULL;
    if (*p == '"') {
        JsonStr ignored;
        return json_parse_string(p, end, &ignored);
    }
    if (*p == '{') return skip_balanced(p, end, '{', '}');
    if (*p == '[') return skip_balanced(p, end, '[', ']');
    return skip_atom(p, end);
}

const char *json_parse_int(const char *p, const char *end, int64_t *v) {
    json_skip_ws(&p, end);
    if (p >= end) return NULL;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (p >= end || *p < '0' || *p > '9') return NULL;
    int64_t n = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        int d = *p++ - '0';
        if (n > (INT64_MAX - d) / 10) return NULL;
        n = n * 10 + d;
    }
    *v = neg ? -n : n;
    return p;
}

const char *json_member_key(const char *p, const char *end, JsonStr *key) {
    p = json_parse_string(p, end, key);
    if (!p) return NULL;
    json_skip_ws(&p, end);
    if (p >= end || *p != ':') return NULL;
    p++;
    json_skip_ws(&p, end);
    return p;
}

/* --------------------------------------------------------- unescaping */

int json_hex4(const char *h, unsigned *v) {
    unsigned n = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)h[i];
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else return 0;
        n = (n << 4) | d;
    }
    *v = n;
    return 1;
}

size_t json_utf8_encode(unsigned cp, char *dst) {
    if (cp < 0x80) {
        dst[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        dst[0] = (char)(0xC0 | (cp >> 6));
        dst[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        dst[0] = (char)(0xE0 | (cp >> 12));
        dst[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        dst[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    dst[0] = (char)(0xF0 | (cp >> 18));
    dst[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    dst[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    dst[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* Decode the \uXXXX escape at s + *r (plus its low surrogate, if this is
 * a surrogate pair) and write it as UTF-8 to out. Advances *r past
 * everything consumed and returns the byte count written, or 0 if the
 * escape is malformed (caller then copies it verbatim, as for any
 * unknown escape). An unpaired surrogate is not representable in UTF-8,
 * so it becomes U+FFFD. Never grows the string: 6 input bytes yield at
 * most 3, 12 at most 4. */
static size_t unescape_u(char *s, size_t len, size_t *r, char *out) {
    unsigned cp;
    if (*r + 6 > len || !json_hex4(s + *r + 2, &cp)) return 0;
    *r += 6;
    if (cp >= 0xD800 && cp < 0xDC00) {
        unsigned lo;
        if (*r + 6 <= len && s[*r] == '\\' && s[*r + 1] == 'u' &&
            json_hex4(s + *r + 2, &lo) && lo >= 0xDC00 && lo < 0xE000) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            *r += 6;
        } else {
            cp = 0xFFFD;
        }
    } else if (cp >= 0xDC00 && cp < 0xE000) {
        cp = 0xFFFD;
    }
    return json_utf8_encode(cp, out);
}

/* The byte a one-character escape stands for, or 0 when `c` names none. */
static char short_escape(char c) {
    switch (c) {
    case '"':  return '"';
    case '\\': return '\\';
    case '/':  return '/';
    case 'b':  return '\b';
    case 'f':  return '\f';
    case 'n':  return '\n';
    case 'r':  return '\r';
    case 't':  return '\t';
    default:   return 0;
    }
}

size_t json_unescape(char *s, size_t len) {
    size_t r = 0, w = 0;
    while (r < len) {
        if (s[r] != '\\' || r + 1 >= len) {
            s[w++] = s[r++];
            continue;
        }
        char lit = short_escape(s[r + 1]);
        if (lit) {
            s[w++] = lit;
            r += 2;
            continue;
        }
        if (s[r + 1] == 'u') {
            size_t n = unescape_u(s, len, &r, s + w);
            if (n) w += n;
            else s[w++] = s[r++];
            continue;
        }
        /* Unknown escape: copy verbatim. */
        s[w++] = s[r++];
    }
    return w;
}

char *json_str_dup(JsonStr s) {
    char *r = (char *)xmalloc(s.len + 1);
    memcpy(r, s.ptr, s.len);
    size_t newlen = json_unescape(r, s.len);
    r[newlen] = '\0';
    return r;
}
