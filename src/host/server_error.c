#include "server_error.h"

#include <stdio.h>
#include <string.h>

/* 1 and the quoted value of the first `<key>: "..."` copied (truncated to
 * fit) into out; 0 when the body has no such field. `key` carries its own
 * quotes, and the colon that must follow it rejects the same text found
 * inside a value ({"status":"error"} has no error field). */
static int quoted_field(const uint8_t *body, size_t len, const char *key, char *out, size_t out_len) {
    const char *text = (const char *)body;
    const char *end = text + len;
    size_t klen = strlen(key);
    const char *p = NULL;
    for (size_t i = 0; i + klen <= len; i++)
        if (memcmp(text + i, key, klen) == 0) { p = text + i; break; }
    if (!p) return 0;
    p = memchr(p + klen, ':', (size_t)(end - (p + klen)));
    if (!p) return 0;
    p++;
    while (p < end && *p == ' ') p++;
    if (p >= end || *p != '"') return 0;
    p++;
    const char *q = memchr(p, '"', (size_t)(end - p));
    if (!q) return 0;
    size_t n = (size_t)(q - p);
    if (n >= out_len) n = out_len - 1;
    memcpy(out, p, n);
    out[n] = '\0';
    return 1;
}

/* The claimed-uuid refusal names the cause and no cure: the uuid it
 * refused is the config file's uuid= line, not the install identifier
 * under data/, and a reader given only the server's sentence has nothing
 * to edit. Left alone for every other server line. */
static void append_uuid_claim_cure(char *out, size_t cap, ClientProduct product) {
    if (!strstr(out, SERVER_ERROR_UUID_CLAIMED)) return;
    size_t len = strlen(out);
    if (len + 1 >= cap) return;
    (void)snprintf(out + len, cap - len, "; set a new uuid= in %s",
                   client_config_path(product));
}

void server_error_message(const uint8_t *body, size_t len, long http_code,
                          const char *fallback, ClientProduct product,
                          ErrorSink sink) {
    char *out = sink.buf;
    size_t out_len = sink.cap;
    out[0] = '\0';
    /* "message" first: a structured refusal (the server's
     * usage_limit_reached 429) puts the code a caller branches on in
     * "error" and the sentence a user reads in "message", so printing
     * "error" would print the code. Bodies carrying only "error" still
     * read from it. */
    if (body && len > 0
        && (quoted_field(body, len, "\"message\"", out, out_len)
            || quoted_field(body, len, "\"error\"", out, out_len))) {
        append_uuid_claim_cure(out, out_len, product);
        return;
    }
    if (http_code == 401) {
        snprintf(out, out_len, "Invalid API key: the server rejected these credentials. "
                 "Check api_key in %s.", client_config_path(product));
        return;
    }
    if (http_code == 429) {
        snprintf(out, out_len, "Rate limit reached. Try again later or upgrade at skytalelabs.com");
        return;
    }
    if (http_code == 503 || http_code == 504) {
        snprintf(out, out_len, "Server temporarily unavailable. Try again in a few seconds.");
        return;
    }
    if (http_code == 426) {
        snprintf(out, out_len, "Client update required by the server. Update: %s",
                 client_install_command(product));
        return;
    }
    if (http_code > 0) {
        snprintf(out, out_len, "%s (HTTP %ld)", fallback, http_code);
        return;
    }
    snprintf(out, out_len, "Could not reach server. Check your internet connection.");
}
