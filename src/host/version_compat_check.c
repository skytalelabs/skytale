#include "version_compat_check.h"

#include <stdio.h>
#include <string.h>

#include "parse_int.h"
#include "version.h"

/* Portable memmem (not available on macOS without _GNU_SOURCE). */
static const void *memmem_safe(const void *hay, size_t hlen,
                               const void *needle, size_t nlen) {
    if (nlen > hlen) return NULL;
    for (size_t i = 0; i <= hlen - nlen; i++)
        if (memcmp((const char *)hay + i, needle, nlen) == 0)
            return (const char *)hay + i;
    return NULL;
}

/* First integer after "\"<field>\":" in a JSON body, or -1 when absent. */
static int extract_json_int(const char *resp, size_t resp_len, const char *field) {
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\":", field);
    const char *p = (const char *)memmem_safe(resp, resp_len, needle, strlen(needle));
    if (!p) return -1;
    p += strlen(needle);
    while (p < resp + resp_len && *p == ' ') p++;
    /* parse_leading_number, not atoi: the value is followed by a comma or
     * a brace, and atoi cannot be told where the body ends, so it would
     * read past resp_len whenever the digits ran to the last byte. */
    return parse_leading_number(p, (size_t)(resp + resp_len - p));
}

/* String value of "\"<field>\":\"...\"" copied into out; 0 when absent. */
static int extract_json_str(const char *resp, size_t resp_len, const char *field,
                            char *out, size_t out_sz) {
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\":\"", field);
    const char *p = (const char *)memmem_safe(resp, resp_len, needle, strlen(needle));
    if (!p) return 0;
    p += strlen(needle);
    const char *q = memchr(p, '"', (size_t)(resp + resp_len - p));
    if (!q || (size_t)(q - p) >= out_sz) return 0;
    memcpy(out, p, (size_t)(q - p));
    out[q - p] = '\0';
    return 1;
}

VersionCompatCheck version_compat_check_from_body(const char *body, size_t body_len,
                                                  const char *client_release,
                                                  const char *install_cmd,
                                                  const char *too_new_advice) {
    char server_release[64] = {0}, min_release[64] = {0};
    extract_json_str(body, body_len, "release", server_release, sizeof(server_release));
    extract_json_str(body, body_len, "min_client_release", min_release, sizeof(min_release));
    CompatSide server = {
        server_release[0] ? server_release : NULL,
        extract_json_int(body, body_len, "major"),
        extract_json_int(body, body_len, "floor"),
        min_release[0] ? min_release : NULL,
    };
    CompatSide client = {client_release, SKYTALE_PROTOCOL_FMT_MAJOR,
                         SKYTALE_PROTOCOL_FMT_FLOOR, NULL};
    VersionCompatCheck checked = {0};
    compat_check(&client, &server, install_cmd, too_new_advice, &checked.verdict);
    checked.checked = 1;
    return checked;
}

int version_compat_check_refused(const VersionCompatCheck *c) {
    return c->verdict.code != COMPAT_OK && c->verdict.code != COMPAT_UNKNOWN;
}
