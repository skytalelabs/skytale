/*
 * Client-side compatibility verdict.
 *
 * Checked in order: the release floor the server publishes first (a
 * refused release never gets to talk protocol), then the protocol range. Pure: no network, no globals, safe to include
 * anywhere.
 */
#ifndef SKYTALE_COMPAT_CHECK_H
#define SKYTALE_COMPAT_CHECK_H

#include <stdio.h>
#include <string.h>

#include "release_version.h"

typedef enum {
    COMPAT_OK = 0,
    COMPAT_RELEASE_UNPARSEABLE,
    COMPAT_RELEASE_BELOW_FLOOR,
    COMPAT_PROTOCOL_TOO_OLD,
    COMPAT_PROTOCOL_TOO_NEW,
    COMPAT_UNKNOWN
} CompatCode;

typedef struct {
    const char *release;          /* "1.0.0+sha.stamp"; NULL when unknown */
    int protocol_major;           /* -1 when unknown */
    int protocol_floor;           /* -1 when unknown */
    const char *min_client_release; /* server only; NULL when unpublished */
} CompatSide;

typedef struct {
    CompatCode code;
    char detail[320];
} CompatVerdict;

static inline int compat_release_cmp(const int a[3], const int b[3]) {
    for (int i = 0; i < 3; i++)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

/* `install_cmd` is the running product's own installer
 * (client_install_command in client_product.h), passed in by the caller
 * so this header names no product itself. `too_new_advice` is what a
 * client newer than its server is told to do. */
static inline CompatCode compat_check(const CompatSide *client,
                                      const CompatSide *server,
                                      const char *install_cmd,
                                      const char *too_new_advice,
                                      CompatVerdict *out) {
    if (server->min_client_release && *server->min_client_release) {
        int floor[3], got[3];
        if (!release_parse(server->min_client_release, floor)) {
            out->code = COMPAT_UNKNOWN;
            snprintf(out->detail, sizeof(out->detail),
                     "server min_client_release is not a release");
            return out->code;
        }
        if (!release_parse(client->release ? client->release : "", got)) {
            out->code = COMPAT_RELEASE_UNPARSEABLE;
            snprintf(out->detail, sizeof(out->detail),
                     "client release %s predates releases; server requires %s. %s",
                     client->release ? client->release : "(none)",
                     server->min_client_release, install_cmd);
            return out->code;
        }
        if (compat_release_cmp(got, floor) < 0) {
            out->code = COMPAT_RELEASE_BELOW_FLOOR;
            snprintf(out->detail, sizeof(out->detail),
                     "client %s is below the server minimum %s. %s",
                     client->release, server->min_client_release, install_cmd);
            return out->code;
        }
    }
    if (client->protocol_major < 0 || server->protocol_major < 0) {
        out->code = COMPAT_UNKNOWN;
        snprintf(out->detail, sizeof(out->detail), "protocol not published on one side");
        return out->code;
    }
    int floor = server->protocol_floor >= 0 ? server->protocol_floor : server->protocol_major;
    if (client->protocol_major < floor) {
        out->code = COMPAT_PROTOCOL_TOO_OLD;
        snprintf(out->detail, sizeof(out->detail),
                 "client speaks protocol %d; server floor is %d. %s",
                 client->protocol_major, floor, install_cmd);
        return out->code;
    }
    if (client->protocol_major > server->protocol_major) {
        out->code = COMPAT_PROTOCOL_TOO_NEW;
        snprintf(out->detail, sizeof(out->detail),
                 "client speaks protocol %d; server serves %d. %s",
                 client->protocol_major, server->protocol_major, too_new_advice);
        return out->code;
    }
    out->code = COMPAT_OK;
    snprintf(out->detail, sizeof(out->detail),
             "client %s (protocol %d) can use server %s (protocol %d, floor %d)",
             client->release ? client->release : "(none)", client->protocol_major,
             server->release ? server->release : "(none)", server->protocol_major, floor);
    return out->code;
}

#endif /* SKYTALE_COMPAT_CHECK_H */
