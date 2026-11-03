/*
 * The verdict against the server's compat tuple, read from the /snapshot
 * body the client fetches anyway, so the handshake is one GET.
 *
 * The comparison itself is compat_check.h (pure, no network, no state).
 * This is only the scrape around it: pull release, protocol major and
 * floor, and min_client_release out of the JSON body, run the table,
 * hand back the answer. Pure too: the body is a parameter.
 *
 * The client's own release is a parameter because SKYTALE_VERSION is a
 * compile define set on one translation unit only.
 */
#ifndef SKYTALE_VERSION_COMPAT_CHECK_H
#define SKYTALE_VERSION_COMPAT_CHECK_H

#include <stddef.h>

#include "compat_check.h"

/* checked is 0 when no /snapshot body was ever read; verdict.detail still
 * says why, and verdict.code is meaningless until checked is 1. */
typedef struct {
    int checked;
    CompatVerdict verdict;
} VersionCompatCheck;

/* Run the verdict table against a /snapshot body. A field the body omits
 * stays unknown, so a server that publishes nothing lands on
 * COMPAT_UNKNOWN rather than on a comparison against zeroes.
 * `install_cmd` is the running product's own installer
 * (client_install_command), which a refusal tells the user to run;
 * `too_new_advice` is what a client newer than its server is told. */
VersionCompatCheck version_compat_check_from_body(const char *body, size_t body_len,
                                                  const char *client_release,
                                                  const char *install_cmd,
                                                  const char *too_new_advice);

/* 1 when the server would refuse this client. COMPAT_UNKNOWN is not a
 * refusal: it means one side did not publish what it speaks. */
int version_compat_check_refused(const VersionCompatCheck *c);

#endif /* SKYTALE_VERSION_COMPAT_CHECK_H */
