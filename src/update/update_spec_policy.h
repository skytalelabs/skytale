/* Which product and which directories the self-update script may be
 * rendered for.
 *
 * update_script.h builds a /bin/sh script out of its caller's strings, and
 * the caller's strings are not all compiled in: the data directory follows
 * $SKYTALE_HOME and the install directory follows the executable's path,
 * so a value chosen by whoever starts the process reaches a script that
 * then runs curl, tar, chmod and mv. Deciding it here, in the open, is the
 * same move as the egress URL allowlist (egress_url_policy.h): the rule a
 * reader has to audit is one short file, not a format string.
 *
 * The product is an EXACT match against the release name compiled in
 * (SKYTALE_PRODUCT) -- it names the binary, the tarball and the release
 * URL, so there is no charset wide enough to be safe and narrow enough to
 * be useful.
 *
 * The directories ride in single-quoted shell assignments, where the only
 * byte that can end the quoted context is the single quote itself; a
 * backslash, a space, a dollar and a semicolon are all literal there. So
 * the rule is: an absolute path, no single quote, no control byte. A
 * stricter ASCII allowlist would also reject the home directories real
 * users have (accented and non-Latin names), and the failure mode is
 * silent -- the render returns -1 and the client simply never updates.
 */
#ifndef SKYTALE_UPDATE_SPEC_POLICY_H
#define SKYTALE_UPDATE_SPEC_POLICY_H

#include <string.h>

#include "client_product.h"

/* The one release this executable may update to: its own. */
static inline int update_product_allowed(const char *product) {
    return product && strcmp(product, client_product_name(SKYTALE_PRODUCT)) == 0;
}

/* An absolute path that cannot leave the single quotes it is written
 * inside, and cannot carry a newline into the script. */
static inline int update_dir_allowed(const char *dir) {
    if (!dir || dir[0] != '/') return 0;
    for (const unsigned char *p = (const unsigned char *)dir; *p; p++)
        if (*p == '\'' || *p < 0x20 || *p == 0x7f) return 0;
    return 1;
}

#endif /* SKYTALE_UPDATE_SPEC_POLICY_H */
