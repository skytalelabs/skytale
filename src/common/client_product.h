/*
 * Release identity of the product an executable is built as: executable
 * name, release tarball stem, installer, config path and index header
 * value. The product is a compile-time constant, so the executable never
 * reads its own filename.
 */
#ifndef SKYTALE_CLIENT_PRODUCT_H
#define SKYTALE_CLIENT_PRODUCT_H

#include <stddef.h>
#include <stdio.h>

#include "version.h"

typedef enum {
    CLIENT_PRODUCT_SVS = 1,      /* the vulnerability scanner */
} ClientProduct;

/* SKYTALE_PRODUCT is the product this executable is built as; its build
 * sets it. The updater and the releases allowlist accept only its
 * release. */


/* The product's executable, the stem of its release tarball and, with a
 * leading dot, its home directory. */
static inline const char *client_product_name(ClientProduct product) {
    (void)product;
    return "skytale";
}

/* The value sent as X-Skytale-Index; "" sends no header. */
static inline const char *client_product_index(ClientProduct product) {
    (void)product;
    return "svs";
}

/* The one definition of the installer: every update, floor and reinstall
 * message quotes this, so no message can name another script. */
static inline const char *client_install_command(ClientProduct product) {
    (void)product;
    return "curl -sL https://skytalelabs.com/install.sh | bash";
}

/* Where the product's api_key lives, spelled the way a user would type
 * it. Comes from the one definition of the config home, which every
 * helper that writes a key renders from as well. */
static inline const char *client_config_path(ClientProduct product) {
    (void)product;
    return SKYTALE_CLIENT_CONFIG_PATH;
}

/* The one spelling of the out-of-date line, written into out[out_len] with
 * its trailing newline. Two call sites report it, and they must not drift. */
static inline void client_stale_binary_line(ClientProduct product, char *out, size_t out_len) {
    (void)snprintf(out, out_len, "%s: binary out of date -- run: %s\n",
                   client_product_name(product), client_install_command(product));
}

#endif /* SKYTALE_CLIENT_PRODUCT_H */
