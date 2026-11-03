#include "client_identity.h"

#include <stdio.h>

#include "private_io.h"

void client_identity_set_keys_hash(ClientIdentity *id, const char *hash) {
    (void)snprintf(id->keys_hash, sizeof(id->keys_hash), "%s", hash);
}

void client_identity_set_paths(ClientIdentity *id, const char *data_dir,
                               const char *server_url, const char *api_key) {
    (void)snprintf(id->data_dir, sizeof(id->data_dir), "%s", data_dir);
    (void)snprintf(id->server_url, sizeof(id->server_url), "%s", server_url);
    (void)snprintf(id->api_key, sizeof(id->api_key), "%s", api_key);
    mkdir_private_tree(id->data_dir);
}

