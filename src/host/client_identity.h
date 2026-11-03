/* The client's identity and credential state as one value: the API key
 * every server request authenticates with, the base url those requests
 * go to, the data dir every on-disk cache lives under, the per-install
 * uuid that rides in the query of the /cache upload and of each /hop, the
 * X-Keys-Hash each /hop stamps and when the run may POST /cache again.
 *
 * No network symbol and no ambient input of its own: the entropy
 * the uuid is minted from is injected. */
#ifndef CLIENT_IDENTITY_H
#define CLIENT_IDENTITY_H

#include "install_uuid.h"
#include "keys_hash_cache.h"
#include "keys_upload_budget.h"

typedef struct {
    char api_key[512];
    char server_url[512];
    char data_dir[512];
    char uuid[128];
    char keys_hash[KEYS_HASH_HEX_LEN + 1];
    /* When this process may POST the key blob again: both composition roots
     * hand it to every KeysLifecycle they build. */
    KeysUploadBudget key_upload;
} ClientIdentity;

/* Copies data_dir, server_url and api_key (truncating) and creates the
 * data dir owner-only. For the CLI, which takes its uuid from the config
 * file when that names one and so must not mint here. */
void client_identity_set_paths(ClientIdentity *id, const char *data_dir,
                               const char *server_url, const char *api_key);


void client_identity_set_keys_hash(ClientIdentity *id, const char *hash);

#endif
