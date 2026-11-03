/*
 * The config file: $SKYTALE_HOME/config, else config in the product's home
 * directory (client_config_path in client_product.h spells it).
 *
 * One key=value per line, every key optional, the whole file optional.
 * Parsing only: which default a missing key falls back to belongs to the
 * composition root.
 */
#ifndef SKYTALE_CLIENT_CONFIG_H
#define SKYTALE_CLIENT_CONFIG_H

/* The keys the client reads. Each string is NULL when its line is absent
 * and otherwise owned by this struct for the life of the process. */
typedef struct {
    const char *api_key;      /* api_key= */
    const char *uuid;         /* uuid=: used instead of the generated install uuid */
    const char *auto_update;  /* auto_update=off turns self-updating off */
} ClientConfig;

/* Read <skytale_home>/config into `out`, which is cleared first. An
 * unreadable or absent file is not an error: every field keeps its empty
 * value. Unrecognised keys are ignored. */
void client_config_load(const char *skytale_home, ClientConfig *out);

/* The key the client authenticates with, never NULL: a non-empty
 * `env_key` (SKYTALE_API_KEY, which an MCP client can set in this
 * server's environment) beats the file's api_key=, which beats "". */
const char *client_config_api_key(const ClientConfig *cfg, const char *env_key);

#endif /* SKYTALE_CLIENT_CONFIG_H */
