/*
 * Skytale version constants and the client's config path.
 */
#ifndef SKYTALE_VERSION_H
#define SKYTALE_VERSION_H


#define SKYTALE_PROTOCOL_FMT_MAJOR 5
#define SKYTALE_PROTOCOL_FMT_MINOR 0
#define SKYTALE_PROTOCOL_FMT_FLOOR 0

/* The client's config file, spelled the way a user types it; its home has
 * one definition, generated into this header with the constants above. */
#define SKYTALE_CLIENT_CONFIG_PATH "~/.skytale/config"

#endif /* SKYTALE_VERSION_H */
