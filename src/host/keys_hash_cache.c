#include "keys_hash_cache.h"
#include "atomic_io.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* On-disk format is "<pk_fnv> <32 hex>", no newline. */
static const char CACHE_NAME[] = "keys_hash_cache";

void keys_hash_cache_init(KeysHashCache *c, const char *data_dir) {
    snprintf(c->path, sizeof(c->path), "%s/%s", data_dir, CACHE_NAME);
}

uint32_t keys_hash_cache_fingerprint(const char *pk_path) {
    FILE *f = fopen(pk_path, "rb");
    if (!f) return 0;
    uint8_t buf[4096];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++)
        h = (h ^ buf[i]) * 16777619u;
    return h;
}

int keys_hash_cache_read(const KeysHashCache *c, uint32_t pk_fnv, char *out) {
    FILE *f = fopen(c->path, "r");
    if (!f) return 0;
    uint32_t stored = 0;
    char hex[36] = {0};
    int got = fscanf(f, "%u %32s", &stored, hex);
    fclose(f);
    if (got != 2 || strlen(hex) != KEYS_HASH_HEX_LEN || stored != pk_fnv) return 0;
    memcpy(out, hex, KEYS_HASH_HEX_LEN + 1);
    return 1;
}

void keys_hash_cache_write(const KeysHashCache *c, uint32_t pk_fnv, const char *hash_hex) {
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%u %s", pk_fnv, hash_hex);
    if (n > 0) atomic_write(c->path, buf, (size_t)n);
}

int keys_hash_cache_exists(const KeysHashCache *c) {
    return access(c->path, F_OK) == 0;
}

void keys_hash_cache_clear(const KeysHashCache *c) {
    unlink(c->path);
}
