#include "install_uuid.h"

#include "home_lock.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

void install_uuid_init(InstallUuid *u, const char *data_dir, InstallUuidEntropy entropy) {
    (void)snprintf(u->dir, sizeof(u->dir), "%s", data_dir);
    (void)snprintf(u->path, sizeof(u->path), "%s/uuid", data_dir);
    u->entropy = entropy;
}

int install_uuid_urandom(unsigned char *out, size_t len) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

int install_uuid_valid(const char *s) {
    if (!s || strlen(s) != 36) return 0;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return 0;
        } else if (!strchr("0123456789abcdefABCDEF", s[i])) {
            return 0;
        }
    }
    return 1;
}

/* The stored value is pinned into the query of the /hop and /cache URLs,
 * so only the canonical 8-4-4-4-12 shape is loaded: any other
 * line in this file is query text wearing a uuid's name, and the mint
 * below replaces it. */
static int load_existing(const InstallUuid *u, char *out, size_t out_size) {
    FILE *f = fopen(u->path, "r");
    if (!f) return 0;
    char buf[64];
    int ok = fgets(buf, sizeof(buf), f) != NULL;
    fclose(f);
    if (!ok) return 0;
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';
    if (!install_uuid_valid(buf) || strlen(buf) >= out_size) return 0;
    snprintf(out, out_size, "%s", buf);
    return 1;
}

static void format_v4(const unsigned char rnd[16], char hex[40]) {
    unsigned char b[16];
    memcpy(b, rnd, 16);
    /* RFC 4122 v4: top nibble of byte 6 is 4; top two bits of byte 8 are 10. */
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    snprintf(hex, 40,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* tmp + chmod + rename: the uuid is a per-install fingerprint, so it is
 * never readable by other users on a shared host, not even transiently. */
static void persist(const InstallUuid *u, const char *hex) {
    char tmp[1100];
    snprintf(tmp, sizeof(tmp), "%s.tmp", u->path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fputs(hex, f);
    fclose(f);
    chmod(tmp, 0600);
    rename(tmp, u->path);
}

static int load_or_mint(const InstallUuid *u, char *out, size_t out_size) {
    if (load_existing(u, out, out_size)) return 0;
    unsigned char rnd[16];
    if (u->entropy(rnd, sizeof(rnd)) != 0) return -1;
    char hex[40];
    format_v4(rnd, hex);
    persist(u, hex);
    snprintf(out, out_size, "%s", hex);
    return 0;
}

/* Under the home lock, so processes starting together on a fresh home
 * agree on one uuid instead of each minting its own. */
int install_uuid_load_or_mint(const InstallUuid *u, char *out, size_t out_size) {
    int lock = home_lock_acquire(u->dir);
    int rc = load_or_mint(u, out, out_size);
    home_lock_release(lock);
    return rc;
}

int install_uuid_resolve(const char *configured, const char *data_dir,
                         InstallUuidEntropy entropy, char *out, size_t out_len,
                         FILE *err) {
    if (configured) {
        if (!install_uuid_valid(configured)) {
            (void)fprintf(err, "skytale: config uuid= is not a uuid (8-4-4-4-12 hex)\n");
            return -1;
        }
        (void)snprintf(out, out_len, "%s", configured);
        return 0;
    }
    InstallUuid install_uuid;
    install_uuid_init(&install_uuid, data_dir, entropy);
    if (install_uuid_load_or_mint(&install_uuid, out, out_len) == 0) return 0;
    (void)fprintf(err, "skytale: failed to load/mint client uuid in %s\n", data_dir);
    return -1;
}
