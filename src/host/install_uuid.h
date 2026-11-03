/* Per-install uuid_v4, sent in the query of the /cache key upload and of
 * every /hop, so the hops name the keys this install uploaded. Every
 * install must get a distinct value, so no two installs' uploads go under
 * one name, and one install must keep its value across runs so the keys
 * it already uploaded stay usable. Minted once into <data_dir>/uuid at
 * mode 0600, reused thereafter. */
#ifndef INSTALL_UUID_H
#define INSTALL_UUID_H

#include <stddef.h>
#include <stdio.h>

/* Fills `len` random bytes; returns 0 on success. */
typedef int (*InstallUuidEntropy)(unsigned char *out, size_t len);

typedef struct {
    char dir[1024];
    char path[1024];
    InstallUuidEntropy entropy;
} InstallUuid;

void install_uuid_init(InstallUuid *u, const char *data_dir, InstallUuidEntropy entropy);

/* The production entropy source: /dev/urandom. */
int install_uuid_urandom(unsigned char *out, size_t len);

/* 1 when `s` is the canonical RFC 4122 text shape: 36 chars, 8-4-4-4-12
 * hex groups separated by dashes. Every uuid the client pins into its
 * URLs passes this first -- an unchecked one is an arbitrary string on
 * the wire, whether it came from the data dir or a config line. */
int install_uuid_valid(const char *s);

/* Copies the persisted uuid into `out`, minting and persisting one first
 * when the file is missing or implausible. Returns -1 when no entropy. */
int install_uuid_load_or_mint(const InstallUuid *u, char *out, size_t out_size);

/* The uuid every request is namespaced by. `configured` is the user's
 * override (a uuid= line in the config), which pins the namespace; it is
 * rejected unless it is a real uuid, because the value rides out in the
 * query of every URL. Without it the per-install uuid_v4 is minted once
 * into <data_dir>/uuid, with `entropy`, and reused across runs, so
 * concurrent installs never share a namespace and cannot invalidate each
 * other's uploaded keys. Returns 0 on success, -1 after reporting to `err`. */
int install_uuid_resolve(const char *configured, const char *data_dir,
                         InstallUuidEntropy entropy, char *out, size_t out_len,
                         FILE *err);

#endif
