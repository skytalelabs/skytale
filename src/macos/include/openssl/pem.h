/* Reading an RSA public key from PEM ("BEGIN PUBLIC KEY", SubjectPublicKeyInfo):
 * the snapshot ledger's signing key (snapshot_ledger.c). The password callback
 * is never used for a public key, so it is untyped here; callers pass NULL. */
#ifndef SKYTALE_OPENSSL_PEM_H
#define SKYTALE_OPENSSL_PEM_H
#include <openssl/bio.h>
#include <openssl/evp.h>
#ifdef __cplusplus
extern "C" {
#endif
EVP_PKEY *PEM_read_bio_PUBKEY(BIO *bp, EVP_PKEY **x, void *cb, void *u);
#ifdef __cplusplus
}
#endif
#endif
