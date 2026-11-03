/* An OpenSSL surface, declared for a platform that has no OpenSSL to link,
 * such as macOS: AES-256-GCM, SHA-256 (one-shot and EVP digest),
 * HMAC-SHA256, PBKDF2-HMAC-SHA256, RSA PKCS#1 v1.5 SHA-256 signature
 * verification, RAND_bytes, CRYPTO_memcmp and OPENSSL_cleanse. That is the
 * whole list.
 *
 * macos/openssl_shim.c implements it over the CommonCrypto in libSystem,
 * and the auditable build compiles it from source. A vetted library rather
 * than a hand-written implementation, because the client's privacy rests
 * on its cryptography being trustworthy and auditable, and bespoke AES
 * would undercut exactly that. shim_vectors.c holds it to published FIPS
 * and RFC vectors.
 *
 * On Linux the client links OpenSSL itself. Both are byte-compatible
 * standard primitives, but they are different implementations.
 */
#ifndef SKYTALE_OPENSSL_EVP_H
#define SKYTALE_OPENSSL_EVP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_md_st EVP_MD;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct engine_st ENGINE;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;

const EVP_MD *EVP_sha256(void);

EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void);
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx);

int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                       ENGINE *impl, const unsigned char *key,
                       const unsigned char *iv);
int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                      const unsigned char *in, int inl);
int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);

int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                       ENGINE *impl, const unsigned char *key,
                       const unsigned char *iv);
int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                      const unsigned char *in, int inl);
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl);

EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);

int EVP_Digest(const void *data, size_t count, unsigned char *md,
               unsigned int *size, const EVP_MD *type, ENGINE *impl);

/* RSA PKCS#1 v1.5 over SHA-256, the snapshot ledger's signature
 * (snapshot_ledger.c). Init only binds the key: the one-shot verify hashes. */
void EVP_PKEY_free(EVP_PKEY *pkey);
int EVP_DigestVerifyInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
                         const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey);
int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen,
                     const unsigned char *tbs, size_t tbslen);

unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md);

unsigned char *HMAC(const EVP_MD *evp_md, const void *key, int key_len,
                    const unsigned char *d, size_t n,
                    unsigned char *md, unsigned int *md_len);


/* AES-256-GCM and PBKDF2, used by device_key.h for the private
 * context file. GCM follows OpenSSL's two-step init: the first call names
 * the cipher, a ctrl sets the IV length, then a second call supplies key
 * and IV. */
#define SHA256_DIGEST_LENGTH 32
#define EVP_MAX_BLOCK_LENGTH 32
#define EVP_CTRL_GCM_SET_IVLEN 0x9
#define EVP_CTRL_GCM_GET_TAG   0x10
#define EVP_CTRL_GCM_SET_TAG   0x11

/* Zeroes secret material so the compiler cannot elide the write. */
void OPENSSL_cleanse(void *ptr, size_t len);

const EVP_CIPHER *EVP_aes_256_gcm(void);
int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr);

int PKCS5_PBKDF2_HMAC(const char *pass, int passlen,
                      const unsigned char *salt, int saltlen, int iter,
                      const EVP_MD *digest, int keylen, unsigned char *out);

#ifdef __cplusplus
}
#endif

int CRYPTO_memcmp(const void *a, const void *b, size_t len);

#endif
