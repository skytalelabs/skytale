/* OpenSSL calls the client makes, implemented over CommonCrypto.
 *
 * macOS ships no OpenSSL, and the auditable build is the build a user runs
 * to check the client, so it must not need a separately installed
 * OpenSSL. CommonCrypto is in libSystem, so this file supplies the calls
 * with no prerequisite at all: AES-256-GCM through CCCryptor's one-shot
 * calls, SHA-256 and HMAC-SHA256 through CC_SHA256 and CCHmac, PBKDF2
 * through CCKeyDerivationPBKDF, random bytes from the kernel CSPRNG, and
 * RSA PKCS#1 v1.5 SHA-256 verification through the Security framework.
 *
 * openssl/evp.h beside this file enumerates the surface, and
 * shim_vectors.c checks it against published FIPS and RFC vectors.
 */
#include <CommonCrypto/CommonCrypto.h>

/* One-shot GCM lives in CommonCrypto's SPI header, which the public SDK does
 * not ship; the symbols are exported by libSystem. Declared here so the
 * auditable build compiles from the public headers alone. */
CCCryptorStatus CCCryptorGCMOneshotEncrypt(
    CCAlgorithm alg, const void *key, size_t keyLength, const void *iv,
    size_t ivLength, const void *aData, size_t aDataLength,
    const void *dataIn, size_t dataInLength, void *cipherOut, void *tagOut,
    size_t tagLength);
CCCryptorStatus CCCryptorGCMOneshotDecrypt(
    CCAlgorithm alg, const void *key, size_t keyLength, const void *iv,
    size_t ivLen, const void *aData, size_t aDataLen, const void *dataIn,
    size_t dataInLength, void *dataOut, const void *tagIn, size_t tagLength);
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include <Security/Security.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

/* The cipher and digest selectors are only ever compared by identity, so
 * their addresses are the whole implementation. */
static const int k_aes_256_gcm = 0;
static const int k_sha256 = 0;

const EVP_CIPHER *EVP_aes_256_gcm(void) { return (const EVP_CIPHER *)&k_aes_256_gcm; }
const EVP_MD *EVP_sha256(void) { return (const EVP_MD *)&k_sha256; }


/* MODE_NONE until an init names a cipher this file implements. */
enum { MODE_NONE = 0, MODE_GCM = 1 };
enum { KEY_LEN = 32, TAG_LEN = 16, MAX_IV = 16, GCM_DEFAULT_IV = 12 };

/* ---------------------------------------------------------------- AES */

struct evp_cipher_ctx_st {
    int mode;
    int encrypting;
    unsigned char key[KEY_LEN];
    unsigned char iv[MAX_IV];
    int iv_len;                 /* GCM only; 12 unless a ctrl says otherwise */
    unsigned char tag[TAG_LEN];
    int have_tag;               /* a SET_TAG arrived, so a decrypt can check */
    /* GCM is one-shot here (see gcm_update): the single update's buffers,
     * remembered so final can run the decrypt once the tag is known. */
    const unsigned char *gcm_in;
    unsigned char *gcm_out;
    size_t gcm_len;
    int ready;
};

EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void) {
    EVP_CIPHER_CTX *c = calloc(1, sizeof(*c));
    if (c) c->iv_len = GCM_DEFAULT_IV;
    return c;
}

void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx) {
    if (!ctx) return;
    /* Key and IV are secret; do not leave them in freed heap for the next
     * allocation to expose. */
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    free(ctx);
}

int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr) {
    if (!ctx) return 0;
    switch (type) {
    case EVP_CTRL_GCM_SET_IVLEN:
        if (arg < 1 || arg > MAX_IV) return 0;
        ctx->iv_len = arg;
        return 1;
    case EVP_CTRL_GCM_GET_TAG:
        if (!ptr || arg < 0 || arg > TAG_LEN) return 0;
        memcpy(ptr, ctx->tag, (size_t)arg);
        return 1;
    case EVP_CTRL_GCM_SET_TAG:
        if (!ptr || arg < 0 || arg > TAG_LEN) return 0;
        memcpy(ctx->tag, ptr, (size_t)arg);
        ctx->have_tag = 1;
        return 1;
    default:
        return 1;
    }
}


/* OpenSSL allows initialising in two steps: once to name the cipher with a
 * NULL key, then again with the key and IV once a ctrl has set the IV
 * length. A NULL key here is that first step, not a failure. A cipher this
 * file does not implement is refused. */
static int cipher_init(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                       const unsigned char *key, const unsigned char *iv,
                       int encrypting) {
    if (!ctx) return 0;
    if (type == EVP_aes_256_gcm()) ctx->mode = MODE_GCM;
    else if (type) return 0;
    ctx->encrypting = encrypting;
    if (!key) return 1;
    if (!iv) return 0;

    memcpy(ctx->key, key, KEY_LEN);
    if (ctx->mode == MODE_GCM) {
        memcpy(ctx->iv, iv, (size_t)ctx->iv_len);
        ctx->gcm_len = 0;
        ctx->ready = 1;
        return 1;
    }
    return 0;
}

/* One update per GCM operation. CommonCrypto's only non-deprecated GCM
 * entry points are one-shot, which is also all the client asks for: the
 * private context file is encrypted and decrypted in a single update.
 * Encrypting produces the tag a later GET_TAG reads; decrypting cannot run
 * yet, because SET_TAG arrives after the update, so cipher_final does it. A
 * second update would silently drop the first one's bytes, so it fails. */
static int gcm_update(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                      const unsigned char *in, int inl) {
    if (ctx->gcm_len) return 0;
    ctx->gcm_in = in;
    ctx->gcm_out = out;
    ctx->gcm_len = (size_t)inl;
    if (outl) *outl = inl;
    if (!ctx->encrypting) return 1;
    return CCCryptorGCMOneshotEncrypt(kCCAlgorithmAES, ctx->key, KEY_LEN,
                                      ctx->iv, (size_t)ctx->iv_len, NULL, 0,
                                      in, (size_t)inl, out,
                                      ctx->tag, TAG_LEN) == kCCSuccess;
}

static int cipher_update(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                         const unsigned char *in, int inl) {
    if (!ctx || !ctx->ready || inl < 0) return 0;
    if (ctx->mode == MODE_GCM) return gcm_update(ctx, out, outl, in, inl);
    return 0;
}

int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                       ENGINE *impl, const unsigned char *key,
                       const unsigned char *iv) {
    (void)impl;
    return cipher_init(ctx, type, key, iv, 0);
}

int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type,
                       ENGINE *impl, const unsigned char *key,
                       const unsigned char *iv) {
    (void)impl;
    return cipher_init(ctx, type, key, iv, 1);
}

int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                      const unsigned char *in, int inl) {
    return cipher_update(ctx, out, outl, in, inl);
}

int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                      const unsigned char *in, int inl) {
    return cipher_update(ctx, out, outl, in, inl);
}

/* Finalising emits no bytes. A GCM encrypt already has its tag, and a
 * context that is not GCM has nothing to check. A GCM decrypt happens here: the tag is now known, and
 * a mismatch must fail, since that is the whole point of authenticating the
 * private context file. The plaintext is wiped on failure rather than handed
 * back unauthenticated. */
static int cipher_final(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) {
    (void)out;
    if (outl) *outl = 0;
    if (!ctx || ctx->mode != MODE_GCM) return 1;
    if (ctx->encrypting) return 1;
    if (!ctx->have_tag) return 0;

    if (CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, ctx->key, KEY_LEN,
                                   ctx->iv, (size_t)ctx->iv_len, NULL, 0,
                                   ctx->gcm_in, ctx->gcm_len, ctx->gcm_out,
                                   ctx->tag, TAG_LEN) == kCCSuccess)
        return 1;
    OPENSSL_cleanse(ctx->gcm_out, ctx->gcm_len);
    return 0;
}

int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) {
    return cipher_final(ctx, out, outl);
}

int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) {
    return cipher_final(ctx, out, outl);
}

/* ----------------------------------------------------------- PBKDF2 */

int PKCS5_PBKDF2_HMAC(const char *pass, int passlen,
                      const unsigned char *salt, int saltlen, int iter,
                      const EVP_MD *digest, int keylen, unsigned char *out) {
    (void)digest;   /* SHA-256 is the only digest the client asks for */
    return CCKeyDerivationPBKDF(kCCPBKDF2, pass, (size_t)passlen,
                                salt, (size_t)saltlen, kCCPRFHmacAlgSHA256,
                                (unsigned)iter, out,
                                (size_t)keylen) == kCCSuccess;
}

/* ------------------------------------------------------------- SHA-256 */

struct evp_md_ctx_st {
    CC_SHA256_CTX sha;
    EVP_PKEY *verify_key;       /* EVP_DigestVerifyInit's; not owned */
};

/* CC_SHA256_Update takes a 32-bit length, and a body hashed here may be
 * larger -- a cast would truncate silently, so feed it in chunks. */
enum { SHA_CHUNK = 1 << 30 };

static int sha256_feed(CC_SHA256_CTX *sha, const unsigned char *p, size_t n) {
    while (n) {
        CC_LONG chunk = n > SHA_CHUNK ? SHA_CHUNK : (CC_LONG)n;
        if (CC_SHA256_Update(sha, p, chunk) != 1) return 0;
        p += chunk;
        n -= chunk;
    }
    return 1;
}

EVP_MD_CTX *EVP_MD_CTX_new(void) {
    EVP_MD_CTX *c = calloc(1, sizeof(*c));
    if (c && CC_SHA256_Init(&c->sha) != 1) {
        free(c);
        return NULL;
    }
    return c;
}

void EVP_MD_CTX_free(EVP_MD_CTX *ctx) { free(ctx); }

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl) {
    (void)type; (void)impl;
    if (!ctx) return 0;
    return CC_SHA256_Init(&ctx->sha) == 1;
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt) {
    if (!ctx) return 0;
    return sha256_feed(&ctx->sha, d, cnt);
}

int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s) {
    if (!ctx) return 0;
    if (CC_SHA256_Final(md, &ctx->sha) != 1) return 0;
    if (s) *s = SHA256_DIGEST_LENGTH;
    return 1;
}

unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md) {
    /* OpenSSL allows md == NULL and returns a static buffer. The client
     * always passes one, so the static path is deliberately not reproduced:
     * it would be a thread-safety hazard for no caller. */
    if (!md) return NULL;
    CC_SHA256_CTX sha;
    if (CC_SHA256_Init(&sha) != 1 || !sha256_feed(&sha, d, n)
        || CC_SHA256_Final(md, &sha) != 1)
        return NULL;
    return md;
}

int EVP_Digest(const void *data, size_t count, unsigned char *md,
               unsigned int *size, const EVP_MD *type, ENGINE *impl) {
    (void)type; (void)impl;
    if (!SHA256(data, count, md)) return 0;
    if (size) *size = SHA256_DIGEST_LENGTH;
    return 1;
}

unsigned char *HMAC(const EVP_MD *evp_md, const void *key, int key_len,
                    const unsigned char *d, size_t n,
                    unsigned char *md, unsigned int *md_len) {
    (void)evp_md;
    if (!md) return NULL;
    CCHmac(kCCHmacAlgSHA256, key, (size_t)key_len, d, n, md);
    if (md_len) *md_len = SHA256_DIGEST_LENGTH;
    return md;
}

void OPENSSL_cleanse(void *ptr, size_t len) {
    /* Not memset: the compiler is entitled to drop a write to memory that is
     * never read again, which is precisely the buffers holding key material
     * here. Through a volatile pointer every store must happen. */
    volatile unsigned char *p = ptr;
    while (len--) *p++ = 0;
}

/* -------------------------------------------------------------- RAND */

/* getentropy is the kernel CSPRNG and takes at most 256 bytes per call. */
enum { ENTROPY_MAX = 256 };

int RAND_bytes(unsigned char *buf, int num) {
    if (!buf || num < 0) return 0;
    /* Not a userspace PRNG: this supplies IVs, salts and tokens (the
     * device-key salt among them), so a weak source here would be a real
     * weakness. */
    size_t left = (size_t)num;
    while (left) {
        size_t chunk = left > ENTROPY_MAX ? ENTROPY_MAX : left;
        if (getentropy(buf, chunk) != 0) return 0;
        buf += chunk;
        left -= chunk;
    }
    return 1;
}

/* Constant time, like OpenSSL's: the seal tag compare must not leak how many
 * leading bytes matched. */
int CRYPTO_memcmp(const void *a, const void *b, size_t len) {
    const unsigned char *x = a, *y = b;
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) diff |= x[i] ^ y[i];
    return diff;
}

/* ---------------------------------------------------- RSA verification */

struct bio_st {
    const char *data;
    size_t len;
};

BIO *BIO_new_mem_buf(const void *buf, int len) {
    BIO *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->data = buf;
    b->len = len < 0 ? strlen(buf) : (size_t)len;
    return b;
}

int BIO_free(BIO *a) {
    free(a);
    return 1;
}

struct evp_pkey_st { SecKeyRef key; };

/* SecItemImport reads the PEM armour and the SubjectPublicKeyInfo itself, so
 * no ASN.1 is parsed here; a PEM holding anything but one public key is
 * refused. */
EVP_PKEY *PEM_read_bio_PUBKEY(BIO *bp, EVP_PKEY **x, void *cb, void *u) {
    (void)x; (void)cb; (void)u;
    if (!bp) return NULL;
    CFDataRef pem = CFDataCreate(NULL, (const UInt8 *)bp->data, (CFIndex)bp->len);
    SecExternalFormat format = kSecFormatOpenSSL;
    SecExternalItemType type = kSecItemTypePublicKey;
    CFArrayRef items = NULL;
    OSStatus st = SecItemImport(pem, NULL, &format, &type, 0, NULL, NULL, &items);
    CFRelease(pem);
    EVP_PKEY *pkey = NULL;
    if (st == errSecSuccess && items && CFArrayGetCount(items) == 1
        && (pkey = calloc(1, sizeof(*pkey)))) {
        pkey->key = (SecKeyRef)CFRetain(CFArrayGetValueAtIndex(items, 0));
    }
    if (items) CFRelease(items);
    return pkey;
}

void EVP_PKEY_free(EVP_PKEY *pkey) {
    if (!pkey) return;
    CFRelease(pkey->key);
    free(pkey);
}

int EVP_DigestVerifyInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
                         const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey) {
    (void)e;
    if (pctx) *pctx = NULL;
    if (!ctx || !pkey || type != EVP_sha256()) return 0;
    ctx->verify_key = pkey;
    return 1;
}

int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen,
                     const unsigned char *tbs, size_t tbslen) {
    if (!ctx || !ctx->verify_key) return 0;
    CFDataRef msg = CFDataCreate(NULL, tbs, (CFIndex)tbslen);
    CFDataRef sg = CFDataCreate(NULL, sig, (CFIndex)siglen);
    Boolean ok = msg && sg && SecKeyVerifySignature(
        ctx->verify_key->key, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,
        msg, sg, NULL);
    if (msg) CFRelease(msg);
    if (sg) CFRelease(sg);
    return ok ? 1 : 0;
}
