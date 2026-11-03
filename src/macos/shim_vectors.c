/* Proves the OpenSSL shim it is linked against computes what OpenSSL
 * computes. In this repository that is macos/openssl_shim.c, over
 * CommonCrypto.
 *
 * A shim that is merely close would not fail loudly: it would produce
 * plausible-looking digests, MACs or plaintext that are simply wrong, and
 * the failure would show up somewhere else entirely. So each primitive is
 * checked against a published test vector rather than against itself.
 *
 * Vectors: FIPS 180-4 (SHA-256), RFC 4231 case 1 (HMAC-SHA-256),
 * RFC 7914 (PBKDF2-HMAC-SHA-256).
 */
#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

static int fail_count = 0;

static void check(const char *name, const unsigned char *got,
                  const unsigned char *want, size_t n) {
    if (memcmp(got, want, n) == 0) {
        printf("  ok    %s\n", name);
        return;
    }
    fail_count++;
    printf("  FAIL  %s\n        got  ", name);
    for (size_t i = 0; i < n; i++) printf("%02x", got[i]);
    printf("\n        want ");
    for (size_t i = 0; i < n; i++) printf("%02x", want[i]);
    printf("\n");
}


static void test_sha256(void) {
    /* FIPS 180-4: SHA-256("abc") */
    const unsigned char want[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    unsigned char md[32];

    SHA256((const unsigned char *)"abc", 3, md);
    check("SHA256 one shot", md, want, 32);

    unsigned int n = 0;
    memset(md, 0, sizeof(md));
    EVP_Digest("abc", 3, md, &n, EVP_sha256(), NULL);
    check("EVP_Digest", md, want, 32);

    /* The streaming form hashes data that arrives in pieces, as a file
     * read part by part does. */
    memset(md, 0, sizeof(md));
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, "a", 1);
    EVP_DigestUpdate(ctx, "bc", 2);
    EVP_DigestFinal_ex(ctx, md, &n);
    EVP_MD_CTX_free(ctx);
    check("EVP_Digest streaming", md, want, 32);
}

static void test_hmac(void) {
    /* RFC 4231 test case 1 */
    unsigned char key[20];
    memset(key, 0x0b, sizeof(key));
    const unsigned char want[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7};
    unsigned char md[32];
    unsigned int n = 0;
    HMAC(EVP_sha256(), key, 20, (const unsigned char *)"Hi There", 8, md, &n);
    check("HMAC-SHA256", md, want, 32);
}

static void test_pbkdf2(void) {
    /* RFC 7914 section 11: PBKDF2-HMAC-SHA256("passwd", "salt", 1, 64) */
    const unsigned char want[16] = {
        0x55,0xac,0x04,0x6e,0x56,0xe3,0x08,0x9f,0xec,0x16,0x91,0xc2,0x25,0x44,0xb6,0x05};
    unsigned char out[64];
    PKCS5_PBKDF2_HMAC("passwd", 6, (const unsigned char *)"salt", 4, 1,
                      EVP_sha256(), 64, out);
    check("PBKDF2-HMAC-SHA256", out, want, 16);
    /* RFC 7914 section 11: PBKDF2-HMAC-SHA256("Password", "NaCl", 80000, 64);
     * a real iteration count, the shape the device key derivation uses. */
    const unsigned char want2[16] = {
        0x4d,0xdc,0xd8,0xf6,0x0b,0x98,0xbe,0x21,0x83,0x0c,0xee,0x5e,0xf2,0x27,0x01,0xf9};
    PKCS5_PBKDF2_HMAC("Password", 8, (const unsigned char *)"NaCl", 4, 80000,
                      EVP_sha256(), 64, out);
    check("PBKDF2-HMAC-SHA256 80000 iterations", out, want2, 16);
}

static void test_gcm_roundtrip(void) {
    /* The private context file is the only GCM user, and it always
     * decrypts what this same code encrypted, so a round trip plus a
     * rejected tag is the property that matters. */
    unsigned char key[32], iv[12], tag[16], ct[32], back[32];
    memset(key, 0x42, sizeof(key));
    memset(iv, 0x24, sizeof(iv));
    const char *msg = "private context bytes";
    size_t len = strlen(msg);
    int outl = 0;

    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(c, NULL, NULL, key, iv);
    EVP_EncryptUpdate(c, ct, &outl, (const unsigned char *)msg, (int)len);
    EVP_EncryptFinal_ex(c, ct + outl, &outl);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c);

    c = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_DecryptInit_ex(c, NULL, NULL, key, iv);
    EVP_DecryptUpdate(c, back, &outl, ct, (int)len);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag);
    int ok = EVP_DecryptFinal_ex(c, back + outl, &outl);
    EVP_CIPHER_CTX_free(c);

    if (ok && memcmp(back, msg, len) == 0) printf("  ok    AES-256-GCM round trip\n");
    else { fail_count++; printf("  FAIL  AES-256-GCM round trip\n"); }

    /* A corrupted tag must be refused. If it is not, a tampered private
     * context file would load as though it were genuine. */
    tag[0] ^= 0xff;
    c = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_DecryptInit_ex(c, NULL, NULL, key, iv);
    EVP_DecryptUpdate(c, back, &outl, ct, (int)len);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag);
    int bad = EVP_DecryptFinal_ex(c, back + outl, &outl);
    EVP_CIPHER_CTX_free(c);

    if (!bad) printf("  ok    AES-256-GCM rejects a corrupted tag\n");
    else { fail_count++; printf("  FAIL  corrupted GCM tag was accepted\n"); }
}


static void test_rand(void) {
    /* Not a statistical test. It catches the shim being wired to
     * something that returns a constant buffer, which would silently
     * repeat every IV, salt and token drawn from it. */
    unsigned char a[32] = {0}, b[32] = {0};
    if (!RAND_bytes(a, sizeof(a)) || !RAND_bytes(b, sizeof(b))) {
        fail_count++;
        printf("  FAIL  RAND_bytes reported failure\n");
        return;
    }
    unsigned char zero[32] = {0};
    if (memcmp(a, zero, 32) == 0 || memcmp(a, b, 32) == 0) {
        fail_count++;
        printf("  FAIL  RAND_bytes returned constant or zero bytes\n");
        return;
    }
    printf("  ok    RAND_bytes varies and is non-zero\n");
}

/* No published vector to match: the property is that the compare answers
 * equality at all and the wipe actually writes. The ciphertext seal's tag
 * compare and the key wipes rest on these two, and nothing else exercised
 * them. */
static void test_memcmp_and_cleanse(void) {
    unsigned char a[16] = {1, 2, 3}, b[16] = {1, 2, 3};
    if (CRYPTO_memcmp(a, b, sizeof(a)) != 0) {
        fail_count++;
        printf("  FAIL  CRYPTO_memcmp called equal buffers different\n");
        return;
    }
    b[15] = 9;
    if (CRYPTO_memcmp(a, b, sizeof(a)) == 0) {
        fail_count++;
        printf("  FAIL  CRYPTO_memcmp called differing buffers equal\n");
        return;
    }
    OPENSSL_cleanse(b, sizeof(b));
    unsigned char zero[16] = {0};
    if (memcmp(b, zero, sizeof(b)) != 0) {
        fail_count++;
        printf("  FAIL  OPENSSL_cleanse left bytes behind\n");
        return;
    }
    printf("  ok    CRYPTO_memcmp compares and OPENSSL_cleanse wipes\n");
}

/* RSA PKCS#1 v1.5 SHA-256: a 2048-bit pair made with `openssl genpkey`, the
 * message signed with `openssl dgst -sha256 -sign` and accepted by
 * `openssl dgst -sha256 -verify`. The snapshot ledger verifies exactly this
 * shape; a verify that accepted a changed byte would accept a forged record. */
static const char k_rsa_pub[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA910jEksd0SE0o+IScmfS\n"
    "YGsPEzqHfq20xf9kFgHln4oOgwywf5rUYcgzFtMvNnFZVLtvrdMJ4OznLIiFnqfA\n"
    "B98v8Y0e5ikWA02U8iX9ndhzbVS40n+Fu+f0EFsrQEElyVtAp3bANRXs2E10Nkef\n"
    "46t2lD1+xWimPQeIefjf8G+MQSTvOCVizlUaBlNv1Xj9lyOP67siZhkp2qRCeIT2\n"
    "7EVypqA9p66tFqFNy2+xcAZsUF2yjZwziRwBvIokRuLEuPuBDgeO7bNWUOzZPr/n\n"
    "lwWsOJkxonsowMonJt2tYoy3tywfaIEppQnver+iheV/MkBFrJD3jQc1AQdA9lxL\n"
    "iQIDAQAB\n"
    "-----END PUBLIC KEY-----\n";
static const char k_rsa_msg[] = "skytale snapshot ledger record";
static const unsigned char k_rsa_sig[] = {
    0xf6, 0x02, 0xf5, 0x68, 0xfb, 0xc2, 0x3f, 0x14, 0x8b, 0x3a, 0xbf, 0xd3,
    0xe3, 0x04, 0xf3, 0x30, 0x0e, 0xc9, 0x77, 0x54, 0xf2, 0xc6, 0x09, 0x43,
    0xac, 0x67, 0x2e, 0x45, 0x8f, 0x99, 0x0c, 0x82, 0x29, 0xfe, 0xe0, 0x06,
    0xd5, 0xeb, 0xf1, 0x5d, 0x8e, 0x1d, 0xcf, 0x3e, 0x20, 0x60, 0xe5, 0x8b,
    0xe7, 0x95, 0xfd, 0xb9, 0xf5, 0xe8, 0x6a, 0xe2, 0x3d, 0xf8, 0x55, 0xfc,
    0x00, 0xf5, 0xef, 0x51, 0x08, 0x0e, 0x3c, 0x43, 0xc5, 0x28, 0x55, 0xde,
    0x8e, 0x51, 0xa2, 0x90, 0xee, 0xd9, 0x5f, 0x7c, 0xdc, 0xe7, 0x21, 0x2e,
    0x03, 0xf3, 0xb4, 0x13, 0x78, 0x6b, 0x9e, 0xaf, 0x97, 0xa0, 0x10, 0x63,
    0x27, 0xab, 0xca, 0xc1, 0x35, 0x2e, 0x46, 0x2e, 0xf3, 0x61, 0x7e, 0x7b,
    0xe8, 0xc5, 0xb2, 0xce, 0xfa, 0x3e, 0x91, 0x35, 0x63, 0x0d, 0x78, 0xae,
    0x15, 0x7f, 0xe8, 0x9e, 0xbe, 0xdb, 0x81, 0x90, 0x96, 0x5d, 0xb8, 0xd4,
    0xaf, 0x94, 0x86, 0x41, 0x9c, 0x6b, 0x55, 0x3c, 0x9d, 0xca, 0xba, 0x78,
    0xa8, 0x5d, 0xb6, 0x47, 0xfb, 0xe6, 0xf1, 0x7d, 0xfc, 0x18, 0x4f, 0xc7,
    0x00, 0x26, 0x77, 0xb4, 0x65, 0x6c, 0x28, 0x6f, 0xfe, 0xd4, 0x43, 0x53,
    0xbf, 0x22, 0x5c, 0x63, 0xf5, 0x39, 0x59, 0x25, 0x1e, 0xd4, 0x35, 0x88,
    0x83, 0x7c, 0xa4, 0x7b, 0x35, 0xd2, 0xd1, 0x52, 0x8a, 0x6e, 0x0e, 0xd9,
    0x2b, 0xc5, 0xe6, 0xd9, 0x9b, 0x65, 0x4a, 0x42, 0x72, 0x0a, 0x4b, 0x57,
    0x0d, 0x0d, 0x5b, 0xed, 0xa8, 0xa8, 0xe0, 0x22, 0x3a, 0x3e, 0x62, 0x2c,
    0x8e, 0x15, 0x0f, 0x72, 0x25, 0xe6, 0xd4, 0x9c, 0x50, 0xbe, 0x8c, 0x8e,
    0xab, 0x35, 0x72, 0x19, 0xd9, 0xcc, 0x58, 0x52, 0x18, 0xf8, 0x3d, 0xff,
    0xab, 0xe0, 0x8c, 0x9e, 0xbc, 0x88, 0x86, 0x79, 0x81, 0x2b, 0x04, 0x8b,
    0x17, 0xe7, 0xf7, 0xa1,
};

/* 1 when `sig` verifies over `msg` under k_rsa_pub, 0 otherwise. */
static int rsa_verifies(const unsigned char *msg, size_t msg_len,
                        const unsigned char *sig, size_t sig_len) {
    BIO *bio = BIO_new_mem_buf(k_rsa_pub, -1);
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!key) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key) == 1 &&
             EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

static void expect(const char *name, int got, int want) {
    if (got == want) {
        printf("  ok    %s\n", name);
        return;
    }
    fail_count++;
    printf("  FAIL  %s (got %d, want %d)\n", name, got, want);
}

static void test_rsa_verify(void) {
    unsigned char msg[sizeof(k_rsa_msg) - 1], sig[sizeof(k_rsa_sig)];
    memcpy(msg, k_rsa_msg, sizeof(msg));
    memcpy(sig, k_rsa_sig, sizeof(sig));
    expect("RSA-SHA256 accepts the signed record", rsa_verifies(msg, sizeof(msg), sig, sizeof(sig)), 1);
    msg[0] ^= 1;
    expect("RSA-SHA256 refuses a changed record", rsa_verifies(msg, sizeof(msg), sig, sizeof(sig)), 0);
    msg[0] ^= 1;
    sig[sizeof(sig) - 1] ^= 1;
    expect("RSA-SHA256 refuses a changed signature", rsa_verifies(msg, sizeof(msg), sig, sizeof(sig)), 0);
    BIO *bio = BIO_new_mem_buf("-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----\n", -1);
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    expect("PEM_read_bio_PUBKEY refuses a malformed key", key != NULL, 0);
    EVP_PKEY_free(key);
}

int main(void) {
    printf("OpenSSL shim against published vectors:\n");
    test_sha256();
    test_hmac();
    test_pbkdf2();
    test_gcm_roundtrip();
    test_rand();
    test_rsa_verify();
    test_memcmp_and_cleanse();
    printf(fail_count ? "\n%d FAILED\n" : "\nall vectors matched\n", fail_count);
    return fail_count ? 1 : 0;
}
