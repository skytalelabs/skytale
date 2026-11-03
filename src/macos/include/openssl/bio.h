/* A read-only memory BIO: the one BIO the client opens, to hand a PEM key
 * compiled into the binary to PEM_read_bio_PUBKEY. */
#ifndef SKYTALE_OPENSSL_BIO_H
#define SKYTALE_OPENSSL_BIO_H
#ifdef __cplusplus
extern "C" {
#endif
typedef struct bio_st BIO;
BIO *BIO_new_mem_buf(const void *buf, int len);
int BIO_free(BIO *a);
#ifdef __cplusplus
}
#endif
#endif
