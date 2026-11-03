/* RAND_bytes over the platform CSPRNG: getentropy on macOS. */
#ifndef SKYTALE_OPENSSL_RAND_H
#define SKYTALE_OPENSSL_RAND_H
#ifdef __cplusplus
extern "C" {
#endif
int RAND_bytes(unsigned char *buf, int num);
#ifdef __cplusplus
}
#endif
#endif
