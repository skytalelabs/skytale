/*
 * encryption.cpp's interface: the OpenFHE wrapper the rest of the client
 * calls. Every entry here takes and returns byte buffers, so the callers
 * never touch a C++ crypto type.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Generate encryption keys. Saves to data_dir for persistence.
 * Returns 0 on success, -1 on failure.
 */
int skytale_crypto_setup(const char* data_dir);

/*
 * Encrypt an int64 vector via OpenFHE BFV.
 * len must be 2 * slot_count.
 * Returns packed ciphertext bytes; caller must free().
 */
uint8_t* skytale_encrypt(const int64_t* plaintext, size_t len, size_t* out_len);

/*
 * Decrypt ciphertext bytes. Fills output array (2 * slot_count int64s).
 * Returns 0 on success; -1 with no context or a wrong out_len, -2 when the
 * bytes do not decode, -3 when decryption fails.
 */
int skytale_decrypt(const uint8_t* ct_bytes, size_t ct_len, int64_t* output, size_t out_len);

/*
 * Serialize public evaluation keys for server upload.
 * Returns payload blob; caller must free().
 */
uint8_t* skytale_serialize_eval_keys(size_t* out_len);

#ifdef __cplusplus
}
#endif
