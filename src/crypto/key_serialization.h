/*
 * key_serialization.cpp's interface: the rotation index set client and
 * server must agree on, and the free for the bytes the crypto functions
 * return.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif


/*
 * Free bytes returned by library functions.
 */
void skytale_free_bytes(uint8_t* ptr);

/*
 * Return the rotation indices needed for a given slot count.
 * Fills indices array. Returns number of indices.
 */
int skytale_rotation_indices(int slot_count, int32_t* indices, int max_indices);

#ifdef __cplusplus
}
#endif
