/*
 * C entry points over the key helpers in common.h. Contract:
 * key_serialization.h.
 */
#include "key_serialization.h"
#include "common.h"   // selectRotationIndices

#include <cstring>
#include <vector>

using namespace lbcrypto;

extern "C" {


void skytale_free_bytes(uint8_t* ptr) {
    free(ptr);
}

int skytale_rotation_indices(int slot_count, int32_t* indices, int max_indices) {
    std::vector<int32_t> rot = selectRotationIndices(static_cast<size_t>(slot_count));
    int count = static_cast<int>(rot.size()) < max_indices
        ? static_cast<int>(rot.size()) : max_indices;
    std::memcpy(indices, rot.data(), count * sizeof(int32_t));
    return count;
}

}  // extern "C"
