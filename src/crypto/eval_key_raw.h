/*
 * The eval-key wire format: the bit-packed blob a client uploads to /cache
 * and the server reads, and
 * the one rotation set a client generates keys for. Public-key material
 * only. Shared by pyfhe's common.h and the client's open crypto_pack.cpp, so
 * the bytes a user can audit are the bytes the server parses.
 */
#pragma once

#include <cstdint>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include "openfhe.h"

// The eval keys below are bit-packed by bit_pack.h, the same code the
// ciphertext transport uses.
#include "bit_pack.h"
using skytale_bits::pack_bits;

inline size_t packed_limb_bytes(uint32_t ringDim, uint8_t bits) {
    return ((size_t)ringDim * bits + 7) / 8;
}

// ---- Eval key serialization (bit-packed format) -----------------------------
// Header: [numKeys, numDigits, numLimbs, ringDim] (4 x uint64) + bitsPerLimb (numLimbs x uint8)
// Per key: [autoIdx(uint64)] + bit-packed bVector + bit-packed aVector
// Each limb is packed at its own modulus bit width rather than as a raw uint64.
// Rotation keys are keyed by automorphism index; the one mult (relin) key
// rides the same format at index 0.

using EvalKeyMap = std::map<uint32_t, lbcrypto::EvalKey<lbcrypto::DCRTPoly>>;

inline std::string serializeEvalKeysRaw(const EvalKeyMap& keyMap) {
    if (keyMap.empty()) return {};
    auto& firstKey = keyMap.begin()->second;
    size_t numDigits = firstKey->GetBVector().size();
    size_t numLimbs = firstKey->GetBVector()[0].GetNumOfElements();
    uint32_t ringDim = firstKey->GetBVector()[0].GetRingDimension();
    size_t numKeys = keyMap.size();

    std::vector<uint8_t> bitsPerLimb(numLimbs);
    for (size_t l = 0; l < numLimbs; l++)
        bitsPerLimb[l] = (uint8_t)firstKey->GetBVector()[0]
            .GetElementAtIndex(l).GetModulus().GetLengthForBase(2);

    size_t packedBytesPerKey = 8; // autoIdx
    for (size_t l = 0; l < numLimbs; l++)
        packedBytesPerKey += 2 * numDigits * packed_limb_bytes(ringDim, bitsPerLimb[l]);

    size_t headerSize = 4 * sizeof(uint64_t) + numLimbs;
    size_t totalSize = headerSize + numKeys * packedBytesPerKey;
    std::string result(totalSize, '\0');

    uint64_t* hdr = reinterpret_cast<uint64_t*>(&result[0]);
    hdr[0] = numKeys; hdr[1] = numDigits; hdr[2] = numLimbs; hdr[3] = ringDim;
    std::memcpy(&result[32], bitsPerLimb.data(), numLimbs);

    char* ptr = &result[headerSize];
    for (auto& [autoIdx, ek] : keyMap) {
        *reinterpret_cast<uint64_t*>(ptr) = autoIdx;
        ptr += 8;
        const auto& bv = ek->GetBVector();
        const auto& av = ek->GetAVector();
        for (size_t d = 0; d < numDigits; ++d)
            for (size_t l = 0; l < numLimbs; ++l) {
                size_t pb = packed_limb_bytes(ringDim, bitsPerLimb[l]);
                pack_bits(reinterpret_cast<const uint64_t*>(
                    &bv[d].GetElementAtIndex(l)[0]), ringDim, bitsPerLimb[l],
                    reinterpret_cast<uint8_t*>(ptr));
                ptr += pb;
            }
        for (size_t d = 0; d < numDigits; ++d)
            for (size_t l = 0; l < numLimbs; ++l) {
                size_t pb = packed_limb_bytes(ringDim, bitsPerLimb[l]);
                pack_bits(reinterpret_cast<const uint64_t*>(
                    &av[d].GetElementAtIndex(l)[0]), ringDim, bitsPerLimb[l],
                    reinterpret_cast<uint8_t*>(ptr));
                ptr += pb;
            }
    }
    return result;
}

// The only key set a client uploads: rotations by the powers of two below
// slots. Key generators call this; any larger set would only inflate the
// upload.
inline std::vector<int32_t> selectRotationIndices(size_t slots) {
    std::vector<int32_t> rotations;
    for (size_t p = 1; p < slots; p *= 2) rotations.push_back(static_cast<int32_t>(p));
    return rotations;
}
