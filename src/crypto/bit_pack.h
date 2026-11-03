/*
 * Generic N-bit little-endian packing, used by the ciphertext transport (ct_transport.cpp) to lay OpenFHE polynomial
 * coefficients into a byte stream and back. Shipped as source so the whole
 * plaintext -> ciphertext -> wire path is code you compile.
 *
 * Widths are read off the wire, so this carries width_supported, and both loops carry their bits in units no
 * wider than a byte so that no width in 1..64 can spill a 64-bit
 * accumulator. The byte stream is unchanged -- values little-endian,
 * least significant bit first, value i starting at bit i*bits.
 */
#ifndef SKYTALE_BIT_PACK_H
#define SKYTALE_BIT_PACK_H

#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace skytale_bits {

inline uint64_t bit_mask(uint8_t bits) {
    return (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1);
}

/* The field widths these two functions are defined for. A width arrives
 * from the wire as a byte (ct_transport.cpp reads it out of the response
 * header), and neither end of the range decodes to anything: a 0-bit
 * field carries no data at all, so every coefficient would read as zero
 * from an empty payload, and gathering a field wider than 64 shifts a
 * byte by 64 or more, which is undefined in C++. Check the width before
 * deriving any size from it. */
inline bool width_supported(uint8_t bits) { return bits >= 1 && bits <= 64; }

/* Each value goes in in chunks of at most 8 bits. Shifting a whole value
 * onto a pending remainder instead drops its top `filled` bits off the
 * 64-bit word at any width over 57. */
inline void pack_bits(const uint64_t* vals, size_t count, uint8_t bits, uint8_t* out) {
    const uint64_t mask = bit_mask(bits);
    unsigned buf = 0;
    unsigned filled = 0;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        uint64_t v = vals[i] & mask;
        for (unsigned left = bits; left > 0;) {
            unsigned take = 8 - filled;
            if (take > left) take = left;
            buf |= (unsigned)(v & ((1ULL << take) - 1)) << filled;
            v >>= take;
            filled += take;
            left -= take;
            if (filled == 8) {
                out[pos++] = (uint8_t)buf;
                buf = 0;
                filled = 0;
            }
        }
    }
    if (filled > 0) out[pos] = (uint8_t)buf;
}

/* Each value is gathered from its own bit offset: a rolling accumulator
 * would have to hold bits + 7 bits at once, which no width over 57
 * fits. */
inline void unpack_bits(const uint8_t* in, size_t input_size, size_t count,
                        uint8_t bits, uint64_t* out) {
    const uint64_t mask = bit_mask(bits);
    const unsigned width = bits;
    for (size_t i = 0; i < count; i++) {
        const size_t offset = i * (size_t)width;
        size_t pos = offset / 8;
        const unsigned lead = (unsigned)(offset % 8);
        if ((offset + width + 7) / 8 > input_size)
            throw std::runtime_error("truncated ciphertext: read past buffer");
        /* The first byte contributes its 8 - lead high bits; every later
         * byte lands above what is already gathered, and the loop stops
         * as soon as `width` bits are in, so no shift reaches 64. */
        uint64_t v = (uint64_t)in[pos++] >> lead;
        for (unsigned got = 8 - lead; got < width; got += 8)
            v |= (uint64_t)in[pos++] << got;
        out[i] = v & mask;
    }
}

}  // namespace skytale_bits

#endif  // SKYTALE_BIT_PACK_H
