/*
 * Ciphertext transport: serialize an OpenFHE ciphertext to wire bytes and
 * back. Shipped as source (the audit build compiles it) so there is NO
 * closed code between your plaintext and the socket on the query path.
 *
 * Read it and see: ct_encode takes ONLY the ciphertext. It reads no
 * global, no query, no machine identifier -- it lays the two polynomial
 * element arrays into a byte stream via bit_pack.h and returns them. There
 * is nowhere for it to slip anything in, and nothing it could slip in from.
 * ct_decode is the inverse, and touches no secret key.
 */
#include "ct_transport.h"
#include "bit_pack.h"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

using namespace lbcrypto;
using skytale_bits::pack_bits;
using skytale_bits::unpack_bits;
using skytale_bits::width_supported;

uint8_t* ct_encode(const Ciphertext<DCRTPoly>& ct, size_t* out_len) {
    *out_len = 0;

    const auto& elems = ct->GetElements();
    size_t numLimbs = elems[0].GetNumOfElements();
    size_t ringDim = elems[0].GetElementAtIndex(0).GetLength();
    uint8_t bits = (uint8_t)elems[0].GetElementAtIndex(0).GetModulus()
                   .GetLengthForBase(2);

    size_t coeffs = numLimbs * ringDim;
    size_t packed_bytes = (coeffs * bits + 7) / 8;
    size_t header = 6;
    size_t total = header + 2 * packed_bytes;

    auto* result = static_cast<uint8_t*>(malloc(total));
    if (!result) return nullptr;
    result[0] = (uint8_t)numLimbs;
    uint32_t rd = (uint32_t)ringDim;
    std::memcpy(result + 1, &rd, 4);
    result[5] = bits;

    std::vector<uint64_t> vals(coeffs);
    for (size_t l = 0; l < numLimbs; l++) {
        const uint64_t* p = reinterpret_cast<const uint64_t*>(
            &elems[0].GetElementAtIndex(l)[0]);
        std::memcpy(&vals[l * ringDim], p, ringDim * sizeof(uint64_t));
    }
    pack_bits(vals.data(), coeffs, bits, result + header);

    for (size_t l = 0; l < numLimbs; l++) {
        const uint64_t* p = reinterpret_cast<const uint64_t*>(
            &elems[1].GetElementAtIndex(l)[0]);
        std::memcpy(&vals[l * ringDim], p, ringDim * sizeof(uint64_t));
    }
    pack_bits(vals.data(), coeffs, bits, result + header + packed_bytes);

    *out_len = total;
    return result;
}

// The container the wire limbs are copied into: the public key's encryption
// of zero, scaled down to the wire's limb count. Building one is an Encrypt
// plus a scale-down per dropped limb, so one per (context, limb count)
// is kept and cloned; a clone copies coefficient arrays and nothing else. It holds no secret
// and no query. Null when the wire declares more limbs than the tower.
static Ciphertext<DCRTPoly> decode_template(const CryptoContext<DCRTPoly>& cc,
                                            const PublicKey<DCRTPoly>& pk,
                                            size_t numLimbs) {
    static CryptoContext<DCRTPoly> cachedCc;
    static PublicKey<DCRTPoly> cachedPk;
    static std::vector<Ciphertext<DCRTPoly>> cached(16);
    if (cachedCc != cc || cachedPk != pk) {
        cached.assign(16, nullptr);
        cachedCc = cc;
        cachedPk = pk;
    }
    if (cached[numLimbs]) return cached[numLimbs]->Clone();

    size_t ringDim = cc->GetRingDimension();
    auto templateCt = cc->Encrypt(pk,
        cc->MakePackedPlaintext(std::vector<int64_t>(ringDim / 2, 0)));
    auto cryptoParams = std::dynamic_pointer_cast<CryptoParametersRNS>(
        templateCt->GetCryptoParameters());
    auto& cv = templateCt->GetElements();
    size_t templateLimbs = cv[0].GetNumOfElements();
    // templateLimbs - numLimbs is unsigned: a wire header declaring more limbs
    // than this context's tower has would underflow and run the drop loop wild.
    if (numLimbs > templateLimbs) return nullptr;
    for (size_t lvl = 0; lvl < templateLimbs - numLimbs; ++lvl) {
        size_t sizeQ = cryptoParams->GetElementParams()->GetParams().size();
        size_t diffQl = sizeQ - cv[0].GetNumOfElements();
        for (size_t i = 0; i < cv.size(); ++i) {
            cv[i].DropLastElementAndScale(
                cryptoParams->GetQlQlInvModqlDivqlModq(diffQl),
                cryptoParams->GetqlInvModq(diffQl));
        }
    }
    cached[numLimbs] = templateCt;
    return templateCt->Clone();
}

int ct_decode(const uint8_t* bytes, size_t len,
              const CryptoContext<DCRTPoly>& cc,
              const PublicKey<DCRTPoly>& pk,
              Ciphertext<DCRTPoly>& ct_out) {
    if (len <= 6 || bytes[0] == 0 || bytes[0] >= 16) return -2;

    uint8_t numLimbs = bytes[0];
    uint32_t ringDim;
    std::memcpy(&ringDim, bytes + 1, 4);
    uint8_t bits = bytes[5];
    // ringDim is used below as a memcpy length into limb buffers whose size is
    // fixed by this context, not by the wire: a larger declared dimension
    // (params drift, corruption) would overflow them.
    if (ringDim != cc->GetRingDimension()) return -2;
    // bits is the wire's own byte and reaches bit_pack.h as a shift count:
    // 0 makes every coefficient read zero out of an empty payload, and
    // anything over 64 shifts a byte past the word. Refuse the width
    // before it sizes packed_bytes.
    if (!width_supported(bits)) return -2;
    size_t coeffs = (size_t)numLimbs * ringDim;
    size_t packed_bytes = (coeffs * bits + 7) / 8;
    size_t expected = 6 + 2 * packed_bytes;
    if (len != expected) return -2;

    auto templateCt = decode_template(cc, pk, numLimbs);
    if (!templateCt) return -2;

    std::vector<uint64_t> c0(coeffs), c1(coeffs);
    unpack_bits(bytes + 6, packed_bytes, coeffs, bits, c0.data());
    unpack_bits(bytes + 6 + packed_bytes, len - 6 - packed_bytes, coeffs, bits, c1.data());
    auto& elems = templateCt->GetElements();
    for (size_t l = 0; l < numLimbs; l++) {
        std::memcpy(&elems[0].GetAllElements()[l][0],
                    &c0[l * ringDim], ringDim * sizeof(uint64_t));
        std::memcpy(&elems[1].GetAllElements()[l][0],
                    &c1[l * ringDim], ringDim * sizeof(uint64_t));
    }
    ct_out = templateCt;
    return 0;
}
