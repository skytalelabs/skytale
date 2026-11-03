/*
 * Compile encryption.cpp yourself to verify:
 * - skytale_encrypt() wraps OpenFHE Encrypt(publicKey, plaintext)
 * - skytale_decrypt() wraps OpenFHE Decrypt(secretKey, ciphertext)
 * - the one Serialize call the secretKey reaches writes the private
 *   context file, which is encrypted under a device-bound key before it
 *   touches the disk; PublicContext below has no secretKey field, so
 *   nothing the client uploads can carry it
 */
#pragma once

#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <cstring>

#include "openfhe.h"
#include "cryptocontext-ser.h"
#include "key/key-ser.h"
#include "scheme/bfvrns/bfvrns-ser.h"

struct PrivateContext {
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc;
    lbcrypto::PublicKey<lbcrypto::DCRTPoly> publicKey;
    lbcrypto::PrivateKey<lbcrypto::DCRTPoly> secretKey;
};

struct PublicContext {
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc;
    lbcrypto::PublicKey<lbcrypto::DCRTPoly> publicKey;
    std::map<uint32_t, lbcrypto::EvalKey<lbcrypto::DCRTPoly>> rotationKeys;
    lbcrypto::EvalKey<lbcrypto::DCRTPoly> multKey;
    uint32_t ringDim = 0;
};

/* The one keypair a process holds, and whether it has been loaded. Every
 * encrypt, decrypt and eval-key upload takes the context from here;
 * skytale_crypto_ensure (crypto_pack.cpp) and skytale_crypto_setup
 * (encryption.cpp) are the only code that assigns it, and each step they
 * delegate to is handed the context as a parameter. */
extern PrivateContext g_priv;
extern bool g_ready;

inline std::string serializePublicContext(const PublicContext& ctx) {
    std::ostringstream os(std::ios::binary);
    lbcrypto::Serial::Serialize(ctx.cc, os, lbcrypto::SerType::BINARY);
    lbcrypto::Serial::Serialize(ctx.publicKey, os, lbcrypto::SerType::BINARY);
    return os.str();
}

inline void clearEvalKeys() {
    /* Eval keys are needed only for the /cache upload, never for
     * encrypt/decrypt. g_priv.cc keeps the context alive; only the
     * eval-key maps are wiped. PublicContext::rotationKeys holds a second
     * copy the caller clears itself. */
    lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::ClearEvalMultKeys();
    lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::ClearEvalAutomorphismKeys();
}
