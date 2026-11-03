#pragma once

#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <mutex>
#include <cstring>
#include "openfhe.h"
#include "cryptocontext-ser.h"
#include "key/key-ser.h"
#include "scheme/bfvrns/bfvrns-ser.h"
#include "scheme/bfvrns/gen-cryptocontext-bfvrns.h"
#include "device_key.h"
#include "eval_key_raw.h"

// No "using namespace lbcrypto" here; each .cpp adds its own after all includes.



// ============================================================================
// Crypto context
// ============================================================================

struct PrivateContext {
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc;
    lbcrypto::PublicKey<lbcrypto::DCRTPoly> publicKey;
    lbcrypto::PrivateKey<lbcrypto::DCRTPoly> secretKey;
};

struct PublicContext {
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc;
    lbcrypto::PublicKey<lbcrypto::DCRTPoly> publicKey;
    // Rotation eval keys, indexed by automorphism index. Owned locally --
    // no dependency on OpenFHE's global static maps.
    std::map<uint32_t, lbcrypto::EvalKey<lbcrypto::DCRTPoly>> rotationKeys;
    // Multiplication (relinearization) key. Owned locally.
    lbcrypto::EvalKey<lbcrypto::DCRTPoly> multKey;
    // Cached trivial getters -- avoid virtual dispatch per query.
    uint32_t ringDim = 0;
};


// OpenFHE keeps process-wide statics with no lock of their own:
// CryptoContextFactory::AllContexts (every Serial::Deserialize of a
// context, key or ciphertext walks it) and the eval-key maps on
// CryptoContextImpl. Several threads may enter this library at once, so every entry point that touches them
// serializes on this one mutex.
inline std::mutex& openfheGlobalLock() {
    static std::mutex m;
    return m;
}


inline std::string serializePublicContext(const PublicContext& ctx) {
    std::ostringstream os(std::ios::binary);
    lbcrypto::Serial::Serialize(ctx.cc, os, lbcrypto::SerType::BINARY);
    lbcrypto::Serial::Serialize(ctx.publicKey, os, lbcrypto::SerType::BINARY);
    return os.str();
}

inline void initPublicContextCache(PublicContext& ctx) {
    ctx.ringDim = static_cast<uint32_t>(ctx.cc->GetRingDimension());
}


inline PublicContext extractPublicContext(const PrivateContext& priv) {
    std::lock_guard<std::mutex> guard(openfheGlobalLock());
    PublicContext ctx;
    ctx.cc = priv.cc;
    ctx.publicKey = priv.publicKey;
    initPublicContextCache(ctx);
    std::string tag = priv.publicKey->GetKeyTag();
    try {
        const auto& globalMap =
            lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::GetEvalAutomorphismKeyMap(tag);
        ctx.rotationKeys = globalMap;
    } catch (...) {}
    try {
        const auto& multKeys =
            lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::GetEvalMultKeyVector(tag);
        if (!multKeys.empty()) ctx.multKey = multKeys[0];
    } catch (...) {}
    return ctx;
}


// ============================================================================
// Key generation helpers
// ============================================================================

inline void clearEvalKeys() {
    std::lock_guard<std::mutex> guard(openfheGlobalLock());
    // ReleaseAllContexts() only empties the factory's context vector. Eval
    // keys live in separate statics on CryptoContextImpl keyed by key tag
    // (s_evalMultKeyMap / s_evalAutomorphismKeyMap), so without these two
    // calls every generated rotation and mult key stays resident for the
    // life of the process.
    lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::ClearEvalMultKeys();
    lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::ClearEvalAutomorphismKeys();
    lbcrypto::CryptoContextFactory<lbcrypto::DCRTPoly>::ReleaseAllContexts();
}

inline std::string serializeRotationKeysRaw(const PublicContext& ctx) {
    return serializeEvalKeysRaw(ctx.rotationKeys);
}

inline std::string serializeMultKeyRaw(const PublicContext& ctx) {
    if (!ctx.multKey) return {};
    return serializeEvalKeysRaw({{0u, ctx.multKey}});
}



