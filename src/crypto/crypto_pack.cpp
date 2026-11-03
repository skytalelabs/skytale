/*
 * Key custody, shipped as source: the one key pair a process holds, its
 * load from disk, and the eval keys the /cache upload carries. Closed code
 * reaches none of it except through the C entry points below and in
 * encryption.h, so the public key every Encrypt() uses and every byte of
 * the key upload come from code you compiled.
 *
 * No query plaintext ever passes through this code.
 *
 * The FHE private context file is encrypted at rest with AES-256-GCM,
 * device-bound via PBKDF2. See device_key.h for the crypto rationale.
 */
#include "crypto_pack.h"
#include "crypto.h"
#include "encryption.h"
#include "eval_key_raw.h"
#include "device_key.h"
#include "keystore_secret.h"
#include "secret_wipe.h"

#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace lbcrypto;

static constexpr size_t RING_DIM = 8192;
/* [cc_size:u64, pk_size:u64, sk_size:u64] ahead of the three blobs. */
static constexpr size_t SIZE_HEADER_LEN = 24;

/* The process's key state. In this file only skytale_crypto_ensure below
 * writes it (skytale_crypto_setup in encryption.cpp is the other writer);
 * every step it delegates to takes the context as a parameter. */
PrivateContext g_priv;
bool g_ready = false;

static std::string path_private_ctx(const std::string& data_dir) {
    return data_dir + "/private_ctx.bin";
}

std::vector<int32_t> get_rotation_indices() {
    return selectRotationIndices(RING_DIM / 2);
}

/* The public half of `priv` plus the eval keys skytale_serialize_eval_keys
 * just generated into OpenFHE's static maps; PublicContext has no secret
 * key field to copy. */
PublicContext extract_pub(const PrivateContext& priv) {
    std::string tag = priv.publicKey->GetKeyTag();
    return PublicContext{priv.cc, priv.publicKey,
                         CryptoContextImpl<DCRTPoly>::GetEvalAutomorphismKeyMap(tag),
                         CryptoContextImpl<DCRTPoly>::GetEvalMultKeyVector(tag).at(0),
                         static_cast<uint32_t>(priv.cc->GetRingDimension())};
}

// ============================================================================
// Loading the saved context
// ============================================================================

/* Byte length of each serialized part. */
struct ContextParts {
    uint64_t cc_sz;
    uint64_t pk_sz;
    uint64_t sk_sz;
};

/* False when the size header does not describe the file: any component
 * past the end, or a sum past it, would be an overread rather than a
 * failed deserialization. Each part is bounded by the file size first, so
 * the sum cannot overflow. */
static bool read_part_sizes(const std::string& blob, ContextParts& parts) {
    if (blob.size() < SIZE_HEADER_LEN) return false;
    const char* p = blob.data();
    parts.cc_sz = *reinterpret_cast<const uint64_t*>(p);
    parts.pk_sz = *reinterpret_cast<const uint64_t*>(p + 8);
    parts.sk_sz = *reinterpret_cast<const uint64_t*>(p + 16);
    size_t file_sz = blob.size();
    return parts.cc_sz <= file_sz && parts.pk_sz <= file_sz &&
           parts.sk_sz <= file_sz &&
           SIZE_HEADER_LEN + parts.cc_sz + parts.pk_sz + parts.sk_sz <= file_sz;
}

template <typename Key>
static void deserialize_part(Key& key, const char* bytes, uint64_t len) {
    std::istringstream is(std::string(bytes, len), std::ios::binary);
    Serial::Deserialize(key, is, SerType::BINARY);
}

/* The saved cc, public key and secret key into `priv`. False when the
 * bytes are not what this build serialized -- a header that does not fit
 * the file, or a stale file from an incompatible OpenFHE version. */
static bool deserialize_context(const std::string& blob, PrivateContext& priv) {
    ContextParts parts;
    if (!read_part_sizes(blob, parts)) return false;
    const char* p = blob.data() + SIZE_HEADER_LEN;
    try {
        deserialize_part(priv.cc, p, parts.cc_sz);
        deserialize_part(priv.publicKey, p + parts.cc_sz, parts.pk_sz);
        deserialize_part(priv.secretKey, p + parts.cc_sz + parts.pk_sz,
                         parts.sk_sz);
    } catch (...) {
        return false;
    }
    return true;
}

/* Decrypt, parse and deserialize the file at `path` into `priv`, wiping
 * the decrypted bytes on every exit. */
LoadOutcome load_private_context(
    const std::string& path, const device_key::PrivateContextCipher& cipher,
    PrivateContext& priv) {
    std::string encrypted = device_key::readFile(path);
    if (encrypted.empty()) return LoadOutcome::Unreadable;

    std::string plaintext;
    /* Wiped on every exit from here, early return and exception alike. */
    WipedString wiped_plain(plaintext);
    auto result = cipher.decrypt(encrypted, plaintext);
    /* A v1 file (LEGACY_PLAINTEXT) holds an unencrypted secret key, so
     * loading it would defeat the at-rest encryption; refuse it rather
     * than loading or deleting. A failed GCM tag (WRONG_DEVICE for a
     * wrong device or a flipped byte, CORRUPTED for an unknown version)
     * is evidence of tampering or disk damage; leave it in place rather
     * than presenting it to the user as a fresh install. KEYSTORE_SECRET_
     * LOST means the file was wrapped with a keystore secret the keystore
     * no longer holds: delete and regenerate (the secure recovery path).
     * KEYSTORE_UNAVAILABLE is deliberately NOT here: a locked keychain or
     * a session with no bus is transient and must not destroy the keys. */
    if (result == device_key::DecryptResult::KEYSTORE_SECRET_LOST) {
        unlink(path.c_str());
        return LoadOutcome::Regenerate;
    }
    if (result != device_key::DecryptResult::OK) return LoadOutcome::Unreadable;

    bool loaded = deserialize_context(plaintext, priv);
    /* A v2/device-only file is re-wrapped now that the keystore can hand
     * out a secret. Best effort: the keys are already loaded, so a file
     * that cannot be written keeps its old format until a later load
     * retries it. */
    if (loaded && cipher.needsRewrap(encrypted))
        (void)device_key::encryptToFile(cipher, path, plaintext);
    if (!loaded) {
        /* Authentic bytes this build cannot parse -- a file written by an
         * incompatible OpenFHE. Provably ours, so replacing them is safe. */
        unlink(path.c_str());
        return LoadOutcome::Regenerate;
    }
    return LoadOutcome::Loaded;
}

extern "C" {

int skytale_crypto_ensure(const char* data_dir) {
    if (g_ready) return 0;

    std::string path = path_private_ctx(data_dir);
    struct stat st;
    if (stat(path.c_str(), &st) != 0)
        return skytale_crypto_setup(data_dir);

    PrivateContext priv;
    keystore::OsSecretStore store;
    LoadOutcome outcome = load_private_context(
        path, device_key::PrivateContextCipher(store, device_key::fallbackIdPathFor(path)),
        priv);
    if (outcome == LoadOutcome::Unreadable) return -2;
    if (outcome == LoadOutcome::Regenerate) return skytale_crypto_setup(data_dir);

    /* No eval-key generation here -- those are regenerated on demand in
     * skytale_serialize_eval_keys() when a /cache upload runs. */
    g_priv = priv;
    g_ready = true;
    return 0;
}


}  /* extern "C" */

// ============================================================================
// The /cache eval-key sections, in eval_key_raw.h's wire format
std::string ek_encode(const PublicContext& ctx, std::string* mult) {
    *mult = serializeEvalKeysRaw({{0u, ctx.multKey}});
    return serializeEvalKeysRaw(ctx.rotationKeys);
}
