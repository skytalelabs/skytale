/*
 * crypto_pack.cpp's interface: the at-rest private context (load, setup,
 * readiness) and the three public-key conversions the /cache upload needs.
 * Ships as source; closed code calls only the two C entry points.
 */
#pragma once

#ifdef __cplusplus
#include <cstdint>
#include <string>
#include <vector>

/* PrivateContext and PublicContext are defined by whichever context
 * header the including translation unit already uses -- crypto.h in
 * encryption.cpp, common.h in crypto_pack.cpp. The two definitions never
 * meet in one unit, so this header declares through them rather than
 * picking one. A PublicContext crosses from one unit to the other
 * (extract_pub returns it to encryption.cpp), so the two list the same
 * members in the same order. */
struct PrivateContext;
struct PublicContext;

namespace device_key {
class PrivateContextCipher;
}

/* What the context file on disk turned out to hold. Regenerate is not an
 * error the caller handles, and it is reached from two states: authentic
 * bytes this build cannot parse, and a file wrapped with a keystore
 * secret the keystore no longer holds. Both are deleted and keyed again.
 * A file that fails to authenticate is Unreadable and stays on disk. */
enum class LoadOutcome { Loaded, Regenerate, Unreadable };

/* Load the file at `path` into `priv`, decrypting through `cipher` and
 * re-wrapping the file through it when the file's mode is behind what the
 * keystore can now give it. The cipher is a parameter rather than built
 * here so a test reaches the keystore outcomes -- a secret the keystore
 * lost, a keystore that does not answer -- with its own store, on a box
 * that has no keystore of its own. */
LoadOutcome load_private_context(
    const std::string& path, const device_key::PrivateContextCipher& cipher,
    PrivateContext& priv);

std::vector<int32_t> get_rotation_indices();
PublicContext extract_pub(const PrivateContext& priv);
/* Both eval-key uploads in the raw format the server reads: returns the
 * rotation keys and writes the relin (mult) key to *mult. */
std::string ek_encode(const PublicContext& ctx, std::string* mult);

extern "C" {
#endif

/*
 * Load existing keys from data_dir, or generate if missing.
 * Returns 0 on success, -1 when generating fails, -2 when the file exists
 * but does not authenticate (a v1 plaintext file, or a failed GCM tag) --
 * the file is left in place for inspection rather than replaced.
 */
int skytale_crypto_ensure(const char* data_dir);


#ifdef __cplusplus
}
#endif
