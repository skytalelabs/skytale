/*
 * Device-bound encryption for FHE private context files.
 *
 * The FHE secret key enables decryption of user queries -- protecting it at
 * rest is critical to this client's privacy guarantee. This header provides
 * AES-256-GCM encryption with PBKDF2 key derivation from the device identity.
 *
 * The PBKDF2 input has two modes, recorded in the file so the read path
 * knows which one produced it:
 *
 * - KEYSTORE: HMAC-SHA256(keystore secret, device id). The keystore
 *   secret is 32 random bytes the OS hands out only to this user (see
 *   keystore_secret.h), so reading the file is no longer enough to
 *   re-derive its key.
 *
 * - DEVICE_ONLY: the device id alone, as v2 did. The fallback when no
 *   keystore answers -- headless Linux, CI, a container.
 *
 * Threat model -- what this does and does NOT defend against:
 *
 * - Defended: the file alone. Copied to another machine (backup, synced
 *   folder, stolen disk image), it cannot be decrypted, because the key
 *   is derived from the machine's own identity.
 *   A Linux host with no machine id binds to a random id kept beside
 *   the file instead (machineId), so copying the whole directory does
 *   carry the key there.
 *
 * - Defended in KEYSTORE mode: an attacker who can read the file on THIS
 *   machine. The machine ID is world-readable (/etc/machine-id is 0444,
 *   IOPlatformUUID comes from `ioreg`) and the salt is in the file, but
 *   the keystore secret is not on the filesystem at all.
 *
 * - NOT defended in DEVICE_ONLY mode: that reader re-derives the key with
 *   one PBKDF2 pass, because both inputs are readable. In that mode this
 *   is copy-protection only and the file's 0600 mode is the sole control
 *   against a local reader.
 *
 * Crypto rationale (see SECURITY.md for auditor-facing documentation):
 *
 * - PBKDF2-HMAC-SHA256, 100,000 iterations: the machine ID (macOS
 *   IOPlatformUUID, Linux /etc/machine-id) is low-entropy and structurally
 *   predictable. PBKDF2 raises the cost of guessing it from a stolen file
 *   off-device, and the random salt defeats precomputation / rainbow
 *   tables. It buys nothing against a reader who can just read the ID.
 *
 * - AES-256-GCM: authenticated encryption -- tampered ciphertext fails
 *   integrity check rather than silently corrupting the key (unlike CTR/CBC).
 *
 * - Random IV per encryption: required for GCM security. Never reuse an IV
 *   with the same key.
 *
 * - File permissions 0600: the primary control against a local reader,
 *   since the derivation inputs are not secret from one.
 *
 * - OPENSSL_cleanse: wipe derived key and decrypted plaintext from memory on
 *   every path, including errors.
 *
 * On-disk format (v3):
 *   [magic:4][version:1][mode:1][salt:16][iv:12][tag:16][ciphertext:N]
 *
 * v2: the same without the mode byte, always device-only. It still reads,
 * and PrivateContextCipher::needsRewrap tells the caller to re-encrypt it
 * as v3 once a keystore is available.
 *
 * v1: the raw, unencrypted serialized context with no header. A file
 * shorter than the v2 header or not starting with the magic reads as v1
 * (LEGACY_PLAINTEXT) and the MCP client refuses it: an unencrypted secret
 * key on disk is the state this format exists to end, so it is reported
 * rather than loaded or deleted.
 */

#pragma once

#include <cstdint>
#include <cstring>
#include <fstream>
// readFile() drains an ifstream through a stringstream. Reached only
// transitively until this header had a test of its own.
#include <sstream>
#include <string>
#include <stdexcept>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include "keystore_secret.h"

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#endif

namespace device_key {

// On-disk format constants
static constexpr uint8_t MAGIC[4] = {'S', 'K', 'E', 'K'};  // Skytale Encrypted Key
static constexpr uint8_t FORMAT_VERSION = 3;
static constexpr uint8_t LEGACY_VERSION = 2;  // v3 without the mode byte
static constexpr size_t SALT_LEN = 16;
static constexpr size_t IV_LEN = 12;   // GCM standard
static constexpr size_t TAG_LEN = 16;  // GCM tag
static constexpr size_t FIELDS_LEN = SALT_LEN + IV_LEN + TAG_LEN;
static constexpr size_t HEADER_LEN = 4 + 1 + 1 + FIELDS_LEN;   // 50 bytes
static constexpr size_t LEGACY_HEADER_LEN = 4 + 1 + FIELDS_LEN;  // 49 bytes
static constexpr int PBKDF2_ITERATIONS = 100000;
static constexpr size_t KEY_LEN = 32;  // AES-256
static constexpr size_t MIX_LEN = 32;  // HMAC-SHA256 output

// Which inputs produced the file's key. The byte at offset 5 in v3.
enum class KeyMode : uint8_t {
    DEVICE_ONLY = 0,  // device id alone -- the headless fallback
    KEYSTORE = 1,     // HMAC-SHA256(keystore secret, device id)
};

// Error codes for decrypt operations
enum class DecryptResult {
    OK,
    WRONG_DEVICE,      // PBKDF2 key wrong -> decryption failed
    CORRUPTED,         // GCM tag mismatch (tampered or truncated)
    LEGACY_PLAINTEXT,  // v1 format, needs upgrade
    // A keystore answered but holds no secret for us: the file was wrapped
    // with one that is gone, so it is unrecoverable -- regenerate.
    KEYSTORE_SECRET_LOST,
    // No keystore answered: a locked keychain, a session with no bus.
    // Transient, so the caller must NOT delete the file.
    KEYSTORE_UNAVAILABLE,
    IO_ERROR
};

// The first line of `path`, trailing whitespace removed; empty if absent.
inline std::string readIdLine(const std::string& path) {
    std::ifstream f(path);
    std::string id;
    std::getline(f, id);
    while (!id.empty() && (id.back() == '\n' || id.back() == '\r' || id.back() == ' ')) {
        id.pop_back();
    }
    return id;
}

/* A random id created once at `path` (0600, O_EXCL so racing writers
 * agree). It sits beside the key file, so copying the whole data
 * directory carries it: the binding defeats a copy of the key file alone. */
inline std::string createFallbackId(const std::string& path) {
    uint8_t raw[16];
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
    static const char HEX[] = "0123456789abcdef";
    std::string id;
    for (uint8_t b : raw) {
        id.push_back(HEX[b >> 4]);
        id.push_back(HEX[b & 0x0f]);
    }
    int fd = open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) {
        std::string existing = readIdLine(path);
        if (existing.empty()) throw std::runtime_error("Cannot create " + path);
        return existing;
    }
    bool ok = write(fd, id.data(), id.size()) == static_cast<ssize_t>(id.size());
    close(fd);
    if (!ok) {
        unlink(path.c_str());
        throw std::runtime_error("Cannot write " + path);
    }
    return id;
}

// The fallback id's home: beside the key file at `keyFilePath`.
inline std::string fallbackIdPathFor(const std::string& keyFilePath) {
    size_t slash = keyFilePath.rfind('/');
    std::string dir = slash == std::string::npos ? "." : keyFilePath.substr(0, slash);
    return dir + "/device_id";
}

/* The first non-empty id among `sources`. A stock container has none;
 * there `fallbackPath`, when given, holds a random id instead, created
 * only when `create` is set (encrypting), never on a read. An existing
 * fallback wins, so an install keyed without a machine id keeps its key
 * if one appears later. */
inline std::string machineId(const std::vector<std::string>& sources,
                             const std::string& fallbackPath, bool create) {
    if (!fallbackPath.empty()) {
        std::string kept = readIdLine(fallbackPath);
        if (!kept.empty()) return kept;
    }
    for (const std::string& source : sources) {
        std::string id = readIdLine(source);
        if (!id.empty()) return id;
    }
    if (create && !fallbackPath.empty()) return createFallbackId(fallbackPath);
    throw std::runtime_error("no machine id: /etc/machine-id is missing or empty");
}

// Get the device's unique hardware identifier.
// macOS: IOPlatformUUID
// Linux: /etc/machine-id, then D-Bus's copy, then the fallback (machineId).
inline std::string getDeviceId(const std::string& fallbackPath = "",
                               bool create = false) {
#ifdef __APPLE__
    (void)fallbackPath;
    (void)create;
    std::string result;
    io_service_t platformExpert = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching("IOPlatformExpertDevice"));
    if (platformExpert) {
        CFTypeRef serialRef = IORegistryEntryCreateCFProperty(
            platformExpert,
            CFSTR("IOPlatformUUID"),
            kCFAllocatorDefault, 0);
        if (serialRef) {
            char buf[256];
            if (CFStringGetCString((CFStringRef)serialRef, buf, sizeof(buf),
                                    kCFStringEncodingUTF8)) {
                result = buf;
            }
            CFRelease(serialRef);
        }
        IOObjectRelease(platformExpert);
    }
    if (result.empty()) {
        throw std::runtime_error("Failed to get IOPlatformUUID");
    }
    return result;
#else
    return machineId({"/etc/machine-id", "/var/lib/dbus/machine-id"},
                     fallbackPath, create);
#endif
}

// Stretch `secret` into an AES-256 key with PBKDF2-HMAC-SHA256.
inline void stretch(const char* secret, size_t len, const uint8_t* salt,
                    uint8_t* keyOut) {
    if (PKCS5_PBKDF2_HMAC(secret, static_cast<int>(len), salt, SALT_LEN,
                          PBKDF2_ITERATIONS, EVP_sha256(), KEY_LEN,
                          keyOut) != 1) {
        throw std::runtime_error("PBKDF2 key derivation failed");
    }
}

/* Derive the AES-256 key. An empty `secretHex` is DEVICE_ONLY mode and
 * stretches the device id directly, which is what v2 did -- so a v2 file
 * and a v3 DEVICE_ONLY file with the same salt derive the same key. */
inline void deriveKey(const std::string& deviceId,
                      const std::string& secretHex, const uint8_t* salt,
                      uint8_t* keyOut) {
    if (secretHex.empty()) {
        stretch(deviceId.data(), deviceId.size(), salt, keyOut);
        return;
    }
    uint8_t mixed[MIX_LEN];
    unsigned int mixedLen = 0;
    if (!HMAC(EVP_sha256(), secretHex.data(),
              static_cast<int>(secretHex.size()),
              reinterpret_cast<const uint8_t*>(deviceId.data()),
              deviceId.size(), mixed, &mixedLen) ||
        mixedLen != MIX_LEN) {
        OPENSSL_cleanse(mixed, MIX_LEN);
        throw std::runtime_error("HMAC key mixing failed");
    }
    stretch(reinterpret_cast<const char*>(mixed), MIX_LEN, salt, keyOut);
    OPENSSL_cleanse(mixed, MIX_LEN);
}

namespace detail {

/* An EVP_CIPHER_CTX freed on scope exit. */
class CipherCtx {
public:
    CipherCtx() : ctx_(EVP_CIPHER_CTX_new()) {
        if (!ctx_) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }
    ~CipherCtx() { EVP_CIPHER_CTX_free(ctx_); }
    CipherCtx(const CipherCtx&) = delete;
    CipherCtx& operator=(const CipherCtx&) = delete;
    EVP_CIPHER_CTX* get() const { return ctx_; }

private:
    EVP_CIPHER_CTX* ctx_;
};

}  // namespace detail

/* AES-256-GCM encrypt. Appends the ciphertext to `out` and writes the
 * authentication tag to `tagOut`. */
inline void gcmEncrypt(const uint8_t* key, const uint8_t* iv,
                       const std::string& plaintext, std::string& out,
                       uint8_t* tagOut) {
    detail::CipherCtx ctx;
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                           nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, IV_LEN,
                            nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
        throw std::runtime_error("EVP_EncryptInit_ex failed");
    }

    std::vector<uint8_t> buf(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    int outlen = 0;
    if (EVP_EncryptUpdate(ctx.get(), buf.data(), &outlen,
                          reinterpret_cast<const uint8_t*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
        throw std::runtime_error("EVP_EncryptUpdate failed");
    }
    int total = outlen;
    if (EVP_EncryptFinal_ex(ctx.get(), buf.data() + total, &outlen) != 1) {
        throw std::runtime_error("EVP_EncryptFinal_ex failed");
    }
    total += outlen;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_LEN,
                            tagOut) != 1) {
        throw std::runtime_error("EVP_CTRL_GCM_GET_TAG failed");
    }
    out.append(reinterpret_cast<const char*>(buf.data()),
               static_cast<size_t>(total));
}

/* AES-256-GCM decrypt with tag verification. False when the tag does not
 * verify: tampered, truncated, or derived under the wrong inputs. */
inline bool gcmDecrypt(const uint8_t* key, const uint8_t* iv,
                       const uint8_t* tag, const uint8_t* ciphertext,
                       size_t cipherlen, std::string& out) {
    detail::CipherCtx ctx;
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                           nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, IV_LEN,
                            nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
        throw std::runtime_error("EVP_DecryptInit_ex failed");
    }

    std::vector<uint8_t> buf(cipherlen + EVP_MAX_BLOCK_LENGTH);
    int outlen = 0;
    bool ok = EVP_DecryptUpdate(ctx.get(), buf.data(), &outlen, ciphertext,
                                static_cast<int>(cipherlen)) == 1;
    int total = outlen;
    // The tag is const for verification; the API takes it non-const.
    uint8_t tagCopy[TAG_LEN];
    std::memcpy(tagCopy, tag, TAG_LEN);
    ok = ok && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, TAG_LEN,
                                   tagCopy) == 1;
    ok = ok && EVP_DecryptFinal_ex(ctx.get(), buf.data() + total,
                                   &outlen) == 1;
    if (ok) {
        total += outlen;
        out.assign(reinterpret_cast<char*>(buf.data()),
                   static_cast<size_t>(total));
    }
    OPENSSL_cleanse(buf.data(), buf.size());
    return ok;
}

// Check if a blob is encrypted (v2/v3) or legacy plaintext (v1).
inline bool isEncrypted(const std::string& data) {
    if (data.size() < LEGACY_HEADER_LEN) return false;
    return std::memcmp(data.data(), MAGIC, 4) == 0;
}

/* The parsed header of an encrypted blob. The pointers alias the blob,
 * which must outlive it. */
struct BlobHeader {
    KeyMode mode = KeyMode::DEVICE_ONLY;
    const uint8_t* salt = nullptr;
    const uint8_t* iv = nullptr;
    const uint8_t* tag = nullptr;
    const uint8_t* ciphertext = nullptr;
    size_t cipherlen = 0;
};

/* Parse a v2 or v3 header. False on an unknown version, an unknown mode
 * byte, or a blob shorter than the header its version declares. */
inline bool parseHeader(const std::string& blob, BlobHeader& out) {
    if (blob.size() < LEGACY_HEADER_LEN) return false;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(blob.data());
    size_t headerLen = 0;
    if (p[4] == FORMAT_VERSION) {
        if (blob.size() < HEADER_LEN) return false;
        if (p[5] > static_cast<uint8_t>(KeyMode::KEYSTORE)) return false;
        out.mode = static_cast<KeyMode>(p[5]);
        headerLen = HEADER_LEN;
    } else if (p[4] == LEGACY_VERSION) {
        out.mode = KeyMode::DEVICE_ONLY;
        headerLen = LEGACY_HEADER_LEN;
    } else {
        return false;
    }
    const uint8_t* fields = p + headerLen - FIELDS_LEN;
    out.salt = fields;
    out.iv = fields + SALT_LEN;
    out.tag = fields + SALT_LEN + IV_LEN;
    out.ciphertext = p + headerLen;
    out.cipherlen = blob.size() - headerLen;
    return true;
}

/* Encrypts and decrypts the private-context blob. The keystore is
 * injected: production passes a keystore::OsSecretStore, a test passes
 * its own, and neither reaches for a global. */
class PrivateContextCipher {
public:
    /* `fallbackIdPath` is where a Linux host with no machine id keeps its
     * random one (getDeviceId); empty means such a host cannot key. */
    explicit PrivateContextCipher(const keystore::SecretStore& store,
                                  std::string fallbackIdPath = "")
        : store_(store), fallbackIdPath_(std::move(fallbackIdPath)) {}

    // The complete encrypted blob (header + ciphertext).
    std::string encrypt(const std::string& plaintext) const;
    // OK with the plaintext in `out`; `out` is empty on every error.
    DecryptResult decrypt(const std::string& blob, std::string& out) const;
    /* True when `blob` was wrapped without the keystore secret the OS can
     * hand out now -- a v2 file, or a v3 file written in the headless
     * fallback. False when no keystore answers, so a headless box does
     * not rewrite the file on every load. */
    bool needsRewrap(const std::string& blob) const;

private:
    const keystore::SecretStore& store_;
    std::string fallbackIdPath_;
};

inline std::string PrivateContextCipher::encrypt(
    const std::string& plaintext) const {
    std::string deviceId = getDeviceId(fallbackIdPath_, true);
    std::string secret = keystore::obtainSecret(store_);
    const KeyMode mode =
        secret.empty() ? KeyMode::DEVICE_ONLY : KeyMode::KEYSTORE;

    uint8_t salt[SALT_LEN];
    uint8_t iv[IV_LEN];
    if (RAND_bytes(salt, SALT_LEN) != 1 || RAND_bytes(iv, IV_LEN) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }

    uint8_t key[KEY_LEN];
    try {
        deriveKey(deviceId, secret, salt, key);
    } catch (...) {
        OPENSSL_cleanse(key, KEY_LEN);
        throw;
    }
    if (!secret.empty()) OPENSSL_cleanse(&secret[0], secret.size());

    // [magic][version][mode][salt][iv][tag][ciphertext]. The tag is only
    // known after encrypting, so its slot is reserved and filled after.
    std::string result;
    result.reserve(HEADER_LEN + plaintext.size());
    result.append(reinterpret_cast<const char*>(MAGIC), 4);
    result.push_back(static_cast<char>(FORMAT_VERSION));
    result.push_back(static_cast<char>(mode));
    result.append(reinterpret_cast<const char*>(salt), SALT_LEN);
    result.append(reinterpret_cast<const char*>(iv), IV_LEN);
    const size_t tagOffset = result.size();
    result.append(TAG_LEN, '\0');

    uint8_t tag[TAG_LEN];
    try {
        gcmEncrypt(key, iv, plaintext, result, tag);
    } catch (...) {
        OPENSSL_cleanse(key, KEY_LEN);
        throw;
    }
    std::memcpy(&result[tagOffset], tag, TAG_LEN);
    OPENSSL_cleanse(key, KEY_LEN);
    return result;
}

inline DecryptResult PrivateContextCipher::decrypt(const std::string& blob,
                                                   std::string& out) const {
    out.clear();
    if (!isEncrypted(blob)) return DecryptResult::LEGACY_PLAINTEXT;

    BlobHeader header;
    if (!parseHeader(blob, header)) return DecryptResult::CORRUPTED;

    std::string secret;
    if (header.mode == KeyMode::KEYSTORE) {
        switch (keystore::fetchSecret(store_, secret)) {
            case keystore::SecretLookup::FOUND:
                break;
            case keystore::SecretLookup::MISSING:
                return DecryptResult::KEYSTORE_SECRET_LOST;
            case keystore::SecretLookup::UNAVAILABLE:
                return DecryptResult::KEYSTORE_UNAVAILABLE;
        }
    }

    std::string deviceId;
    try {
        deviceId = getDeviceId(fallbackIdPath_);
    } catch (...) {
        return DecryptResult::IO_ERROR;
    }

    uint8_t key[KEY_LEN];
    DecryptResult result = DecryptResult::OK;
    try {
        deriveKey(deviceId, secret, header.salt, key);
        if (!gcmDecrypt(key, header.iv, header.tag, header.ciphertext,
                        header.cipherlen, out)) {
            // Tag verification failed: wrong inputs, or tampered bytes.
            result = DecryptResult::WRONG_DEVICE;
        }
    } catch (...) {
        result = DecryptResult::IO_ERROR;
    }
    OPENSSL_cleanse(key, KEY_LEN);
    if (!secret.empty()) OPENSSL_cleanse(&secret[0], secret.size());
    if (result != DecryptResult::OK) out.clear();
    return result;
}

inline bool PrivateContextCipher::needsRewrap(const std::string& blob) const {
    if (!isEncrypted(blob)) return false;
    BlobHeader header;
    if (!parseHeader(blob, header)) return false;
    if (header.mode == KeyMode::KEYSTORE) return false;

    std::string probe;
    bool answered = keystore::fetchSecret(store_, probe) !=
                    keystore::SecretLookup::UNAVAILABLE;
    if (!probe.empty()) OPENSSL_cleanse(&probe[0], probe.size());
    return answered;
}

/* The production wiring: the real OS keystore. Free functions because the
 * three call sites each hold keys, not a cipher. */
inline std::string encryptPrivateContext(const std::string& plaintext,
                                         const std::string& fallbackIdPath = "") {
    keystore::OsSecretStore store;
    return PrivateContextCipher(store, fallbackIdPath).encrypt(plaintext);
}

inline DecryptResult decryptPrivateContext(const std::string& encrypted,
                                           std::string& out) {
    keystore::OsSecretStore store;
    return PrivateContextCipher(store).decrypt(encrypted, out);
}

inline bool needsKeystoreRewrap(const std::string& encrypted) {
    keystore::OsSecretStore store;
    return PrivateContextCipher(store).needsRewrap(encrypted);
}

// Write encrypted data to file with 0600 permissions.
// Uses open(O_CREAT|O_WRONLY|O_TRUNC, 0600) so permissions are set atomically.
inline bool writeEncryptedFile(const std::string& path, const std::string& data) {
    int fd = open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return false;

    ssize_t written = 0;
    size_t total = data.size();
    const char* p = data.data();
    while (written < static_cast<ssize_t>(total)) {
        ssize_t n = write(fd, p + written, total - static_cast<size_t>(written));
        if (n < 0) {
            close(fd);
            unlink(path.c_str());
            return false;
        }
        written += n;
    }

    close(fd);
    return true;
}

/* Wrap `plaintext` with `cipher` and write it to `path`; false on any
 * failure, having written nothing. Wrapping reads the keystore and
 * allocates, so it can fail by exception, and both writers of the context
 * file want the same answer to that -- the file is not written. One is
 * keying the user for the first time and the other already holds the
 * keys, so neither can let it escape; the catch lives here rather than
 * once per call site. */
inline bool encryptToFile(const PrivateContextCipher& cipher,
                          const std::string& path,
                          const std::string& plaintext) {
    std::string encrypted;
    try {
        encrypted = cipher.encrypt(plaintext);
    } catch (...) {
        return false;
    }
    return writeEncryptedFile(path, encrypted);
}

// Read file contents. Returns empty string on error.
inline std::string readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::stringstream buf;
    buf << f.rdbuf();
    return buf.str();
}

}  // namespace device_key
