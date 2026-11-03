/*
 * The OS-keystore secret that wraps the private-context file key.
 *
 * device_key.h derives the AES-256-GCM key for ~/.skytale/data/private_ctx.bin
 * from the machine identifier, which is world-readable. On its own that is
 * copy-protection: whoever can read the file can re-derive the key. This
 * header supplies the second derivation input -- 32 random bytes the OS
 * hands out only to this user -- so a filesystem read is no longer enough.
 *
 * Where it lives:
 *
 * - macOS: a Keychain generic-password item, service "skytale", account
 *   "private-context-key". Marked non-synchronizable so iCloud Keychain
 *   does not carry it to another machine and break the device binding.
 *   The item's ACL defaults to the application that created it; a named
 *   kSecAttrAccessGroup is not used because access groups require a
 *   code-signed app with a keychain-access-groups entitlement, which a
 *   plain CLI binary does not have.
 *
 * - Linux: the Secret Service (gnome-keyring, kwallet) through libsecret,
 *   resolved with dlopen rather than linked. Linking it would add a
 *   dependency to the auditable rebuild and to every user machine; a box
 *   without libsecret installed, or without a session bus for it to talk
 *   to, is exactly the headless case the fallback exists for.
 *
 * - Any other platform, and any build without those two APIs: no keystore.
 *
 * A keystore answer is one of three things, and the caller must treat them
 * differently (see SecretLookup): a secret, "this keystore holds nothing
 * for us", and "no keystore answered". The second means the secret an
 * existing file was wrapped with is gone for good; the third is transient
 * (a locked keychain, a cron job with no session bus) and must not cause
 * the key file to be deleted.
 *
 * The secret is stored and returned as the 64-character lowercase hex of
 * 32 random bytes rather than as raw bytes: both keystore APIs are
 * text-oriented, and the hex text is used verbatim as the HMAC key, so no
 * decoding step can disagree with the encoding one.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#else
#include <dlfcn.h>
#endif

namespace keystore {

// Random bytes behind the stored secret, and the hex length it is stored as.
static constexpr size_t SECRET_LEN = 32;
static constexpr size_t SECRET_HEX_LEN = SECRET_LEN * 2;

// Keychain service / Secret Service attribute values identifying the item.
static constexpr const char* SERVICE = "skytale";
static constexpr const char* ACCOUNT = "private-context-key";

// What a keystore read found. MISSING and UNAVAILABLE are not the same
// failure: MISSING is permanent, UNAVAILABLE is retryable.
enum class SecretLookup {
    FOUND,
    MISSING,      // a keystore answered and holds no item for us
    UNAVAILABLE,  // no keystore answered at all
};

/* Where the wrapping secret lives. The cipher takes one by const
 * reference, so a test passes its own without touching the OS. */
class SecretStore {
public:
    virtual ~SecretStore() = default;
    // On FOUND, `out` holds the stored secret hex.
    virtual SecretLookup fetch(std::string& out) const = 0;
    virtual bool store(const std::string& secretHex) const = 0;
};

/* No keystore: the headless fallback, where derivation uses the device
 * identifier alone. */
class NoSecretStore final : public SecretStore {
public:
    SecretLookup fetch(std::string&) const override {
        return SecretLookup::UNAVAILABLE;
    }
    bool store(const std::string&) const override { return false; }
};

#if defined(__APPLE__)

namespace detail {

/* A CFTypeRef released on scope exit. */
class CfRef {
public:
    explicit CfRef(CFTypeRef ref) : ref_(ref) {}
    ~CfRef() {
        if (ref_) CFRelease(ref_);
    }
    CfRef(const CfRef&) = delete;
    CfRef& operator=(const CfRef&) = delete;
    CFTypeRef get() const { return ref_; }

private:
    CFTypeRef ref_;
};

inline CFStringRef cfString(const char* s) {
    return CFStringCreateWithCString(kCFAllocatorDefault, s,
                                     kCFStringEncodingUTF8);
}

/* A mutable Keychain query dictionary, released on scope exit, holding
 * the attributes identifying our one generic-password item. Both calls
 * start from this, so neither can name the item differently. */
class ItemQuery {
public:
    ItemQuery()
        : dict_(CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                          &kCFTypeDictionaryKeyCallBacks,
                                          &kCFTypeDictionaryValueCallBacks)) {
        CfRef service(cfString(SERVICE));
        CfRef account(cfString(ACCOUNT));
        set(kSecClass, kSecClassGenericPassword);
        set(kSecAttrService, service.get());
        set(kSecAttrAccount, account.get());
    }
    ~ItemQuery() {
        if (dict_) CFRelease(dict_);
    }
    ItemQuery(const ItemQuery&) = delete;
    ItemQuery& operator=(const ItemQuery&) = delete;

    void set(CFTypeRef key, CFTypeRef value) {
        CFDictionarySetValue(dict_, key, value);
    }
    CFDictionaryRef get() const { return dict_; }

private:
    CFMutableDictionaryRef dict_;
};

/* UI off for one call: with no reachable default keychain, SecItemAdd raises
 * a "keychain cannot be found" dialog. The deprecated switch is the only off. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
class NoKeychainUi {
public:
    NoKeychainUi() {
        SecKeychainGetUserInteractionAllowed(&prev_);
        SecKeychainSetUserInteractionAllowed(false);
    }
    ~NoKeychainUi() { SecKeychainSetUserInteractionAllowed(prev_); }
    NoKeychainUi(const NoKeychainUi&) = delete;
    NoKeychainUi& operator=(const NoKeychainUi&) = delete;

private:
    Boolean prev_ = true;
};
#pragma clang diagnostic pop

}  // namespace detail

/* The macOS Keychain. */
class OsSecretStore final : public SecretStore {
public:
    SecretLookup fetch(std::string& out) const override {
        detail::NoKeychainUi noUi;
        detail::ItemQuery query;
        query.set(kSecReturnData, kCFBooleanTrue);
        query.set(kSecMatchLimit, kSecMatchLimitOne);

        CFTypeRef found = nullptr;
        OSStatus st = SecItemCopyMatching(query.get(), &found);
        if (st == errSecItemNotFound) return SecretLookup::MISSING;
        if (st != errSecSuccess || !found) return SecretLookup::UNAVAILABLE;

        detail::CfRef owned(found);
        CFDataRef bytes = reinterpret_cast<CFDataRef>(found);
        out.assign(reinterpret_cast<const char*>(CFDataGetBytePtr(bytes)),
                   static_cast<size_t>(CFDataGetLength(bytes)));
        return SecretLookup::FOUND;
    }

    bool store(const std::string& secretHex) const override {
        detail::NoKeychainUi noUi;
        detail::ItemQuery query;
        // Keep it off iCloud Keychain: a synced item would decrypt the
        // file on a second machine, which is the binding this protects.
        query.set(kSecAttrSynchronizable, kCFBooleanFalse);
        detail::CfRef value(CFDataCreate(
            kCFAllocatorDefault,
            reinterpret_cast<const UInt8*>(secretHex.data()),
            static_cast<CFIndex>(secretHex.size())));
        query.set(kSecValueData, value.get());
        return SecItemAdd(query.get(), nullptr) == errSecSuccess;
    }
};

#else

namespace detail {

/* libsecret's schema structs, declared here rather than included: the
 * library is resolved at runtime, so neither the release build nor the
 * auditable rebuild needs its headers. Layout is secret-schema.h --
 * SECRET_SCHEMA_ATTRIBUTE_STRING is 0 and the trailing reserved fields
 * exist so a newer libsecret can grow the struct. */
struct SecretSchemaAttribute {
    const char* name;
    int type;
};

struct SecretSchema {
    const char* name;
    int flags;
    SecretSchemaAttribute attributes[32];
    int reserved;
    void* reserved1;
    void* reserved2;
    void* reserved3;
    void* reserved4;
    void* reserved5;
    void* reserved6;
    void* reserved7;
};

inline const SecretSchema& schema() {
    static const SecretSchema s = {
        "xyz.skytalelabs.PrivateContextKey",
        0,
        {{"service", 0}, {"account", 0}},
        0,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
    return s;
}

/* The libsecret entry points, resolved once. */
class SecretServiceLib {
public:
    using LookupFn = char* (*)(const SecretSchema*, void*, void**, ...);
    using StoreFn = int (*)(const SecretSchema*, const char*, const char*,
                            const char*, void*, void**, ...);
    using FreeFn = void (*)(char*);
    using ErrorFreeFn = void (*)(void*);

    SecretServiceLib() {
        // RTLD_GLOBAL so glib's g_error_free, which libsecret pulls in,
        // resolves through RTLD_DEFAULT. Never dlclosed: libsecret
        // registers GObject types that cannot be unregistered, and
        // unloading the code behind them is undefined.
        void* h = dlopen("libsecret-1.so.0", RTLD_LAZY | RTLD_GLOBAL);
        if (!h) return;
        // Assigned through a void** rather than cast: a direct cast from
        // the void* dlsym returns to a function pointer is what -pedantic
        // warns about.
        *reinterpret_cast<void**>(&lookup) =
            dlsym(h, "secret_password_lookup_sync");
        *reinterpret_cast<void**>(&put) =
            dlsym(h, "secret_password_store_sync");
        *reinterpret_cast<void**>(&release) =
            dlsym(h, "secret_password_free");
        *reinterpret_cast<void**>(&errorFree) =
            dlsym(RTLD_DEFAULT, "g_error_free");
    }

    bool ready() const { return lookup && put && release && errorFree; }

    LookupFn lookup = nullptr;
    StoreFn put = nullptr;
    FreeFn release = nullptr;
    ErrorFreeFn errorFree = nullptr;
};

}  // namespace detail

/* The Linux Secret Service. */
class OsSecretStore final : public SecretStore {
public:
    SecretLookup fetch(std::string& out) const override {
        if (!lib_.ready()) return SecretLookup::UNAVAILABLE;
        void* err = nullptr;
        char* pw = lib_.lookup(&detail::schema(), nullptr, &err, "service",
                               SERVICE, "account", ACCOUNT, nullptr);
        if (err) {
            // A GError means the service itself did not answer: no
            // session bus, no unlocked collection. Retryable, so it must
            // not be read as "the secret is gone".
            lib_.errorFree(err);
            if (pw) lib_.release(pw);
            return SecretLookup::UNAVAILABLE;
        }
        if (!pw) return SecretLookup::MISSING;
        out.assign(pw);
        lib_.release(pw);
        return SecretLookup::FOUND;
    }

    bool store(const std::string& secretHex) const override {
        if (!lib_.ready()) return false;
        void* err = nullptr;
        int ok = lib_.put(&detail::schema(), nullptr,
                          "Skytale private context key", secretHex.c_str(),
                          nullptr, &err, "service", SERVICE, "account",
                          ACCOUNT, nullptr);
        if (err) {
            lib_.errorFree(err);
            return false;
        }
        return ok != 0;
    }

private:
    detail::SecretServiceLib lib_;
};

#endif

/* Lowercase hex of `n` bytes at `p`. */
inline std::string toHex(const uint8_t* p, size_t n) {
    static const char DIGITS[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(n * 2);
    for (size_t i = 0; i < n; i++) {
        hex.push_back(DIGITS[p[i] >> 4]);
        hex.push_back(DIGITS[p[i] & 0x0f]);
    }
    return hex;
}

/* Read the stored secret. A FOUND answer whose length is not the hex
 * length is treated as MISSING: something else wrote the item, and
 * deriving from it would produce a key nothing can reproduce. */
inline SecretLookup fetchSecret(const SecretStore& store, std::string& out) {
    SecretLookup found = store.fetch(out);
    if (found == SecretLookup::FOUND && out.size() != SECRET_HEX_LEN) {
        OPENSSL_cleanse(&out[0], out.size());
        out.clear();
        return SecretLookup::MISSING;
    }
    return found;
}

/* Mint 32 random bytes and store them. Empty on any failure, which is
 * the caller's signal to fall back to device-only derivation. */
inline std::string mintSecret(const SecretStore& store) {
    uint8_t raw[SECRET_LEN];
    if (RAND_bytes(raw, static_cast<int>(SECRET_LEN)) != 1) return {};
    std::string hex = toHex(raw, SECRET_LEN);
    OPENSSL_cleanse(raw, SECRET_LEN);
    if (store.store(hex)) return hex;
    OPENSSL_cleanse(&hex[0], hex.size());
    return {};
}

/* The wrapping secret to encrypt under: whatever the keystore already
 * holds, or a freshly minted one. Empty when no keystore answered --
 * the headless fallback. */
inline std::string obtainSecret(const SecretStore& store) {
    std::string secret;
    switch (fetchSecret(store, secret)) {
        case SecretLookup::FOUND:
            return secret;
        case SecretLookup::UNAVAILABLE:
            return {};
        case SecretLookup::MISSING:
            break;
    }
    return mintSecret(store);
}

}  // namespace keystore
