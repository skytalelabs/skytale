/*
 * Wiping secret material before its storage is released.
 *
 * Freeing a buffer does not clear it: the bytes stay in the heap until
 * the allocator hands that block out again, and until then they are in
 * every core dump, every swapped page and every debugger attach. A
 * serialized FHE secret key or a warmup decryption key that is merely
 * freed is therefore still readable, which is the whole point of the
 * at-rest encryption those keys sit behind.
 *
 * One spelling of the wipe for every call site, because a memset the
 * optimiser is free to delete as a dead store is the failure this
 * guards against: OPENSSL_cleanse is defined not to be removed.
 *
 * Scope: memory this process owns. Keeping those bytes out of a crash
 * dump in the first place is dump_guard.h.
 */
#ifndef SKYTALE_SECRET_WIPE_H
#define SKYTALE_SECRET_WIPE_H

#include <stddef.h>
#include <openssl/crypto.h>

/* Zero `len` bytes at `buf`. */
static inline void secret_wipe(void *buf, size_t len) {
    OPENSSL_cleanse(buf, len);
}

#ifdef __cplusplus
#include <string>

/* The std::string form: the C++ secrets are serializations, and
 * spelling out `&s[0], s.size()` at each of them is how one of them
 * comes to be missed. */
inline void secret_wipe_string(std::string &s) {
    secret_wipe(&s[0], s.size());
}

/* Wipes the string it holds when the scope ends -- on an early return
 * and on an exception alike. A secret read from disk has several of
 * both between its first byte and the end of its use. */
class WipedString {
public:
    explicit WipedString(std::string &s) : s_(s) {}
    ~WipedString() { secret_wipe_string(s_); }
    WipedString(const WipedString &) = delete;
    WipedString &operator=(const WipedString &) = delete;

private:
    std::string &s_;
};
#endif

#endif /* SKYTALE_SECRET_WIPE_H */
