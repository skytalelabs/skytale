/* See ciphertext_seal.h. Every line here is meant to be read. */
#include "ciphertext_seal.h"

#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <string.h>

_Static_assert(SEAL_MAC_LEN == SHA256_DIGEST_LENGTH,
               "a slot must hold a whole HMAC-SHA256, or a truncated "
               "comparison would accept a forged proof");

int seal_state_arm(SealState *s, const uint8_t token[SEAL_TOKEN_LEN]) {
    if (s->armed) return 0;           /* armed once, and only once */
    memcpy(s->token, token, SEAL_TOKEN_LEN);
    s->armed = 1;
    return 1;
}

static int token_ok(const SealState *s, const uint8_t token[SEAL_TOKEN_LEN]) {
    /* Constant-time: a timing oracle on the token would let other code
     * recover it byte by byte and then forge registrations. */
    if (!s->armed) return 0;
    unsigned diff = 0;
    for (int i = 0; i < SEAL_TOKEN_LEN; i++) diff |= (unsigned)(s->token[i] ^ token[i]);
    return diff == 0;
}

static void mac_of(const uint8_t token[SEAL_TOKEN_LEN], const uint8_t *buf,
                   size_t len, uint8_t out[SEAL_MAC_LEN]) {
    unsigned int mlen = 0;
    HMAC(EVP_sha256(), token, SEAL_TOKEN_LEN, buf, len, out, &mlen);
}

/* A registration ends when its buffer is freed (seal_release), so an
 * unused slot is a buffer that is gone: take one of those before
 * overwriting a registration whose buffer may still be in flight. The
 * ring cursor is the last resort, when every slot holds a live body. */
static SealSlot *registry_slot(SealRegistry *r) {
    for (int i = 0; i < SEAL_SLOTS; i++)
        if (!r->slots[i].used) return &r->slots[i];
    SealSlot *s = &r->slots[r->next];
    r->next = (r->next + 1) % SEAL_SLOTS;
    return s;
}

static void registry_release(SealRegistry *r, const uint8_t *buf) {
    for (int i = 0; i < SEAL_SLOTS; i++) {
        SealSlot *s = &r->slots[i];
        if (s->used && s->buf == buf) memset(s, 0, sizeof(*s));
    }
}

static void registry_add(SealRegistry *r, const uint8_t token[SEAL_TOKEN_LEN],
                         const uint8_t *buf, size_t len) {
    SealSlot *s = registry_slot(r);
    s->buf = buf;
    s->len = len;
    mac_of(token, buf, len, s->mac);
    s->used = 1;
}

static int registry_has(const SealState *st, const SealRegistry *r,
                        const uint8_t *buf, size_t len) {
    if (!buf || !len || !st->armed) return 0;
    uint8_t want[SEAL_MAC_LEN];
    mac_of(st->token, buf, len, want);
    int hit = 0;
    for (int i = 0; i < SEAL_SLOTS; i++) {
        const SealSlot *s = &r->slots[i];
        if (!s->used || s->buf != buf || s->len != len) continue;
        /* Recompute rather than trust the address: the bytes may have
         * been overwritten in place since registration, and CRYPTO_memcmp
         * keeps the comparison constant-time. */
        if (CRYPTO_memcmp(s->mac, want, SEAL_MAC_LEN) == 0) hit = 1;
    }
    OPENSSL_cleanse(want, sizeof(want));
    return hit;
}

void seal_state_register(SealState *s, const uint8_t *buf, size_t len,
                         const uint8_t token[SEAL_TOKEN_LEN]) {
    if (!buf || !len || !token_ok(s, token)) return;
    if (s->expected_len == 0) s->expected_len = len;
    registry_add(&s->sealed, s->token, buf, len);
}

void seal_state_register_public(SealState *s, const uint8_t *buf, size_t len,
                                const uint8_t token[SEAL_TOKEN_LEN]) {
    if (!buf || !len || !token_ok(s, token)) return;
    registry_add(&s->public_upload, s->token, buf, len);
}

/* The expected length stays: it is a property of the run's ciphertext, not
 * of any one buffer. */
void seal_state_release(SealState *s, const uint8_t *buf) {
    if (!buf) return;
    registry_release(&s->sealed, buf);
    registry_release(&s->public_upload, buf);
}

int seal_state_matches(const SealState *s, const uint8_t *buf, size_t len) {
    return registry_has(s, &s->sealed, buf, len);
}

int seal_state_matches_public(const SealState *s, const uint8_t *buf, size_t len) {
    return registry_has(s, &s->public_upload, buf, len);
}

size_t seal_state_expected_len(const SealState *s) { return s->expected_len; }

void seal_state_forget_registrations(SealState *s) {
    memset(&s->sealed, 0, sizeof(s->sealed));
    memset(&s->public_upload, 0, sizeof(s->public_upload));
    s->expected_len = 0;
}

/* One seal per process, and its address never leaves this file: the whole
 * guarantee is that egress_admit consults a registry no other code can
 * substitute, so the verbs above are reachable only through these entry
 * points. The storage lives inside this accessor rather than at file
 * scope, so even inside this file the one instance has a single name and
 * every verb above takes the state it works on as a parameter. */
static SealState *process_seal(void) {
    static SealState state = SEAL_STATE_INIT;
    return &state;
}

int seal_arm(const uint8_t token[SEAL_TOKEN_LEN]) {
    return seal_state_arm(process_seal(), token);
}

void seal_register(const uint8_t *buf, size_t len,
                   const uint8_t token[SEAL_TOKEN_LEN]) {
    seal_state_register(process_seal(), buf, len, token);
}

void seal_register_public(const uint8_t *buf, size_t len,
                          const uint8_t token[SEAL_TOKEN_LEN]) {
    seal_state_register_public(process_seal(), buf, len, token);
}

void seal_release(const uint8_t *buf) {
    seal_state_release(process_seal(), buf);
}

int seal_matches(const uint8_t *buf, size_t len) {
    return seal_state_matches(process_seal(), buf, len);
}

int seal_matches_public(const uint8_t *buf, size_t len) {
    return seal_state_matches_public(process_seal(), buf, len);
}

size_t seal_expected_len(void) { return seal_state_expected_len(process_seal()); }

void seal_forget_registrations(void) {
    seal_state_forget_registrations(process_seal());
}
