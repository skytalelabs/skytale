/*
 * The seal: proof, at the point of sending, that an outbound body is a
 * buffer this machine's own encryptor produced -- and that no other code
 * in the process could forge that proof.
 *
 * WHY THIS EXISTS. The honest objection to an open transport is that
 * its caller decides what to hand it, so an open pipe ships whatever it
 * is given. The answer is a pipe that REFUSES anything that is not the
 * output of the encryptor you compiled. Then it stops mattering what the
 * caller wants to send, because only sealed bytes can leave.
 *
 * WHY A TOKEN. If any code could register a buffer, code outside the
 * encryptor could call seal_register(plaintext) and then send it as
 * sealed -- and that code is exactly the party the seal treats as the
 * adversary. So registration requires a token: encryption.cpp generates a random one and
 * is the only translation unit that holds it. seal_register refuses a
 * wrong token, and the stored proof is an HMAC under that token, so a
 * buffer altered in place after sealing -- or a plaintext some other code
 * tried to bless -- cannot match. HMAC-SHA256 rather than a checksum: a CRC
 * is linear, so a forgery is four adjusted bytes away.
 *
 * WHY ARMING IS ONCE, AND BEFORE main(). A token only helps if the
 * adversary cannot choose it. A seal armed on the way to the first query
 * would be armed AFTER main() and everything it calls had their chance to
 * call seal_arm with a token of their own, and first-caller-wins would
 * hand that code the registry. encryption.cpp
 * therefore arms from its own load-time constructor, before main runs, and
 * every later seal_arm is REFUSED (returns 0) rather than ignored, so a
 * takeover attempt is a visible failure. Nothing disarms a seal either:
 * seal_forget_registrations drops the registered buffers and keeps the
 * token, because a disarm would be a re-arm in two calls.
 *
 * WHY A REGISTRATION ENDS WITH ITS BUFFER. A slot holds the buffer's
 * address, so a registration that outlives the buffer names freed memory,
 * and the slot it occupies is a slot a live body cannot have. The
 * registries are small (the live set is bounded by the hops a call keeps
 * in flight), so a ring that evicted by age alone dropped bodies that
 * were still in use: a hop retried after a 503 reposts the ciphertext it
 * was sealed with, and by then later hops had taken its slot, so the
 * egress refused the client's own ciphertext and halted the process. So
 * the owner of a body it will repost ends the registration when it frees
 * the buffer (seal_release), and a registration is only ever overwritten
 * when no slot is free.
 *
 * TWO REGISTRIES. Query ciphertext (SEALED) and the one-time public-key
 * upload (PUBLIC) are both the local encryptor's output and both sealed,
 * in separate registries, so "PUBLIC" is a checked category rather than
 * an unchecked exemption.
 *
 * SCOPE, stated plainly: this proves the buffer is the encryptor's
 * unmodified output. What that output IS -- that ct_encode put nothing of
 * its own inside it -- is checked by reading ct_encode itself, which
 * ships as source (ct_transport.cpp). This seal governs only bodies that
 * pass through egress_admit.
 *
 * Depends on libcrypto (HMAC), already linked; no network symbols.
 */
#ifndef SKYTALE_CIPHERTEXT_SEAL_H
#define SKYTALE_CIPHERTEXT_SEAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Live buffers tracked per registry. This must stay ABOVE the client's
 * largest live set, not level with it: the scanner keeps
 * PLANNER_HOPS_IN_FLIGHT (32) hop ciphertexts alive at once, and a key
 * recovery seals a verification hop while they are. A registry exactly as
 * large as the live set has to evict a live body to take the next one, and
 * that body's repost is refused. The ring overwrites the oldest only when
 * every slot holds a buffer that has not been released. */
#define SEAL_SLOTS 48
#define SEAL_TOKEN_LEN 32
/* HMAC-SHA256. Declared here rather than as SHA256_DIGEST_LENGTH so this
 * header pulls in no OpenSSL; ciphertext_seal.c asserts the two agree. */
#define SEAL_MAC_LEN 32

/* One registered buffer and the HMAC its bytes carried at registration. */
typedef struct {
    const uint8_t *buf;
    size_t len;
    uint8_t mac[SEAL_MAC_LEN];
    int used;
} SealSlot;

typedef struct {
    SealSlot slots[SEAL_SLOTS];
    int next;
} SealRegistry;

/* The whole seal as one value. The registries live INSIDE it rather than
 * beside it because a slot's proof is an HMAC under this token: a
 * registry separated from the token that sealed it proves nothing, and
 * could be re-verified under a token some other code chose. */
typedef struct {
    uint8_t token[SEAL_TOKEN_LEN];
    int armed;
    size_t expected_len;
    SealRegistry sealed;          /* query ciphertext */
    SealRegistry public_upload;   /* public-key upload */
} SealState;

/* All zeros is the disarmed state: no token, no expected length, both
 * registries empty. */
#define SEAL_STATE_INIT {0}

/* The verbs, each taking the state it acts on. The process-wide seal
 * below is one instance of this; a caller may build its own (a fresh
 * SEAL_STATE_INIT is the only way to get an unarmed state back). */
int seal_state_arm(SealState *s, const uint8_t token[SEAL_TOKEN_LEN]);
void seal_state_register(SealState *s, const uint8_t *buf, size_t len,
                         const uint8_t token[SEAL_TOKEN_LEN]);
void seal_state_register_public(SealState *s, const uint8_t *buf, size_t len,
                                const uint8_t token[SEAL_TOKEN_LEN]);
void seal_state_release(SealState *s, const uint8_t *buf);
int seal_state_matches(const SealState *s, const uint8_t *buf, size_t len);
int seal_state_matches_public(const SealState *s, const uint8_t *buf, size_t len);
size_t seal_state_expected_len(const SealState *s);
void seal_state_forget_registrations(SealState *s);

/* Install the registration token: 1 if this call armed the seal, 0 if it
 * was already armed and the token was refused. encryption.cpp calls this
 * from a pre-main constructor, so in the shipped binary every other
 * caller gets 0. */
int seal_arm(const uint8_t token[SEAL_TOKEN_LEN]);

/* Record a query-ciphertext buffer. No-op unless the token matches the
 * armed one. */
void seal_register(const uint8_t *buf, size_t len,
                   const uint8_t token[SEAL_TOKEN_LEN]);

/* Record the public-key upload blob. Same token rule. */
void seal_register_public(const uint8_t *buf, size_t len,
                          const uint8_t token[SEAL_TOKEN_LEN]);

/* Drop every registration of `buf` in both registries: its memory is
 * being freed, so the proof must go with it. No token, unlike
 * registration: forgetting a buffer can only make the egress refuse
 * something, never admit it, so there is nothing here for other code to
 * gain. See WHY A REGISTRATION ENDS WITH ITS BUFFER above. */
void seal_release(const uint8_t *buf);

/* 1 if buf/len is a registered query ciphertext whose bytes are
 * unchanged since registration. */
int seal_matches(const uint8_t *buf, size_t len);

/* 1 if buf/len is the registered public-key upload, unchanged. */
int seal_matches_public(const uint8_t *buf, size_t len);

/* Query ciphertext is fixed-size for fixed parameters, so a body that
 * differs in length is carrying something extra. The first registration
 * sets the expected length. */
size_t seal_expected_len(void);

/* Drop every registered buffer and the expected length. The
 * token stays -- see WHY ARMING IS ONCE above. */
void seal_forget_registrations(void);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_CIPHERTEXT_SEAL_H */
