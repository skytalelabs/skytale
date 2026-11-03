/* The key-check round trip: seal a selector, post it, decrypt the answer and
 * count the structural zeros in the plaintext.
 *
 * The host holds no selector builder: the selector arrives already built
 * (planner_pipe.h) and this module seals it, posts it over the caller's
 * fetch, decrypts the answer and judges it. The fetch is a callable over the
 * caller's transport, so this module holds no transport and no file-scope
 * state.
 */
#ifndef SKYTALE_HOP_PROBE_H
#define SKYTALE_HOP_PROBE_H

#include <stddef.h>
#include <stdint.h>

/* The structural-zero floor a healthy sparse plaintext clears. The zero COUNT
 * is the signal, not any one slot: a valid decrypt has thousands of zeros,
 * while BFV noise (a key or snapshot mismatch) has
 * near-zero zeros because the noise is random nonzero ints. 2000 is well
 * below the legitimate floor and well above what a noise distribution would
 * give. */
enum { HOP_ROUNDTRIP_MIN_ZEROS = 2000 };

/* The rung a round trip reached. */
typedef enum {
    HOP_ROUNDTRIP_OK = 0,
    HOP_ROUNDTRIP_ENCRYPT,   /* the selector never sealed */
    HOP_ROUNDTRIP_NETWORK,   /* the fetch refused, or answered with nothing */
    HOP_ROUNDTRIP_DECRYPT,   /* the answer came back and did not decrypt */
    HOP_ROUNDTRIP_NOISE,     /* it decrypted into too few zeros to be a page */
} HopRoundtripStage;

typedef struct {
    HopRoundtripStage stage;
    int rc;      /* the failing rung's own code (the fetch's or the decrypt's), else 0 */
    int zeros;   /* structural zeros in the plaintext; 0 when it never decrypted */
} HopRoundtrip;

/* One POST of a sealed selector whose answer bytes are handed over: 0 and
 * *out malloc'd for the caller on success, nonzero otherwise.
 * hop_transport_fetch over a HopTransport in production. */
typedef int (*HopFetchFn)(void *ctx, const uint8_t *ct, size_t ct_len,
                          uint8_t **out, size_t *out_len);

/* Round trip `sel` (VEC_LEN values) over `fetch`. `min_zeros` is the zero
 * floor to judge the plaintext against; 0 asks for no noise judgement, only
 * whether the chain completed. */
HopRoundtrip hop_probe(const int64_t *sel, int min_zeros, HopFetchFn fetch, void *ctx);

/* The one-line verdict for `round`: "PASS 3: zeros=6499", or a "FAIL 3: "
 * line naming the rung that failed. No trailing newline. */
void hop_probe_line(const HopRoundtrip *r, int round, char *out, size_t cap);

#endif /* SKYTALE_HOP_PROBE_H */
