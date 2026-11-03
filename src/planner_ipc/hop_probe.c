/* See hop_probe.h. */
#include "hop_probe.h"

#include <stdio.h>
#include <stdlib.h>

#include "encryption.h"
#include "key_serialization.h"
#include "wire_shape.h"

static int count_zeros(const int64_t *d, int len) {
    int zeros = 0;
    for (int s = 0; s < len; s++)
        if (d[s] == 0) zeros++;
    return zeros;
}

static HopRoundtrip judge_answer(uint8_t *ct, size_t ct_len, int min_zeros) {
    int64_t d[VEC_LEN];
    int dec_rc = skytale_decrypt(ct, ct_len, d, VEC_LEN);
    free(ct);
    if (dec_rc != 0) return (HopRoundtrip){HOP_ROUNDTRIP_DECRYPT, dec_rc, 0};
    int zeros = count_zeros(d, VEC_LEN);
    return (HopRoundtrip){zeros < min_zeros ? HOP_ROUNDTRIP_NOISE : HOP_ROUNDTRIP_OK, 0, zeros};
}

HopRoundtrip hop_probe(const int64_t *sel, int min_zeros, HopFetchFn fetch, void *ctx) {
    size_t ea_len = 0;
    uint8_t *ea = skytale_encrypt(sel, VEC_LEN, &ea_len);
    if (!ea) return (HopRoundtrip){HOP_ROUNDTRIP_ENCRYPT, 0, 0};
    uint8_t *ct = NULL;
    size_t ct_len = 0;
    int hop_rc = fetch(ctx, ea, ea_len, &ct, &ct_len);
    skytale_free_bytes(ea);
    if (hop_rc != 0 || !ct) {
        free(ct);
        return (HopRoundtrip){HOP_ROUNDTRIP_NETWORK, hop_rc, 0};
    }
    return judge_answer(ct, ct_len, min_zeros);
}

void hop_probe_line(const HopRoundtrip *r, int round, char *out, size_t cap) {
    switch (r->stage) {
    case HOP_ROUNDTRIP_OK: (void)snprintf(out, cap, "PASS %d: zeros=%d", round, r->zeros); return;
    case HOP_ROUNDTRIP_ENCRYPT: (void)snprintf(out, cap, "FAIL %d: encrypt", round); return;
    case HOP_ROUNDTRIP_NETWORK: (void)snprintf(out, cap, "FAIL %d: network (rc=%d)", round, r->rc); return;
    case HOP_ROUNDTRIP_DECRYPT: (void)snprintf(out, cap, "FAIL %d: decrypt (rc=%d)", round, r->rc); return;
    default: (void)snprintf(out, cap, "FAIL %d: BFV noise (zeros=%d)", round, r->zeros); return;
    }
}
