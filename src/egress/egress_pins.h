/* The pin values a request is admitted against, as operations on a value.
 *
 * http_egress.h declares the types (EgressPolicy, EgressCapture and the
 * EgressPins pair) because every rule and every transfer names them. This
 * module is what fills them: the policy from the spec the caller fixes at
 * init, the capture from what egress itself read off a server reply or
 * computed from a body it sent. Every function takes the value it fills,
 * so a caller may build its own; the one process-wide instance and the C ABI
 * over it stay in http_egress.c, which is also where every transfer is.
 *
 * Shipped with the egress and compiled by the audit build script for the
 * same reason egress_url_policy.h is: the values a header is pinned to are
 * decided by code you compiled.
 */
#ifndef SKYTALE_EGRESS_PINS_H
#define SKYTALE_EGRESS_PINS_H

#include <stddef.h>
#include <stdint.h>

#include "http_egress.h"

/* Fix the values one policy allows: the URL must begin with a constant
 * base or the spec's `server`, and its query, if any, must be exactly
 * "uuid=<uuid>" (or the readouts' "days=<n>"); the client-version header
 * must equal `version`.
 *
 * FIRST CALLER WINS, as seal_arm does and for the same reason: a second
 * call is ignored, so code that runs after init cannot re-pin any value
 * the spec carries: the destination, the uuid, the version, the API key.
 * `server` is copied
 * only if egress_base_shape_ok admits it. */
void egress_policy_init(EgressPolicy *p, const EgressPolicySpec *spec);

/* Pin the index header value. "" is a pin too (no header is sent), so a
 * second call is ignored whatever the first one said. */
void egress_policy_pin_index(EgressPolicy *p, const char *index);

/* Point a capture at its keys-hash store and load any value a prior
 * session left there, so a warm start (which does no /cache upload) still
 * pins X-Keys-Hash to a hash egress vouched for. Only a well-formed
 * 32-hex value is accepted; an empty path clears the pin. */
void egress_capture_open_keys_hash(EgressCapture *c, const char *path);
int egress_capture_has_keys_hash(const EgressCapture *c);
/* 1 when the pinned keys-hash is exactly `hex`. */
int egress_capture_pins_keys_hash(const EgressCapture *c, const char *hex);

/* Move the pin onto `hex`, and 1, when the store this capture was opened
 * on names exactly that hash: another process on this home uploaded the
 * eval keys the server now holds, and /hop must name them. 0 leaves the
 * pin where it was, which refuses that hash as any other forged one. */
int egress_capture_adopt_keys_hash(EgressCapture *c, const char *hex);

/* Pin the keys-hash to SHA256(body)[:16] and persist it to the store. */
void egress_capture_keys_hash(EgressCapture *c, const uint8_t *body, size_t len);

/* Pin the snapshot id and the published warmup size from a /snapshot JSON
 * body, when snapshot_body.h accepts that body. A reply the client's
 * snapshot state rejects leaves both where they were, so the two cannot
 * name different snapshots. */
void egress_capture_snapshot(EgressCapture *c, const char *body, size_t len);

/* The two routes a completed transfer takes into the capture, called by
 * egress_perform after a CURLE_OK. Only the public-key upload egress itself
 * sent (a PUBLIC body to /cache) AND the server accepted (a 2xx) pins the
 * keys-hash, and only the /snapshot answer egress itself fetched (a 2xx)
 * pins the snapshot id; every other transfer leaves both where they were. */
void egress_capture_from_upload(EgressCapture *c, const char *url,
                                const EgressRequest *req, const CurlBuf *resp);
void egress_capture_from_response(EgressCapture *c, const char *url,
                                  const CurlBuf *resp);

#endif /* SKYTALE_EGRESS_PINS_H */
