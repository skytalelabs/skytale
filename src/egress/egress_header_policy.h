/* The header allowlist: which header lines this client is able to send,
 * and what each one's value may be.
 *
 * The counterpart of egress_url_policy.h, for the other half of a request. A
 * header value is a channel out of this machine just as much as the body
 * is, so each allowed name pins what its value may look like: an exact
 * match to a fixed constant, to a pin egress itself holds (a credential
 * fixed at init, the build version, a value the server sent), or a
 * bounded shape. There is nowhere in it for query text to ride.
 *
 * Decides against pins the caller built, so a caller may build its own; the
 * process-wide instance lives in http_egress.c beside the transfers.
 * Shipped with the egress and compiled by the audit build script, which
 * also sabotages its rules and requires the self-test to catch each.
 */
#ifndef SKYTALE_EGRESS_HEADER_POLICY_H
#define SKYTALE_EGRESS_HEADER_POLICY_H

#include "http_egress.h"

/* The header allowlist, NULL-terminated. Read it: this is the complete
 * set of header names the client is able to send. */
extern const char *const EGRESS_ALLOWED_HEADERS[];

/* Every header of `req` must be on the allowlist, sent by THIS endpoint,
 * and carry a value of the shape its rule names. The URL must already have
 * passed egress_url_admits: its path is what the endpoint binding reads. */
EgressAdmit egress_admit_headers(const EgressPins *pins, const EgressRequest *req);

#endif /* SKYTALE_EGRESS_HEADER_POLICY_H */
