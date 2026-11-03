/* The one user-facing line for a failed server response: the server's own
 * "message" field, else its "error" field, when the body carries one,
 * otherwise a message keyed by the HTTP status. "message" first because a
 * structured refusal (a usage_limit_reached 429) puts the code
 * a caller branches on in "error" and the sentence a user reads in
 * "message". A 401 names the config file that holds api_key; a 426
 * quotes the product's install command (client_product.h); 429, 503 and
 * 504 say to try again; any other status names the failed operation and
 * the status; no response at all says the server could not be reached.
 *
 * One server line gets the config file appended to it: the refused uuid
 * claim below, which the server states without saying where the uuid it
 * refused is spelled. */
#ifndef SERVER_ERROR_H
#define SERVER_ERROR_H

#include <stddef.h>
#include <stdint.h>

#include "client_product.h"

/* The caller-owned buffer a message is written into. The two travel
 * together at every call site (`last_error` and `last_error_cap` on the
 * transport and the keys lifecycle, for two), so they ride one value. */
typedef struct {
    char *buf;
    size_t cap;
} ErrorSink;

/* The server's refusal, when this install's uuid was first claimed by a
 * different API key, mirrored here as the audit mirrors the
 * spent-allowance marker. Nothing retries out of it: the uuid is the one
 * on the config file's uuid= line, so the message says which line to
 * change rather than leaving the reader at the hop that failed. */
#define SERVER_ERROR_UUID_CLAIMED "UUID already claimed by another key"

/* Writes the message for a response `body` of `len` bytes and status
 * `http_code` (0 when no response arrived) into `sink`, NUL-terminated.
 * `fallback` names the operation for statuses without a fixed message.
 * `product` is the running executable's: the config path a 401 names and the
 * installer a 426 names arrive as a parameter. */
void server_error_message(const uint8_t *body, size_t len, long http_code,
                          const char *fallback, ClientProduct product,
                          ErrorSink sink);

#endif
