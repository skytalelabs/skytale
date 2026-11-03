/*
 * What the host lets through of a planner's answer.
 *
 * The planner's RESULT goes to your MCP client on stdout, so a planner
 * that could write anything there could answer a request it was never
 * asked, or slip in messages of its own. The host passes on only what a
 * reply to THIS request can be: one JSON object on one line, a JSON-RPC
 * 2.0 response whose id is the id the client sent. Anything else is
 * replaced by an error naming the planner.
 */
#ifndef SKYTALE_PLANNER_REPLY_H
#define SKYTALE_PLANNER_REPLY_H

#include <stddef.h>
#include <stdint.h>

/* 1 when [line, line + len) is exactly one JSON-RPC response object for
 * request `id`: no raw newline or carriage return anywhere, nothing after
 * the object, "jsonrpc":"2.0", and an "id" equal to `id`. */
int planner_reply_ok(const char *line, size_t len, int64_t id);

#endif /* SKYTALE_PLANNER_REPLY_H */
