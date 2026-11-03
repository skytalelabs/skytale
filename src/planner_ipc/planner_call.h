/* One tool call, from the host's side of the pipe: send it to the planner,
 * then serve whatever the planner asks for until it answers.
 *
 * The planner asks for hops (PLANNER_HOP) as its searches come up, several at
 * once; the host answers each as soon as its transfer settles, in any order
 * (hop_ladder.h). The call ends with the planner's RESULT line.
 *
 * The host does not trust the planner to stay inside its limits: it counts
 * the hops a call asks for and refuses past PLANNER_CALL_HOP_CAP, and a
 * planner that sends a frame it should not (malformed, a hop id already in
 * flight, a RESULT for another call) or goes away is stopped, restarted
 * once, and the call answered with an error.
 *
 * A hop answered 409 means the server's snapshot replaced the one the
 * planner's tables were built for. The call ends, the restart loads the new
 * snapshot, and the same request is run once more from the start.
 */
#ifndef SKYTALE_PLANNER_CALL_H
#define SKYTALE_PLANNER_CALL_H

#include <stddef.h>
#include <stdint.h>

#include "hop_ladder.h"
#include "planner_link.h"
#include "strbuf.h"

/* The most hops one call may ask for: a ceiling far above what any call
 * costs, there to bound a planner that asks for more than a call needs. */
#define PLANNER_CALL_HOP_CAP 12288

typedef struct {
    PlannerLink *link;
    HopLadder *ladder;
    uint32_t next_call_id;
    uint32_t hop_cap;           /* PLANNER_CALL_HOP_CAP unless the caller lowers it */
} PlannerCaller;

void planner_caller_init(PlannerCaller *c, PlannerLink *link, HopLadder *ladder);

/* The call to run: a JSON-RPC line, and whether an update landed. */
typedef struct {
    const char *line;
    size_t len;
    uint8_t update_pending;
} PlannerCallRequest;

/* Where the answer goes: the response line in *out, the failure reason in
 * err (err_cap bytes). */
typedef struct {
    Strbuf *out;
    char *err;
    size_t err_cap;
} PlannerCallReply;

/* Run `req` as a call. 0 with the planner's response line in reply->out
 * (no newline added). -1 with the reason in reply->err when the planner
 * broke the exchange or is not running; it has been restarted by then if
 * it could be. */
int planner_caller_call(PlannerCaller *c, const PlannerCallRequest *req,
                        const PlannerCallReply *reply);

#endif /* SKYTALE_PLANNER_CALL_H */
