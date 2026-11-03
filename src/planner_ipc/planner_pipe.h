/*
 * The planner pipe: every message the open host and the closed planner
 * exchange, and the one framing they share.
 *
 * This is the planner's whole interface to the world (planner_sandbox.h
 * closes every other door), so it is the list of what the planner can
 * learn and what it can ask for:
 *
 *   host -> planner
 *     INIT        settings, and 32 random bytes for the result-handle key
 *     WARMUP      the scanner's encrypted index tables and their key
 *     CALL        one tool call (audit, scan, get, expand) as JSON-RPC text
 *     HOP_DONE    the decrypted answer to one selector, or why there is none
 *     CANCEL      stop the running call. The planner accepts it; this
 *                 host never sends it, and restarts the planner instead
 *                 when a call fails (planner_call.c).
 *
 *   planner -> host
 *     READY       the planner is up
 *     WARMUP_DONE the tables loaded (or not), plus the two probe selectors
 *                 the host's key check sends
 *     HOP         one plaintext selector the host should encrypt and send
 *     RESULT      the JSON-RPC response text for one call
 *
 * A HOP carries numbers, not a request: the host builds the request --
 * URL, headers, identity -- from its own pinned values, encrypts the
 * selector under your key, and sends it through the egress. The planner
 * never names a destination, a header or a byte of the wire.
 *
 * Framing: u32 length of what follows, u8 type, then the fields in order,
 * all little-endian. A frame larger than PLANNER_FRAME_MAX is refused.
 */
#ifndef SKYTALE_PLANNER_PIPE_H
#define SKYTALE_PLANNER_PIPE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum { PLANNER_PROTO_VERSION = 2 };
#define PLANNER_FRAME_MAX (256u << 20)   /* the warmup is the largest served frame */
enum { PLANNER_KEY_LEN = 32 };

/* Hops the host serves at once. A planner with more selectors ready keeps
 * them until an answer lands: the host refuses the one past this. */
#define PLANNER_HOPS_IN_FLIGHT 32

typedef enum {
    PLANNER_INIT = 1,
    PLANNER_WARMUP = 2,
    PLANNER_CALL = 3,
    PLANNER_HOP_DONE = 4,
    PLANNER_CANCEL = 5,
    PLANNER_READY = 101,
    PLANNER_WARMUP_DONE = 102,
    PLANNER_HOP = 103,
    PLANNER_RESULT = 104,
} PlannerMsgType;

/* HOP_DONE.status */
typedef enum {
    PLANNER_HOP_OK = 0,        /* vec holds the decrypted answer */
    PLANNER_HOP_FAILED = 1,    /* http_code and err say why; vec is empty */
    PLANNER_HOP_NO_KEYS = 2,   /* our keys could not be uploaded */
} PlannerHopStatus;

/* INIT: trace_states (on when SKYTALE_TRACE_STATES is "1") and
 * update_pending (an update has been installed since the host started). */
typedef struct {
    uint32_t proto;
    uint8_t trace_states, update_pending;
    uint8_t mint_key[PLANNER_KEY_LEN];
} PlannerInit;

typedef struct {
    uint8_t key[PLANNER_KEY_LEN];
    const uint8_t *blob;       /* borrowed from the frame */
    uint32_t len;
} PlannerWarmup;


typedef struct {
    int32_t rc;                /* >= 0 when loaded, or < 0 */
    uint32_t sel_len;          /* entries in each selector; 0 when rc < 0 */
    const int64_t *keys_check_sel, *hop_check_sel;   /* borrowed */
} PlannerWarmupDone;

typedef struct {
    uint32_t call_id;
    uint8_t update_pending;
    const char *request;       /* the JSON-RPC line, NUL-terminated, borrowed */
    uint32_t request_len;
} PlannerCall;

typedef struct {
    uint32_t hop_id;
    uint32_t sel_len;
    const int64_t *sel;        /* borrowed */
} PlannerHop;

typedef struct {
    uint32_t hop_id;
    uint8_t status;            /* PlannerHopStatus */
    int32_t http_code;
    uint32_t attempts;         /* requests the host spent, retries included */
    const char *err;           /* NUL-terminated, borrowed; "" when ok */
    uint32_t vec_len;
    const int64_t *vec;        /* borrowed; NULL unless ok */
} PlannerHopDone;

typedef struct {
    uint32_t call_id;
    const char *response;      /* NUL-terminated, borrowed */
    uint32_t response_len;
} PlannerResult;

/* One received frame. `body` is owned by the frame; the decoded views
 * below borrow from it, so they live until planner_frame_free. */
typedef struct {
    uint8_t type;
    uint8_t *body;
    uint32_t len;
} PlannerFrame;

/* The transfer loops under every message: they finish a transfer the
 * kernel delivered short and retry one a signal interrupted. `io` is
 * read(2) / write(2) in production; a test injects a transfer that returns
 * a short count or an EINTR on command, since neither arm is reachable on
 * demand through a real pipe. 0 when the whole buffer moved, -1 on EOF or
 * a transfer error other than EINTR. */
typedef ssize_t (*PlannerReadIo)(int fd, void *buf, size_t n);
typedef ssize_t (*PlannerWriteIo)(int fd, const void *buf, size_t n);
int planner_read_full(int fd, void *buf, size_t n, PlannerReadIo io);
int planner_write_full(int fd, const void *buf, size_t n, PlannerWriteIo io);

/* The largest frame of `type`. */
uint32_t planner_frame_max(uint8_t type);

/* Read one whole frame from `fd`. 0 on success; -1 on EOF, a short read or
 * a frame over planner_frame_max of its type. */
int planner_frame_read(int fd, PlannerFrame *f);
void planner_frame_free(PlannerFrame *f);

/* Both ends of the pipe share this one codec, so it holds the planner's
 * writers and readers as well as the host's: the host sends INIT, WARMUP,
 * CALL and HOP_DONE and reads the planner -> host messages,
 * and the rest are the planner's half.
 *
 * Writers: each sends one complete frame. 0 on success, -1 on a failed
 * write. */
int planner_send_init(int fd, const PlannerInit *m);
int planner_send_warmup(int fd, const uint8_t key[PLANNER_KEY_LEN], const uint8_t *blob, uint32_t len);
int planner_send_call(int fd, uint32_t call_id, uint8_t update_pending, const char *request, uint32_t len);
int planner_send_hop_done(int fd, const PlannerHopDone *m);
int planner_send_cancel(int fd);
int planner_send_ready(int fd);
int planner_send_warmup_done(int fd, const PlannerWarmupDone *m);
int planner_send_hop(int fd, const PlannerHop *m);
int planner_send_result(int fd, uint32_t call_id, const char *response, uint32_t len);

/* Decoders over a frame of the matching type: 0 when the body is exactly
 * that message, -1 when it is malformed (wrong type, short, trailing bytes,
 * a string without its terminator). */
int planner_parse_init(const PlannerFrame *f, PlannerInit *m);
int planner_parse_warmup(const PlannerFrame *f, PlannerWarmup *m);
int planner_parse_call(const PlannerFrame *f, PlannerCall *m);
int planner_parse_hop_done(const PlannerFrame *f, PlannerHopDone *m);
int planner_parse_warmup_done(const PlannerFrame *f, PlannerWarmupDone *m);
int planner_parse_hop(const PlannerFrame *f, PlannerHop *m);
int planner_parse_result(const PlannerFrame *f, PlannerResult *m);

#endif /* SKYTALE_PLANNER_PIPE_H */
