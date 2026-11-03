/* Why the planner is no longer there, in words.
 *
 * "planner stopped responding" is every closed pipe at once: a planner
 * that crashed, one the out-of-memory killer took, one the sandbox
 * refused a system call to, one that exited of its own accord, and one
 * that sent the host more frames than it can hold. Four of six reviewers
 * of the 1.6.6 scanner saw only that sentence, and telling those apart
 * took a code read (project-3urk1l).
 *
 * The host records which it was as a PlannerExit (planner_link.h fills
 * one), and this turns that record into the rest of the sentence. Nothing
 * here reads the planner or the pipe: it is a decode of a wait status and
 * two enums, so it is tested on its own.
 */
#ifndef SKYTALE_PLANNER_EXIT_H
#define SKYTALE_PLANNER_EXIT_H

#include <stddef.h>
#include <stdint.h>

/* What ended the host's read of the planner's pipe. */
typedef enum {
    PLANNER_CLOSE_OPEN = 0,     /* nothing has: the link is live */
    PLANNER_CLOSE_STREAM_END,   /* the planner's frames stopped coming */
    PLANNER_CLOSE_FLOOD,        /* it sent more unread frames than the inbox holds */
} PlannerCloseCause;

/* Everything the host learns about a planner that stopped. */
typedef struct {
    PlannerCloseCause cause;
    int wait_status;            /* waitpid's raw status, or -1 when it was not reaped */
    uint8_t last_type;          /* the last frame type the host read; 0 when none */
} PlannerExit;

/* The name of the signal that kills a planner, or NULL for one that has
 * no bearing on a planner and is better read as a number. */
const char *planner_exit_signal_name(int sig);

/* The protocol name of a frame the planner sends. */
const char *planner_exit_frame_name(uint8_t type);

/* Append " (<why>)" to the message already in `out`, which holds at most
 * `cap` bytes including its terminator. Writes nothing while the link is
 * open. */
void planner_exit_append(const PlannerExit *e, char *out, size_t cap);

#endif /* SKYTALE_PLANNER_EXIT_H */
