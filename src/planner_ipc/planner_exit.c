/* See planner_exit.h. */
#include "planner_exit.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

#include "planner_pipe.h"

enum { PLANNER_EXIT_WORDS_CAP = 64 };

const char *planner_exit_signal_name(int sig) {
    switch (sig) {
    case SIGSEGV: return "SIGSEGV";
    case SIGBUS: return "SIGBUS";
    case SIGABRT: return "SIGABRT";
    case SIGILL: return "SIGILL";
    case SIGFPE: return "SIGFPE";
    case SIGSYS: return "SIGSYS";       /* a system call planner_sandbox.h refuses */
    case SIGKILL: return "SIGKILL";     /* the out-of-memory killer, on a large audit */
    case SIGPIPE: return "SIGPIPE";
    case SIGTERM: return "SIGTERM";
    default: return NULL;
    }
}

const char *planner_exit_frame_name(uint8_t type) {
    switch (type) {
    case PLANNER_READY: return "READY";
    case PLANNER_WARMUP_DONE: return "WARMUP_DONE";
    case PLANNER_HOP: return "HOP";
    case PLANNER_RESULT: return "RESULT";
    default: return "an unnamed frame";
    }
}

/* How the process ended: the signal that killed it, or the status it
 * chose. A planner the host never got to reap has neither. */
static void end_words(int wait_status, char *out, size_t cap) {
    if (wait_status < 0) {
        (void)snprintf(out, cap, "not reaped");
    } else if (WIFSIGNALED(wait_status)) {
        int sig = WTERMSIG(wait_status);
        const char *name = planner_exit_signal_name(sig);
        if (name) (void)snprintf(out, cap, "killed by %s", name);
        else (void)snprintf(out, cap, "killed by signal %d", sig);
    } else if (WIFEXITED(wait_status)) {
        (void)snprintf(out, cap, "exit status %d", WEXITSTATUS(wait_status));
    } else {
        (void)snprintf(out, cap, "wait status 0x%x", (unsigned)wait_status);
    }
}

void planner_exit_append(const PlannerExit *e, char *out, size_t cap) {
    if (e->cause == PLANNER_CLOSE_OPEN) return;
    char how[PLANNER_EXIT_WORDS_CAP];
    end_words(e->wait_status, how, sizeof(how));
    size_t at = strlen(out);
    (void)snprintf(out + at, cap - at, " (%s%s, %s%s)",
                   e->cause == PLANNER_CLOSE_FLOOD ? "flooded the host's inbox, " : "",
                   how, e->last_type ? "last frame " : "no frame read",
                   e->last_type ? planner_exit_frame_name(e->last_type) : "");
}
