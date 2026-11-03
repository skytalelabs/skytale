/* Self-test of the planner sandbox: proves the sandbox refuses what it says.
 *
 * Starts sandbox_probe (a stand-in planner that tries every escape a hostile
 * planner would) through planner_spawn -- the same call the host makes for
 * the real planner -- and requires every attempt refused and the pipe to
 * still carry bytes both ways. A missing report line counts as an escape: a
 * probe that exec'd into something else stops reporting, and that must fail
 * here rather than pass by silence.
 *
 * Run as
 *     verify_sandbox [/absolute/path/to/sandbox_probe]
 * With no argument the probe is the sandbox_probe beside this binary.
 */
#include "verify_sandbox.h"

#include "planner_sandbox.h"

#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *const ATTEMPTS[] = {
    "tcp", "udp", "unix-socket", "read-file", "write-file", "fork", "exec",
    "signal-parent", "environment", NULL,
};

static int check(int ok, const char *what) {
    printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
    return !ok;
}

/* Everything the probe writes up to and including its "ready" line. */
static size_t read_report(int fd, char *buf, size_t cap) {
    size_t len = 0;
    while (len + 1 < cap) {
        ssize_t n = read(fd, buf + len, cap - 1 - len);
        if (n <= 0) break;
        len += (size_t)n;
        buf[len] = '\0';
        if (strstr(buf, "ready\n")) break;
    }
    buf[len] = '\0';
    return len;
}

static int reported_blocked(const char *report, const char *name) {
    char want[64];
    (void)snprintf(want, sizeof(want), "%s blocked\n", name);
    return strstr(report, want) != NULL;
}

static int every_escape_is_refused(const char *probe) {
    PlannerProc p;
    if (planner_spawn(probe, &p) != 0) return check(0, "the probe starts under the sandbox");
    char report[2048];
    read_report(p.from_planner, report, sizeof(report));
    int failures = 0;
    for (int i = 0; ATTEMPTS[i]; i++) {
        char what[96];
        (void)snprintf(what, sizeof(what), "%s is refused", ATTEMPTS[i]);
        failures += check(reported_blocked(report, ATTEMPTS[i]), what);
    }
    failures += check(strstr(report, "ESCAPED") == NULL, "nothing reported ESCAPED");
    failures += check(strstr(report, "ready\n") != NULL, "the probe reached its ready line");
    (void)planner_reap(&p);
    return failures;
}

static int the_pipe_carries_bytes_both_ways(const char *probe) {
    PlannerProc p;
    if (planner_spawn(probe, &p) != 0) return check(0, "the probe starts under the sandbox");
    char report[2048];
    read_report(p.from_planner, report, sizeof(report));
    int sent = write(p.to_planner, "ping\n", 5) == 5;
    char back[8] = {0};
    size_t got = 0;
    while (got < 5) {
        ssize_t n = read(p.from_planner, back + got, 5 - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    int failures = check(sent && got == 5 && memcmp(back, "ping\n", 5) == 0,
                         "the pipe carries bytes both ways");
    return failures + check(planner_reap(&p) == 0, "the probe exits cleanly");
}

static int a_path_that_could_rewrite_the_profile_is_refused(void) {
    PlannerProc p;
    int failures = check(planner_spawn("/tmp/a\"(allow default)", &p) == -1,
                         "a path that could rewrite the profile is refused");
    failures += check(planner_spawn("relative/planner", &p) == -1, "a relative path is refused");
    return failures + check(planner_spawn("/nonexistent/planner", &p) == -1,
                            "a missing path is refused");
}

/* argv[1], else sandbox_probe beside this binary, resolved to the absolute
 * path the sandbox requires (it refuses a relative one, and a symlinked
 * directory is not the path the profile names). */
static const char *probe_path(int argc, char **argv, char *buf) {
    char want[4200];
    if (argc >= 2) {
        (void)snprintf(want, sizeof(want), "%s", argv[1]);
    } else {
        char self[4096];
        if (!realpath(argv[0], self)) return NULL;
        *strrchr(self, '/') = '\0';  /* realpath is absolute: there is a slash */
        (void)snprintf(want, sizeof(want), "%s/sandbox_probe", self);
    }
    return realpath(want, buf);  /* buf holds a PATH_MAX */
}

int verify_sandbox_run(int argc, char **argv, int skip_when_missing) {
    char buf[4200];
    /* A probe that died early must fail a check, not kill this process. */
    (void)signal(SIGPIPE, SIG_IGN);
    const char *probe = probe_path(argc, argv, buf);
    /* A caller that may run this where the probe was never built asks,
     * with skip_when_missing, for status 77 (skipped) instead of a failure.
     * This file's own main never does: a missing probe fails the
     * self-test. */
    if (skip_when_missing && (!probe || access(probe, X_OK) != 0)) {
        printf("SKIP: sandbox_probe is not built beside this program\n");
        return 77;
    }
    if (!probe) {
        (void)fprintf(stderr, "verify_sandbox: cannot locate sandbox_probe\n");
        return 2;
    }
    printf("Planner sandbox self-test (probe: %s)\n", probe);
    int failures = every_escape_is_refused(probe);
    failures += the_pipe_carries_bytes_both_ways(probe);
    failures += a_path_that_could_rewrite_the_profile_is_refused();
    const char *const verdict[2] = {
        "SELF-TEST PASSED: the sandbox refuses every escape tested",
        "SELF-TEST FAILED"};
    printf("\n%s\n", verdict[!!failures]);
    return !!failures;
}

/* With SKYTALE_NO_MAIN defined the file compiles without main, and
 * another program calls verify_sandbox_run instead. */
#ifndef SKYTALE_NO_MAIN
#ifndef VERIFY_SANDBOX_SKIP_MISSING
#define VERIFY_SANDBOX_SKIP_MISSING 0   /* a missing probe fails the self-test */
#endif
int main(int argc, char **argv) {
    return verify_sandbox_run(argc, argv, VERIFY_SANDBOX_SKIP_MISSING);
}
#endif
