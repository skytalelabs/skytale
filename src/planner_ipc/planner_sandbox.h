/*
 * The planner sandbox: how the open host starts the closed planner.
 *
 * The planner holds the scanner's dataset-specific logic and ships as a
 * stripped binary. You do not need to read it to trust it, because this file decides
 * what it can do, before its first instruction runs:
 *
 *   - its stdin and stdout are the two ends of a pipe to the host, and
 *     every other descriptor is closed; stderr stays, for local messages;
 *   - its environment is empty: no API key, no home directory, no paths;
 *   - on Linux a seccomp allowlist (planner_build_filter) admits exactly:
 *     read, write, readv, writev, lseek and close on the descriptors it
 *     already holds (the pipe and stderr); mmap, munmap, mremap, mprotect,
 *     brk, madvise; futex, set_robust_list, set_tid_address, rseq;
 *     rt_sigaction, rt_sigprocmask, rt_sigreturn, sigaltstack, and tgkill
 *     at its own pid only; clock_gettime, clock_nanosleep, getrandom,
 *     sched_yield; newfstatat and fstat (a path's metadata, never its
 *     contents), uname, getpid, gettid, prlimit64, arch_prctl; exit,
 *     exit_group, and execveat on the planner's own descriptor, once
 *     (rseq, arch_prctl and fstat where the architecture has them).
 *     Every other system call fails with EPERM: it cannot open a file,
 *     create a socket, start a process or signal another. It cannot even
 *     load a shared library, so the Linux planner is linked statically;
 *   - on macOS a Seatbelt profile denies everything but executing the
 *     planner, reading the planner file, the root directory's entry, the
 *     system libraries it loads (/usr/lib, /System, /private/var/db/dyld)
 *     and /dev/urandom and /dev/random, and reading sysctl values: no
 *     network, no file writes, no user files, no new processes;
 *   - writes to files are also capped at zero bytes and new processes at
 *     zero by resource limits, as a second wall under the first. SIGXFSZ
 *     is ignored, so a write to a stderr that is a regular file (`2>log`,
 *     most CI) fails with EFBIG instead of killing the planner.
 *
 * The planner therefore sees only what the host sends it -- the scanner's
 * own index tables and the decrypted pages of your queries -- and can say
 * only what the host reads off the pipe: which selectors to encrypt and
 * send, and the text of a tool's answer. Your keys, the network and your
 * files stay with the host, whose source you are reading.
 *
 * verify_sandbox.c checks every one of those refusals against a stand-in
 * planner on every build.
 */
#ifndef SKYTALE_PLANNER_SANDBOX_H
#define SKYTALE_PLANNER_SANDBOX_H

#include <stddef.h>
#include <sys/resource.h>
#include <sys/types.h>
#ifdef __linux__
#include <linux/filter.h>
#endif

typedef struct {
    pid_t pid;
    int to_planner;     /* the host writes requests here: the planner's stdin */
    int from_planner;   /* the host reads replies here: the planner's stdout */
    /* waitpid's raw status, which planner_reap folds a signal out of; -1
     * until it has reaped. A crash and a clean exit are the same -1 to
     * the caller, and telling them apart is the whole of project-3urk1l. */
    int wait_status;
} PlannerProc;

/* Start `path` sandboxed. 0 on success with `out` filled; -1 when the path
 * is unusable or the process could not be started. A sandbox that cannot
 * be applied never runs the planner: the child exits instead. */
int planner_spawn(const char *path, PlannerProc *out);

/* Close both pipe ends and wait for the planner; its exit status, or -1.
 * Leaves waitpid's whole status on `p->wait_status`. */
int planner_reap(PlannerProc *p);

/* ---- The policy, as values a caller can read -------------------------
 *
 * Everything the sandbox decides is computed by the pure functions and
 * the plan below, in the parent. The child between fork and exec only
 * applies those values, through ChildOps: the shipped table is bare libc,
 * and a caller may pass its own, so the order of the steps and each
 * refusal can be checked without forking a process that cannot report
 * back. */

#define PLANNER_PATH_MAX 1024
#define PLANNER_FD_CEILING_MAX 65536

/* The planner's path may be embedded in the macOS profile, so one that
 * could close the string or start a new form is refused, not escaped. */
int planner_path_is_plain(const char *path);

/* Descriptors 3 .. ceiling-1 are closed in the child; `open_max` is
 * sysconf(_SC_OPEN_MAX), possibly -1 or huge. */
int planner_close_ceiling(long open_max);

#ifdef __linux__
#define PLANNER_FILTER_MAX 96

/* Fill `out` with the seccomp program for a planner whose executable is
 * open as `exe_fd` and whose process id is `self`; returns its length. */
size_t planner_build_filter(struct sock_filter out[PLANNER_FILTER_MAX], int exe_fd, pid_t self);

/* Load `f` as the process's filter after no_new_privs and a parent-death
 * kill, through `prctl_fn`. 0, or -1 when any step is refused. */
int planner_install_filter(struct sock_filter *f, size_t n, int (*prctl_fn)(int, ...));
#else
/* The Seatbelt profile for `path` into `out`; its length, or 0 when the
 * path is longer than PLANNER_PATH_MAX or `cap` is too small. */
size_t planner_build_profile(char *out, size_t cap, const char *path);
#define PLANNER_PROFILE_CAP (3 * PLANNER_PATH_MAX + 1024)
#endif

typedef struct {
    const char *path;
    int stdin_fd, stdout_fd;          /* pipe ends that become 0 and 1 */
    int pid_read_fd, pid_write_fd;    /* the pipe that carries the child's pid */
    int close_ceiling;
#ifndef __linux__
    const char *launcher;             /* sandbox-exec */
    char profile[PLANNER_PROFILE_CAP];
#endif
} ChildPlan;

typedef struct {
    int (*dup2_fn)(int, int);
    ssize_t (*read_fn)(int, void *, size_t);
    int (*close_fn)(int);
    int (*limit_fn)(int resource, const struct rlimit *lim);
    int (*ignore_fn)(int sig);
    int (*exec_fn)(const ChildPlan *plan, int exe_fd);   /* returns only on failure */
    int (*pipe_fn)(int fds[2]);
    pid_t (*fork_fn)(void);
    void (*exit_fn)(int code);
#ifdef __linux__
    int (*open_exe_fn)(const char *path);
    int (*prctl_fn)(int, ...);
#endif
} ChildOps;

extern const ChildOps planner_real_ops;

/* The child's whole job; returns the exit code it dies with (126 when a
 * step of the sandbox failed, 127 when exec did). Never returns 0. */
int planner_run_child(const ChildPlan *plan, const ChildOps *ops);

/* planner_spawn over a given table of system calls. */
int planner_spawn_with(const char *path, PlannerProc *out, const ChildOps *ops);

#endif /* SKYTALE_PLANNER_SANDBOX_H */
