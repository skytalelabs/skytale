/* See planner_sandbox.h. */
#include "planner_sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
/* AT_EMPTY_PATH is Linux ABI (0x1000); glibc declares it only under
 * _GNU_SOURCE, so it is spelled here rather than enabling all of that. */
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#endif

int planner_path_is_plain(const char *path) {
    if (!path || path[0] != '/') return 0;
    for (const char *c = path; *c; c++)
        if (*c == '"' || *c == '\\' || *c == '\n' || (unsigned char)*c < 0x20) return 0;
    return 1;
}

/* Every descriptor but the three standard ones goes, so nothing the host
 * opened -- a log, a key file, a socket -- is inherited. */
int planner_close_ceiling(long open_max) {
    return (open_max < 0 || open_max > PLANNER_FD_CEILING_MAX) ? PLANNER_FD_CEILING_MAX : (int)open_max;
}

/* The second wall: no bytes may be written to a file and no process
 * started, whatever the first wall allows. */
static int cap_resources(const ChildOps *ops) {
    static const struct rlimit zero = {0, 0};
    return ops->ignore_fn(SIGXFSZ) == 0 && ops->limit_fn(RLIMIT_FSIZE, &zero) == 0
           && ops->limit_fn(RLIMIT_NPROC, &zero) == 0 ? 0 : -1;
}

#ifdef __linux__

#if defined(__x86_64__)
#define SANDBOX_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define SANDBOX_ARCH AUDIT_ARCH_AARCH64
#else
#error "planner_sandbox: no seccomp arch for this target"
#endif

#define ALLOW_NR(nr) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
                     BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

/* The allowlist. Memory, the clock, the random source, the descriptors the
 * planner already holds and its own exit. Everything else answers EPERM.
 *
 * Two calls are allowed only with one argument value:
 *   - execveat, only on `exe_fd` with AT_EMPTY_PATH: the one exec that
 *     starts the planner. exe_fd is close-on-exec, so once the planner runs
 *     it holds no executable descriptor and cannot open or dup one, and
 *     plain execve is not on the list at all -- it can never exec again;
 *   - tgkill, only at the planner's own pid, which is how abort() delivers
 *     SIGABRT. */
size_t planner_build_filter(struct sock_filter out[PLANNER_FILTER_MAX], int exe_fd, pid_t self) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SANDBOX_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#ifdef __X32_SYSCALL_BIT
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
        ALLOW_NR(__NR_read), ALLOW_NR(__NR_write), ALLOW_NR(__NR_readv), ALLOW_NR(__NR_writev),
        ALLOW_NR(__NR_close), ALLOW_NR(__NR_lseek),
        ALLOW_NR(__NR_mmap), ALLOW_NR(__NR_munmap), ALLOW_NR(__NR_mremap),
        ALLOW_NR(__NR_mprotect), ALLOW_NR(__NR_brk), ALLOW_NR(__NR_madvise),
        ALLOW_NR(__NR_futex), ALLOW_NR(__NR_set_robust_list), ALLOW_NR(__NR_set_tid_address),
        ALLOW_NR(__NR_rt_sigaction), ALLOW_NR(__NR_rt_sigprocmask), ALLOW_NR(__NR_rt_sigreturn),
        ALLOW_NR(__NR_sigaltstack),
        ALLOW_NR(__NR_clock_gettime), ALLOW_NR(__NR_clock_nanosleep), ALLOW_NR(__NR_getrandom),
        ALLOW_NR(__NR_newfstatat), ALLOW_NR(__NR_prlimit64),
        ALLOW_NR(__NR_getpid), ALLOW_NR(__NR_gettid), ALLOW_NR(__NR_sched_yield),
        /* Static glibc reads the kernel version at startup and aborts without it. */
        ALLOW_NR(__NR_uname),
        ALLOW_NR(__NR_exit), ALLOW_NR(__NR_exit_group),
#ifdef __NR_rseq
        ALLOW_NR(__NR_rseq),
#endif
#ifdef __NR_arch_prctl
        ALLOW_NR(__NR_arch_prctl),
#endif
#ifdef __NR_fstat
        ALLOW_NR(__NR_fstat),
#endif
        /* execveat(exe_fd, "", argv, envp, AT_EMPTY_PATH) and no other. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)exe_fd, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[4])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AT_EMPTY_PATH, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        /* tgkill(tgid, ...) only when tgid is this process. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_tgkill, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)self, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    };
    _Static_assert(sizeof(f) / sizeof(f[0]) <= PLANNER_FILTER_MAX, "PLANNER_FILTER_MAX");
    memcpy(out, f, sizeof(f));
    return sizeof(f) / sizeof(f[0]);
}

int planner_install_filter(struct sock_filter *f, size_t n, int (*prctl_fn)(int, ...)) {
    struct sock_fprog prog = {(unsigned short)n, f};
    if (prctl_fn(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    if (prctl_fn(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) return -1;
    return prctl_fn(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0 ? 0 : -1;
}

static int open_exe(const char *path) { return open(path, O_RDONLY | O_CLOEXEC); }

static int exec_planner(const ChildPlan *plan, int exe_fd) {
    char *const argv[] = {(char *)plan->path, NULL};
    char *const envp[] = {NULL};
    return (int)syscall(__NR_execveat, exe_fd, "", argv, envp, AT_EMPTY_PATH);
}

static int confine_and_exec(const ChildPlan *plan, pid_t self, const ChildOps *ops) {
    struct sock_filter f[PLANNER_FILTER_MAX];
    int exe_fd = ops->open_exe_fn(plan->path);
    if (exe_fd < 0) return 126;
    size_t n = planner_build_filter(f, exe_fd, self);
    if (planner_install_filter(f, n, ops->prctl_fn) != 0) return 126;
    (void)ops->exec_fn(plan, exe_fd);
    return 127;
}

#else /* macOS */

/* Deny by default. The planner may be executed and may read itself and the
 * system libraries dyld maps for it; nothing else -- no network, no file
 * writes, no user files, no new processes, no services. The root directory
 * itself (its entry names, not what is under them) is the one read
 * libSystem's startup cannot do without. */
static const char PROFILE_FMT[] =
    "(version 1)"
    "(deny default)"
    "(allow process-exec (literal \"%s\"))"
    "(allow file-read* (literal \"/\") (literal \"%s\")"
    " (subpath \"/usr/lib\") (subpath \"/System\") (subpath \"/private/var/db/dyld\")"
    " (literal \"/dev/urandom\") (literal \"/dev/random\"))"
    "(allow file-read-metadata (literal \"/\") (literal \"%s\")"
    " (subpath \"/usr/lib\") (subpath \"/System\") (subpath \"/private/var/db/dyld\"))"
    "(allow sysctl-read)";

size_t planner_build_profile(char *out, size_t cap, const char *path) {
    if (strlen(path) > PLANNER_PATH_MAX) return 0;
    int n = snprintf(out, cap, PROFILE_FMT, path, path, path);
    return (size_t)n < cap ? (size_t)n : 0;
}

static int exec_planner(const ChildPlan *plan, int exe_fd) {
    (void)exe_fd;
    char *const argv[] = {"sandbox-exec", "-p", (char *)plan->profile, (char *)plan->path, NULL};
    char *const envp[] = {NULL};
    return execve(plan->launcher, argv, envp);
}

static int confine_and_exec(const ChildPlan *plan, pid_t self, const ChildOps *ops) {
    (void)self;
    (void)ops->exec_fn(plan, -1);
    return 127;
}

#endif

static int real_limit(int resource, const struct rlimit *lim) {
    return setrlimit(resource, lim);
}

/* An ignored disposition survives exec, so the planner inherits it. */
static int real_ignore(int sig) {
    return signal(sig, SIG_IGN) == SIG_ERR ? -1 : 0;
}

const ChildOps planner_real_ops = {
    .dup2_fn = dup2, .read_fn = read, .close_fn = close, .limit_fn = real_limit,
    .ignore_fn = real_ignore,
    .exec_fn = exec_planner, .pipe_fn = pipe, .fork_fn = fork, .exit_fn = _exit,
#ifdef __linux__
    .open_exe_fn = open_exe, .prctl_fn = prctl,
#endif
};

/* The child's own pid is only known to the parent, from fork: the parent
 * sends it down the pid pipe and the child, before it drops its
 * descriptors, reads it back. The seccomp filter allows tgkill at that pid
 * and no other. */
int planner_run_child(const ChildPlan *plan, const ChildOps *ops) {
    pid_t self = 0;
    if (ops->dup2_fn(plan->stdin_fd, 0) < 0 || ops->dup2_fn(plan->stdout_fd, 1) < 0) return 126;
    (void)ops->close_fn(plan->pid_write_fd);
    if (ops->read_fn(plan->pid_read_fd, &self, sizeof(self)) != (ssize_t)sizeof(self)) return 126;
    for (int fd = 3; fd < plan->close_ceiling; fd++) (void)ops->close_fn(fd);
    if (cap_resources(ops) != 0) return 126;
    return confine_and_exec(plan, self, ops);
}

static void close_pair(const int p[2]) {
    close(p[0]);
    close(p[1]);
}

static int open_pipes(const ChildOps *ops, int in[2], int outp[2], int pidp[2]) {
    if (ops->pipe_fn(in) != 0) return -1;
    if (ops->pipe_fn(outp) != 0) { close_pair(in); return -1; }
    if (ops->pipe_fn(pidp) != 0) { close_pair(in); close_pair(outp); return -1; }
    return 0;
}

/* Usable also means the profile can name it: planner_build_profile only
 * refuses a path longer than PLANNER_PATH_MAX, which is refused here. */
static int path_is_usable(const char *path) {
    if (!planner_path_is_plain(path)) return 0;
#ifndef __linux__
    if (strlen(path) > PLANNER_PATH_MAX) return 0;
#endif
    return access(path, X_OK) == 0;
}

static void build_plan(ChildPlan *plan, const char *path) {
    plan->path = path;
    plan->close_ceiling = planner_close_ceiling(sysconf(_SC_OPEN_MAX));
#ifndef __linux__
    plan->launcher = "/usr/bin/sandbox-exec";
    (void)planner_build_profile(plan->profile, sizeof(plan->profile), path);
#endif
}

int planner_spawn_with(const char *path, PlannerProc *out, const ChildOps *ops) {
    int in[2], outp[2], pidp[2];
    ChildPlan plan;
    if (!path_is_usable(path) || open_pipes(ops, in, outp, pidp) != 0) return -1;
    build_plan(&plan, path);
    plan.stdin_fd = in[0];
    plan.stdout_fd = outp[1];
    plan.pid_read_fd = pidp[0];
    plan.pid_write_fd = pidp[1];
    pid_t pid = ops->fork_fn();
    if (pid < 0) {
        close_pair(in); close_pair(outp); close_pair(pidp);
        return -1;
    }
    if (pid == 0) {
        ops->exit_fn(planner_run_child(&plan, ops));
        return -1;  /* only a caller-supplied exit_fn comes back */
    }
    close(in[0]);
    close(outp[1]);
    close(pidp[0]);
    ssize_t sent = write(pidp[1], &pid, sizeof(pid));
    (void)sent;  /* a short write leaves the child at EOF, and it exits */
    close(pidp[1]);
    (void)fcntl(in[1], F_SETFD, FD_CLOEXEC);
    (void)fcntl(outp[0], F_SETFD, FD_CLOEXEC);
    *out = (PlannerProc){.pid = pid, .to_planner = in[1], .from_planner = outp[0],
                         .wait_status = -1};
    return 0;
}

int planner_spawn(const char *path, PlannerProc *out) {
    return planner_spawn_with(path, out, &planner_real_ops);
}

int planner_reap(PlannerProc *p) {
    int status = 0;
    if (p->to_planner >= 0) close(p->to_planner);
    if (p->from_planner >= 0) close(p->from_planner);
    p->to_planner = p->from_planner = -1;
    while (waitpid(p->pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    p->wait_status = status;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
