/*
 * Keeping secret material out of a crash dump.
 *
 * The client holds an FHE secret key in memory for its whole run. A
 * default-configured crash writes that address space to a core file --
 * plain, readable, and outliving the process -- which hands over the
 * key the on-disk file is encrypted to protect. Two settings close
 * that, and both have to be in place before the first instruction that
 * could crash, so each entry point applies them as its first statement:
 *
 *   RLIMIT_CORE = 0     no core file, on every POSIX system.
 *   PR_SET_DUMPABLE = 0 Linux only. Also stops a core written by a pipe
 *                       handler (/proc/sys/kernel/core_pattern starting
 *                       "|"), which RLIMIT_CORE does not bound because
 *                       the handler's own limit applies, and revokes
 *                       ptrace attach from other processes of this user.
 *
 * Scope: the dump. Wiping a secret the moment it stops being needed is
 * secret_wipe.h.
 */
#ifndef SKYTALE_DUMP_GUARD_H
#define SKYTALE_DUMP_GUARD_H

#include <stddef.h>
#include <sys/resource.h>

/* LeakSanitizer stops the world by ptrace-attaching to this process from
 * a helper it spawns, which a non-dumpable process refuses ("Failed to
 * stop the world"). An ASan build therefore keeps the core limit and
 * skips the prctl; nothing shipped is sanitized, so the protection the
 * users get is the full one. The two spellings are GCC's and clang's,
 * nested because an #if cannot ask whether __has_feature exists and use
 * it in the same expression. */
#if defined(__SANITIZE_ADDRESS__)
#define SKYTALE_DUMP_GUARD_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SKYTALE_DUMP_GUARD_ASAN 1
#endif
#endif

#if defined(__linux__) && !defined(SKYTALE_DUMP_GUARD_ASAN)
#define SKYTALE_DUMP_GUARD_PRCTL 1
#include <sys/prctl.h>
#endif

/* Bits of the result: which protection this process did NOT get.
 * Nonzero is reportable, never fatal -- a client that still searches is
 * worth more than one that refuses to start because a hardened kernel
 * forbids the call. */
#define DUMP_GUARD_CORE_LIMIT_FAILED 1
#define DUMP_GUARD_DUMPABLE_FAILED 2

/* The two kernel calls, taken as parameters rather than called in place:
 * neither can be made to fail on a working kernel, so injecting them is
 * the only way a test reaches the arms that report a refusal.
 * `set_undumpable` is NULL in a build that has no prctl. */
typedef struct {
    int (*set_core_limit)(const struct rlimit *limit);
    int (*set_undumpable)(void);
} DumpGuardCalls;

static inline int dump_guard_set_core_limit(const struct rlimit *limit) {
    return setrlimit(RLIMIT_CORE, limit);
}

#ifdef SKYTALE_DUMP_GUARD_PRCTL
static inline int dump_guard_set_undumpable(void) {
    return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}
#endif

/* Forbid core dumps of this process through `calls`. 0 when every
 * protection the calls offer took. */
static inline int dump_guard_apply_with(const DumpGuardCalls *calls) {
    const struct rlimit no_core = {0, 0};
    int failed = calls->set_core_limit(&no_core) == 0
                     ? 0 : DUMP_GUARD_CORE_LIMIT_FAILED;
    if (calls->set_undumpable != NULL && calls->set_undumpable() != 0)
        failed |= DUMP_GUARD_DUMPABLE_FAILED;
    return failed;
}

/* The real calls of this build. */
static inline DumpGuardCalls dump_guard_real_calls(void) {
#ifdef SKYTALE_DUMP_GUARD_PRCTL
    DumpGuardCalls calls = {dump_guard_set_core_limit, dump_guard_set_undumpable};
#else
    DumpGuardCalls calls = {dump_guard_set_core_limit, NULL};
#endif
    return calls;
}

/* Forbid core dumps of this process. 0 when every protection this build
 * applies took. */
static inline int dump_guard_apply(void) {
    const DumpGuardCalls calls = dump_guard_real_calls();
    return dump_guard_apply_with(&calls);
}

#endif /* SKYTALE_DUMP_GUARD_H */
