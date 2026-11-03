/*
 * Automatic client updates: whether they are on, whether
 * the release channel publishes something newer, whether to install it
 * now or in the background, and when a resident MCP server re-checks and
 * re-execs into an update the background installer finished.
 *
 * The fetch, the updater and the exec are injected (AutoUpdateDeps), so
 * every decision can be driven by stand-ins; auto_update_process_deps is
 * the set the scanner runs with.
 */
#ifndef SKYTALE_AUTO_UPDATE_H
#define SKYTALE_AUTO_UPDATE_H

#include <stddef.h>
#include <stdio.h>

#include "update_check.h"

/* How often a resident MCP server asks the channel again. */
#define AUTO_UPDATE_RECHECK_MS (6L * 60 * 60 * 1000)

/* The release string the channel publishes for `platform`; 0 when one
 * was read. */
typedef int (*AutoUpdateFetch)(void *ctx, const char *platform, char *out, size_t out_len);
typedef long (*AutoUpdateClock)(void *ctx);

typedef struct {
    AutoUpdateFetch fetch_published;
    /* Install the published release. wait=0 detaches and returns 0 once
     * started; wait=1 returns the updater's exit status. */
    int (*run_updater)(void *ctx, const char *platform, const char *published, int wait);
    /* Replace this process with the installed binary. Returns only when
     * the exec failed. */
    void (*reexec)(void *ctx);
    AutoUpdateClock now_ms;
    void *ctx;
} AutoUpdateDeps;

typedef struct {
    UpdateCheck check;     /* exe_dir and the VERSION this process started on */
    char platform[32];
    long next_check_ms;    /* 0: never re-check (off, or no installed VERSION) */
    int reexec_failed;     /* stop retrying an exec that already failed */
    AutoUpdateDeps deps;
} AutoUpdate;

typedef enum {
    AUTO_UPDATE_OFF = 0,          /* disabled, or a dev build with no VERSION */
    AUTO_UPDATE_CURRENT,          /* nothing newer, or the channel unreachable */
    AUTO_UPDATE_BACKGROUND,       /* updater detached; takes effect on re-exec */
    AUTO_UPDATE_FOREGROUND_FAILED,
    AUTO_UPDATE_REEXEC_FAILED
} AutoUpdateOutcome;

/* 1 unless the SKYTALE_NO_UPDATE environment value is set (any value) or
 * the config's auto_update= value is off, false, no or 0. */
int auto_update_enabled(const char *no_update_env, const char *config_value);

/* The startup check. `usable` is whether this process can run as it
 * stands (warmup loaded, server compatible): a usable client updates in
 * the background, an unusable one installs in the foreground and
 * re-execs, so a client the server has moved past repairs itself in the
 * session that found the problem. */
AutoUpdateOutcome auto_update_start(AutoUpdate *au, const char *exe_dir,
                                    int enabled, int usable,
                                    const AutoUpdateDeps *deps);

/* Between MCP messages: re-exec into an update installed since startup,
 * else re-check the channel when the interval has passed. */
void auto_update_tick(AutoUpdate *au);

/* 1 when an update has been installed since this process started. */
int auto_update_pending(const AutoUpdate *au);

/* What the production deps need: where the updater writes, the install
 * it replaces, the argv to re-exec with, and where notices go. */
typedef struct {
    const char *product;   /* client_product_name: the binary and tarball updated */
    const char *data_dir;
    const char *exe_dir;
    char *const *argv;
    char *const *envp;     /* the updater's environment: curl and openssl on PATH */
    FILE *err;
} AutoUpdateProcess;

/* The production deps over `proc`, which must outlive them. The fetch and
 * the clock are the caller's: they belong to its transport and timer. */
AutoUpdateDeps auto_update_process_deps(const AutoUpdateProcess *proc,
                                        AutoUpdateFetch fetch_published,
                                        AutoUpdateClock now_ms);

#endif /* SKYTALE_AUTO_UPDATE_H */
