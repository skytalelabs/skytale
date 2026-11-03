/* See auto_update.h. The decisions are pure over AutoUpdateDeps; the
 * production deps at the bottom are the only code here that forks or
 * execs. */
#include "auto_update.h"

#include "self_update.h"
#include "str_append.h"
#include "update_script.h"

#include <fcntl.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <spawn.h>
#include <sys/wait.h>

int auto_update_enabled(const char *no_update_env, const char *config_value) {
    if (no_update_env) return 0;
    if (!config_value) return 1;
    static const char *const OFF[] = {"off", "false", "no", "0"};
    for (size_t i = 0; i < sizeof(OFF) / sizeof(OFF[0]); i++)
        if (strcasecmp(config_value, OFF[i]) == 0) return 0;
    return 1;
}

int auto_update_pending(const AutoUpdate *au) {
    return update_check_pending(&au->check);
}

/* The published release when it is newer than `installed`, else empty. */
static int channel_newer(const AutoUpdate *au, const char *installed,
                         char *published, size_t published_len) {
    published[0] = '\0';
    if (au->deps.fetch_published(au->deps.ctx, au->platform, published, published_len) != 0)
        return 0;
    return self_update_is_newer(published, installed);
}

static void reexec(AutoUpdate *au) {
    au->deps.reexec(au->deps.ctx);
    au->reexec_failed = 1;
}

AutoUpdateOutcome auto_update_start(AutoUpdate *au, const char *exe_dir,
                                    int enabled, int usable,
                                    const AutoUpdateDeps *deps) {
    memset(au, 0, sizeof(*au));
    au->deps = *deps;
    self_update_platform(au->platform, sizeof(au->platform));
    char installed[UPDATE_CHECK_VERSION_CAP] = {0};
    /* Without an installed VERSION every published release reads as
     * newer, so a dev build never updates. */
    if (enabled) self_update_installed(exe_dir, installed, sizeof(installed));
    update_check_init(&au->check, exe_dir, installed);
    if (!installed[0]) return AUTO_UPDATE_OFF;

    au->next_check_ms = deps->now_ms(deps->ctx) + AUTO_UPDATE_RECHECK_MS;
    char published[UPDATE_CHECK_VERSION_CAP];
    if (!channel_newer(au, installed, published, sizeof(published)))
        return AUTO_UPDATE_CURRENT;
    if (usable) {
        (void)deps->run_updater(deps->ctx, au->platform, published, 0);
        return AUTO_UPDATE_BACKGROUND;
    }
    if (deps->run_updater(deps->ctx, au->platform, published, 1) != 0 ||
        !auto_update_pending(au))
        return AUTO_UPDATE_FOREGROUND_FAILED;
    reexec(au);
    return AUTO_UPDATE_REEXEC_FAILED;
}

void auto_update_tick(AutoUpdate *au) {
    if (!au->next_check_ms || au->reexec_failed) return;
    if (auto_update_pending(au)) {
        reexec(au);
        return;
    }
    long now = au->deps.now_ms(au->deps.ctx);
    if (now < au->next_check_ms) return;
    au->next_check_ms = now + AUTO_UPDATE_RECHECK_MS;
    char published[UPDATE_CHECK_VERSION_CAP];
    if (channel_newer(au, au->check.startup_version, published, sizeof(published)))
        (void)au->deps.run_updater(au->deps.ctx, au->platform, published, 0);
}

/* ------------------------------------------------------ production deps */

/* Write update.sh beside the data and return its path in `out`. */
static int write_update_script(const AutoUpdateProcess *p, const char *platform,
                               char *out, size_t out_len) {
    size_t at = str_append(out, out_len, 0, p->data_dir);
    str_append(out, out_len, at, "/update.sh");
    char script[8192];
    int len = update_script_render_release(script, sizeof(script), p->product, p->data_dir,
                                           p->exe_dir, platform);
    int fd = len > 0 ? open(out, O_WRONLY | O_CREAT | O_TRUNC, 0700) : -1;
    if (fd < 0) return -1;
    ssize_t wrote = write(fd, script, (size_t)len);
    close(fd);
    return -(wrote != len);
}

/* posix_spawn, so no code runs in a child before exec. wait=0 backgrounds the script so no zombie is left. */
static int process_run_updater(void *ctx, const char *platform,
                               const char *published, int wait) {
    const AutoUpdateProcess *p = (const AutoUpdateProcess *)ctx;
    char script_path[600];
    if (write_update_script(p, platform, script_path, sizeof(script_path)) != 0) return -1;
    (void)fprintf(p->err, "%s: updating to %s\n", p->product, published);
    static const char *const CMD[] = {
        "/bin/sh \"$0\" </dev/null >/dev/null 2>&1 &",
        "exec /bin/sh \"$0\" </dev/null >/dev/null 2>&1",
    };
    char *const args[] = {"sh", "-c", (char *)CMD[wait != 0], script_path, NULL};
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);   /* pgroup 0: its own */
    pid_t pid = -1;
    int rc = posix_spawn(&pid, "/bin/sh", NULL, &attr, args, p->envp);
    posix_spawnattr_destroy(&attr);
    /* No child to wait on: waitpid(-1) would reap whichever child ends
     * first, the planner among them. */
    if (rc != 0) return rc;
    int status = 0;
    (void)waitpid(pid, &status, 0);
    return status;
}

static void process_reexec(void *ctx) {
    const AutoUpdateProcess *p = (const AutoUpdateProcess *)ctx;
    char path[UPDATE_CHECK_DIR_CAP + 64];
    size_t at = str_append(path, sizeof(path), 0, p->exe_dir);
    at = str_append(path, sizeof(path), at, "/");
    str_append(path, sizeof(path), at, p->product);
    (void)fprintf(p->err, "%s: restarting into the installed update\n", p->product);
    (void)fflush(p->err);
    execv(path, p->argv);
}

AutoUpdateDeps auto_update_process_deps(const AutoUpdateProcess *proc,
                                        AutoUpdateFetch fetch_published,
                                        AutoUpdateClock now_ms) {
    const AutoUpdateDeps d = {
        .fetch_published = fetch_published,
        .run_updater = process_run_updater,
        .reexec = process_reexec,
        .now_ms = now_ms,
        .ctx = (void *)proc,
    };
    return d;
}
