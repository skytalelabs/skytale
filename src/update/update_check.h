/* Mid-session update detection: the directory the running binary was
 * launched from and the VERSION string that directory held at startup.
 * The installer rewrites both the binary and its VERSION file in place,
 * so a VERSION that no longer matches the captured one means the process
 * is running code that is no longer on disk. */
#ifndef UPDATE_CHECK_H
#define UPDATE_CHECK_H

#define UPDATE_CHECK_DIR_CAP 512
#define UPDATE_CHECK_VERSION_CAP 64

typedef struct {
    char exe_dir[UPDATE_CHECK_DIR_CAP];
    char startup_version[UPDATE_CHECK_VERSION_CAP];
} UpdateCheck;

/* Both strings are truncated to fit. main() passes an empty version when
 * updates are disabled or the VERSION file was unreadable, which disables
 * the check. */
void update_check_init(UpdateCheck *u, const char *exe_dir,
                       const char *startup_version);

/* 1 when the on-disk VERSION differs from the startup one. Anything
 * unknown -- no exe_dir, no startup version, no readable VERSION file --
 * is 0, so an update notice is never invented out of a missing file. */
int update_check_pending(const UpdateCheck *u);

#endif
