#include "update_check.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static const char VERSION_SUFFIX[] = "/VERSION";

static void copy_truncated(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void update_check_init(UpdateCheck *u, const char *exe_dir,
                       const char *startup_version) {
    copy_truncated(u->exe_dir, sizeof(u->exe_dir), exe_dir);
    copy_truncated(u->startup_version, sizeof(u->startup_version), startup_version);
}

/* First line of <exe_dir>/VERSION, newline stripped; empty when the file
 * is missing or unreadable. open/read rather than stdio, so every call's
 * return value is checked. */
static void read_disk_version(const UpdateCheck *u,
                              char out[UPDATE_CHECK_VERSION_CAP]) {
    out[0] = '\0';
    char path[UPDATE_CHECK_DIR_CAP + sizeof(VERSION_SUFFIX)];
    size_t dir_len = strlen(u->exe_dir);
    memcpy(path, u->exe_dir, dir_len);
    memcpy(path + dir_len, VERSION_SUFFIX, sizeof(VERSION_SUFFIX));

    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    ssize_t got = read(fd, out, UPDATE_CHECK_VERSION_CAP - 1);
    close(fd);
    if (got <= 0) return;
    out[got] = '\0';
    char *nl = strchr(out, '\n');
    if (nl) *nl = '\0';
}

int update_check_pending(const UpdateCheck *u) {
    if (!u->exe_dir[0] || !u->startup_version[0]) return 0;
    char ver[UPDATE_CHECK_VERSION_CAP];
    read_disk_version(u, ver);
    return ver[0] && strcmp(ver, u->startup_version) != 0;
}
