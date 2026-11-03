/*
 * An exclusive lock on <data_dir>/.lock, held only while a process creates
 * or uploads state that every process on the same home shares: the
 * install uuid, the private key and the eval-key upload. Several CI jobs or
 * agents can run on one home; without it each mints its own key on a fresh
 * home, and each re-uploads after a server eviction, so all but the last
 * upload are left stale.
 *
 * flock is released by the kernel when the process exits, so a crash cannot
 * leave the home locked.
 */
#ifndef SKYTALE_HOME_LOCK_H
#define SKYTALE_HOME_LOCK_H

#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <unistd.h>

/* The held lock's descriptor, or -1 when the lock file cannot be opened,
 * in which case the caller runs unlocked as a lone process always did. */
static inline int home_lock_acquire(const char *data_dir) {
    char path[640];
    (void)snprintf(path, sizeof(path), "%s/.lock", data_dir);
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    (void)flock(fd, LOCK_EX);
    return fd;
}

static inline void home_lock_release(int fd) {
    if (fd >= 0) (void)close(fd);
}

#endif /* SKYTALE_HOME_LOCK_H */
