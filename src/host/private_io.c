#include "private_io.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>


int mkdir_private(const char *path) {
    if (mkdir(path, SKYTALE_PRIVATE_DIR_MODE) == 0) return 0;
    return chmod(path, SKYTALE_PRIVATE_DIR_MODE);
}

int mkdir_private_tree(const char *path) {
    char dir[4096];
    if ((size_t)snprintf(dir, sizeof(dir), "%s", path) >= sizeof(dir)) return -1;
    for (char *p = dir + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        (void)mkdir(dir, SKYTALE_PRIVATE_DIR_MODE);   /* EEXIST keeps its mode */
        *p = '/';
    }
    return mkdir_private(dir);
}
