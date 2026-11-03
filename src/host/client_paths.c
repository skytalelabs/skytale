#include "client_paths.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

void client_resolve_skytale_home(const char *configured, const char *home,
                                 const char *product, char *out, size_t out_len) {
    if (configured && *configured)
        (void)snprintf(out, out_len, "%s", configured);
    else
        (void)snprintf(out, out_len, "%s/.%s", home ? home : "/tmp", product);
}

void client_path_strip_filename(char *path) {
    char *slash = strrchr(path, '/');
    if (slash) *slash = '\0';
}

void client_resolve_exe_dir(const char *skytale_home, char *out, size_t out_len) {
    (void)skytale_home;
#if defined(__APPLE__)
    uint32_t sz = (uint32_t)out_len;
    if (_NSGetExecutablePath(out, &sz) != 0) return;
#else
    ssize_t len = readlink("/proc/self/exe", out, out_len - 1);
    if (len <= 0) return;
    out[len] = '\0';
#endif
    client_path_strip_filename(out);
}
