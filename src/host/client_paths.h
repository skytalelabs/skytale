/*
 * The two paths the client resolves before anything else runs: the home
 * its config, keys and cache live under, and the directory its own binary
 * sits in (so the files shipped beside it, such as VERSION, are found).
 *
 * Everything here is pure: it reads no global and no environment, takes
 * its inputs as parameters, and writes into a caller buffer.
 */
#ifndef SKYTALE_CLIENT_PATHS_H
#define SKYTALE_CLIENT_PATHS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Config, keys, and cache live under SKYTALE_HOME when set (a custom
 * install dir), else ~/.<product>, where <product> is the executable's
 * name. Setting SKYTALE_HOME moves only those files, without changing
 * HOME (which would also relocate every other HOME-relative path, the
 * MCP client's own config among them). */
void client_resolve_skytale_home(const char *configured, const char *home,
                                 const char *product, char *out, size_t out_len);

/* Where the binary lives, so the files shipped beside it (VERSION)
 * can be found. `out` must already be zeroed: on the two native
 * platforms a failed lookup leaves it empty rather than filling it. */
void client_resolve_exe_dir(const char *skytale_home, char *out, size_t out_len);

/* `path` cut back to its directory part, in place. A path with no slash
 * is already a bare filename -- macOS hands back whatever argv[0] was, so
 * that case is real there -- and names the current directory, leaving
 * nothing to strip. */
void client_path_strip_filename(char *path);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_CLIENT_PATHS_H */
