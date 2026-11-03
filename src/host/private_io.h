/*
 * Owner-only creation under the client's data directory (data/ in the
 * product's home directory).
 *
 * That directory holds the FHE secret key, the install uuid and local
 * state, so it is created 0700 rather than with the umask's default.
 *
 * The chmod after the create is not redundant: creating leaves the mode
 * of a file or directory that ALREADY EXISTS alone, so one created
 * earlier with a looser mode keeps it without the chmod.
 *
 * No network symbols here.
 */
#ifndef SKYTALE_PRIVATE_IO_H
#define SKYTALE_PRIVATE_IO_H

#include <stdio.h>

#define SKYTALE_PRIVATE_FILE_MODE 0600
#define SKYTALE_PRIVATE_DIR_MODE  0700


/* Create the directory owner-only, or tighten it if it already exists. */
int mkdir_private(const char *path);

/* mkdir_private, creating any missing parent owner-only first; a parent
 * that already exists keeps its mode. A first run under a SKYTALE_HOME
 * that does not exist yet -- the CI action's fresh home, or the default
 * ~/.<product> before any installer ran -- needs the whole path. */
int mkdir_private_tree(const char *path);

#endif /* SKYTALE_PRIVATE_IO_H */
