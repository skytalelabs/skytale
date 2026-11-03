/*
 * The startup half of the update story: what release is installed, where
 * to ask what this build's release channel publishes, and whether what it
 * publishes is newer.
 *
 * Deciding only. The GET is the caller's, and so are the process calls
 * the answer leads to (fork, /dev/null, exec), so nothing here needs a
 * transport or a server and a caller may drive every step itself.
 *
 * update_check.h is the other half: it compares the same installed
 * VERSION against the file on disk mid-session, after the updater the
 * caller detached has replaced it.
 */
#ifndef SKYTALE_SELF_UPDATE_H
#define SKYTALE_SELF_UPDATE_H

#include <stddef.h>

#define SKYTALE_RELEASE_URL_BASE "https://skytalelabs.com/releases"

/* <os>-<arch> for this build: the release channel's name, which is both
 * the tail of the .version filename and the updater's platform argument. */
void self_update_platform(char *out, size_t out_len);

/* The VERSION file <exe_dir> was installed with, empty when there is
 * none (a dev build, or an install predating the file). */
void self_update_installed(const char *exe_dir, char *out, size_t out_len);

/* Where `product`'s channel publishes its current release for `platform`. */
void self_update_url(const char *product, const char *platform, char *out, size_t out_len);

/* The release string in a published .version body, trailing whitespace
 * stripped: the file ends in a newline, and a release compared with one
 * on it parses as no release at all. */
void self_update_release_from_body(const char *body, size_t len,
                                   char *out, size_t out_len);

/* 1 when `published` is a release later than `installed`. An unparseable
 * published string is never newer, which is what stops a truncated or
 * rolled-back .version pointer from walking an install backwards. */
int self_update_is_newer(const char *published, const char *installed);

#endif /* SKYTALE_SELF_UPDATE_H */
