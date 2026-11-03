/* See client_config.h. No stdio: every fopen/fgets/fclose
 * result would need checking, so the file is read with the unbuffered
 * calls instead. */
#include "client_config.h"

#include "str_append.h"
#include "xalloc.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

/* A config file is a handful of short lines, so it is read whole and the
 * parse is a string walk. Anything longer than this is not one. */
#define CONFIG_TEXT_CAP 4096

/* `line` past "<key>=" when it carries that key, else NULL. The key
 * length comes from the literal, so no caller can pass a prefix length
 * that disagrees with the string beside it. */
static const char *value_for(const char *line, const char *key) {
    size_t n = strlen(key);
    return strncmp(line, key, n) == 0 ? line + n : NULL;
}

/* Copies the value when `line` carries this key, and says whether it
 * did, so the caller reads as one key per line. */
static int take(const char *line, const char *key, const char **dest) {
    const char *value = value_for(line, key);
    if (!value) return 0;
    *dest = xstrdup(value);
    return 1;
}

static void apply_line(const char *line, ClientConfig *out) {
    if (take(line, "api_key=", &out->api_key)) return;
    if (take(line, "uuid=", &out->uuid)) return;
    (void)take(line, "auto_update=", &out->auto_update);
}

/* The file's bytes, NUL-terminated. 0 when there is nothing to read,
 * which covers both an absent file and an empty one. */
static size_t read_whole(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t got = read(fd, out, cap - 1);
    close(fd);
    if (got <= 0) return 0;
    out[got] = '\0';
    return (size_t)got;
}

void client_config_load(const char *skytale_home, ClientConfig *out) {
    memset(out, 0, sizeof(*out));
    char path[600];
    size_t at = str_append(path, sizeof(path), 0, skytale_home);
    str_append(path, sizeof(path), at, "/config");

    char text[CONFIG_TEXT_CAP];
    if (read_whole(path, text, sizeof(text)) == 0) return;
    char *line = text;
    while (*line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        apply_line(line, out);
        if (!nl) return;
        line = nl + 1;
    }
}

const char *client_config_api_key(const ClientConfig *cfg, const char *env_key) {
    if (env_key && env_key[0]) return env_key;
    return cfg->api_key ? cfg->api_key : "";
}
