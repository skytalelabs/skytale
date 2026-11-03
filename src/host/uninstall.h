/*
 * `--uninstall`: drop this product's MCP entry from every host config the
 * installer writes, then delete the install directory.
 *
 * WHY IT LIVES IN THE BINARY. The uninstaller used to be a script fetched
 * from the website that computed the install directory as $HOME/.<product>.
 * SKYTALE_HOME moves that directory, so a custom install reported "nothing
 * to uninstall" and stayed in place, MCP entries included. The running
 * binary already resolved its own home (client_resolve_skytale_home), so
 * here the directory is an INPUT rather than a guess.
 *
 * SHAPE. The two config edits are pure text transforms on a buffer the
 * caller owns (no file, no allocation), so the awkward cases -- an entry
 * with siblings, the only entry, a TOML table in the middle of a file --
 * are unit-testable without a home directory. Everything an uninstall
 * reads from the process (the product name, the install directory, $HOME,
 * $XDG_CONFIG_HOME) arrives on UninstallTarget; this module reads no
 * environment and holds no state.
 *
 * No network symbols here.
 */
#ifndef SKYTALE_UNINSTALL_H
#define SKYTALE_UNINSTALL_H

#include <stddef.h>
#include <stdio.h>

#include "client_process_env.h"

/* What one uninstall acts on. Every member is handed in by the caller. */
typedef struct {
    const char *product;       /* the MCP server name the installer wrote */
    const char *skytale_home;  /* the install directory to delete */
    const char *home;          /* $HOME: the host configs hang off it */
    const char *config_home;   /* $XDG_CONFIG_HOME; NULL or empty -> $HOME/.config */
} UninstallTarget;

/* How one config file states its servers, hence which editor it takes. */
typedef enum {
    UNINSTALL_CONFIG_JSON = 0,  /* Claude Code, Cursor, Claude Desktop */
    UNINSTALL_CONFIG_TOML,      /* Codex CLI */
} UninstallConfigKind;

#define UNINSTALL_PATH_MAX 600

/* A host config is a few kilobytes of server entries. A file past this is
 * not one, and is left exactly as it was found. */
#define UNINSTALL_FILE_MAX (4ul * 1024ul * 1024ul)

/* How many config files an uninstall may touch: four JSON hosts (Claude
 * Code, Cursor, and Claude Desktop's macOS and XDG locations) plus Codex. */
#define UNINSTALL_CONFIG_MAX 5

typedef struct {
    char path[UNINSTALL_PATH_MAX];
    UninstallConfigKind kind;
} UninstallConfig;

/* Every config file install.sh writes, in the order they are edited. Returns
 * how many were written, never more than `cap`. */
size_t uninstall_config_paths(const UninstallTarget *t, UninstallConfig *out,
                              size_t cap);

/* Remove the member `name` from the "mcpServers" object of the JSON document
 * in `text`, in place. The rest of the document -- the user's other servers,
 * every unrelated key, the formatting around it -- is byte-identical, which
 * a re-serialising editor could not promise. Returns the new length; `len`
 * unchanged, with *changed 0, when the document names no such server (a
 * malformed document reads as naming none). */
size_t uninstall_json_drop_server(char *text, size_t len, const char *name,
                                  int *changed);

/* The same for Codex's TOML: drop the `[mcp_servers.<name>]` table and its
 * key lines, up to the next table header, leaving the rest of the file
 * (other servers, user settings, comments) as it was. */
size_t uninstall_toml_drop_table(char *text, size_t len, const char *name,
                                 int *changed);

/* One config file: read it, drop this product's entry, write it back only
 * when that changed something. Returns 1 when the file was rewritten, 0 when
 * there was nothing to do (absent, unreadable, or no entry), -1 when the
 * rewrite failed. */
int uninstall_edit_config(const UninstallConfig *c, const char *product);

/* `rm -rf path`, depth first, following no symlink. Returns 0 when the path
 * is gone. */
int uninstall_remove_tree(const char *path);

/* The two filesystem actions a run takes, injected rather than called
 * directly: what a run REPORTS when one of them fails is then driven by a
 * stub, instead of by a filesystem a test would have to make refuse the
 * write (and cannot, as root). */
typedef struct {
    int (*edit_config)(const UninstallConfig *c, const char *product);
    int (*remove_tree)(const char *path);
} UninstallOps;

/* The pair above, bound to this module's own two. */
extern const UninstallOps UNINSTALL_REAL_OPS;

/* The whole mode: every config file, then the install directory, with one
 * line per thing removed on `out`. Returns the process exit status. */
int uninstall_run(const UninstallTarget *t, const UninstallOps *ops, FILE *out);

/* uninstall_run over the strings a composition root already holds: the
 * product, the home IT resolved, and the process environment it read. Call
 * it before any config, key or index work: `skytale_home` is the directory
 * that gets removed, which is how a SKYTALE_HOME install uninstalls itself
 * rather than $HOME/.<product>. */
int uninstall_from_env(const char *product, const char *skytale_home,
                       const ClientProcessEnv *env, FILE *out);

#endif /* SKYTALE_UNINSTALL_H */
