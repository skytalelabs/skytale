/*
 * The self-update script the client writes and forks.
 *
 * Rendered here rather than inline at its one call site so the release
 * base and the signing key are parameters: a caller may point them at a
 * file:// directory and its own key pair and run the download, signature
 * check, sha256 check, version check, smoke test and install with no
 * network.
 *
 * No network symbols here (the script shells out to curl); safe to
 * include anywhere.
 */
#ifndef SKYTALE_UPDATE_SCRIPT_H
#define SKYTALE_UPDATE_SCRIPT_H

#include <stdio.h>

#include "release_pubkey.h"
#include "self_update.h"
#include "update_spec_policy.h"


/* Fetch the tarball and refuse anything that does not match the published
 * sha256. The checksum file is fetched to a FILE so curl's exit status is
 * checked: in a pipe into awk the pipeline's status would be awk's, and a
 * 404 or a dropped connection would silently install an unverified
 * tarball. */
#define SKYTALE_UPDATE_FETCH \
    "curl -fsSL \"$URL\" -o \"$DL\"\n" \
    "curl -fsSL \"$URL.sha256\" -o \"$DL.sha256\" || { rm -f \"$DL\"; exit 1; }\n" \
    "[ -s \"$DL.sha256\" ] || { rm -f \"$DL\" \"$DL.sha256\"; exit 1; }\n" \
    "SHA=$(awk '{print $1}' \"$DL.sha256\")\n" \
    "[ -n \"$SHA\" ] || { rm -f \"$DL\" \"$DL.sha256\"; exit 1; }\n" \
    "ACTUAL=$(shasum -a 256 \"$DL\" 2>/dev/null | awk '{print $1}' || sha256sum \"$DL\" | awk '{print $1}')\n" \
    "[ -n \"$ACTUAL\" ] || { rm -f \"$DL\" \"$DL.sha256\"; exit 1; }\n" \
    "[ \"$ACTUAL\" = \"$SHA\" ] || { rm -f \"$DL\" \"$DL.sha256\"; exit 1; }\n" \
    "rm -f \"$DL.sha256\"\n"

/* Prove the tarball was signed by the key this binary was built with.
 *
 * The sha256 above is fetched from the same host as the tarball, so the
 * artifact and its "proof" share one point of trust: anyone who can
 * publish to the release host -- or who holds the TLS/DNS chain in front
 * of it -- can publish a trojaned tarball plus a digest that matches it,
 * and the smoke test below only greps the new binary's stdout for a
 * string any malicious binary can print. The signature is the
 * out-of-band half: the public key is compiled in (release_pubkey.h,
 * never fetched, written here from a quoted heredoc).
 *
 * Fail-closed on a machine with no openssl(1): an unverifiable release
 * is not an installable one, and the alternative is a trivial downgrade
 * (strip openssl from PATH, install anything). The %s is the PEM, which
 * ends in a newline so the heredoc terminator keeps its own line. */
#define SKYTALE_UPDATE_VERIFY \
    "command -v openssl >/dev/null 2>&1 || { log 'no openssl: cannot verify the release'; rm -f \"$DL\"; exit 1; }\n" \
    "cat > \"$DL.pub\" <<'SKYTALE_RELEASE_PUBKEY'\n" \
    "%s" \
    "SKYTALE_RELEASE_PUBKEY\n" \
    "curl -fsSL \"$URL.sig\" -o \"$DL.sig\" || { log 'no signature published'; rm -f \"$DL\" \"$DL.sig\" \"$DL.pub\"; exit 1; }\n" \
    "[ -s \"$DL.sig\" ] || { log 'empty signature'; rm -f \"$DL\" \"$DL.sig\" \"$DL.pub\"; exit 1; }\n" \
    "openssl dgst -sha256 -verify \"$DL.pub\" -signature \"$DL.sig\" \"$DL\" >/dev/null 2>&1 || { log 'signature does not match the release key'; rm -f \"$DL\" \"$DL.sig\" \"$DL.pub\"; exit 1; }\n" \
    "rm -f \"$DL.sig\" \"$DL.pub\"\n"

#ifdef __APPLE__
/* A downloaded binary carries no signature valid for this machine, and
 * Gatekeeper kills it on first exec. */
#define SKYTALE_UPDATE_CODESIGN \
    "codesign --force --sign - \"$TMP/$NAME\" 2>/dev/null\n"
#else
#define SKYTALE_UPDATE_CODESIGN ""
#endif

/* Unpack to a scratch directory. Nothing is EXECUTED here: the version
 * gate below decides over these bytes first; running them before that
 * decision would let a replayed older release -- genuine, signed, and
 * advertised beside .version=99.0.0 -- start up with the user's keys. */
#define SKYTALE_UPDATE_UNPACK \
    "rm -rf \"$TMP\" && mkdir -p \"$TMP\"\n" \
    "tar -xzf \"$DL\" -C \"$TMP\" && rm -f \"$DL\"\n" \
    SKYTALE_UPDATE_CODESIGN

/* The version decision has to be made over the SIGNED bytes.
 *
 * The .version file the client polls (self_update_url) is unsigned and
 * shares its host with the release, so anyone who can publish there -- or
 * who holds the DNS/TLS chain in front of it -- can advertise 99.0.0
 * beside a GENUINE older tarball and its real signature. Every check
 * above passes and the client walks backwards onto a release whose bugs
 * are already public. The gate therefore runs before the smoke test:
 * refusing a binary the script has already executed is no refusal.
 *
 * Same semantics as release_is_newer (release_version.h), which decided
 * to start the update in the first place: three numeric components, build
 * metadata ignored, an unparseable candidate never newer -- so a tarball
 * carrying no VERSION installs nothing either. An installed VERSION that
 * does not parse is treated as older, matching the C side, where a
 * build with a hand-written VERSION still accepts the channel.
 *
 * The fields split on [.] rather than on a bare dot: a single-character
 * separator is literal in gawk but an ERE in POSIX awk, where a dot would
 * split on every byte. */
#define SKYTALE_UPDATE_NEWER_FN \
    "release_newer() {\n" \
    "  awk -v c=\"$1\" -v i=\"$2\" '\n" \
    "    BEGIN {\n" \
    "      ok_c = split(c, a, \"[.]\") >= 3\n" \
    "      ok_i = split(i, b, \"[.]\") >= 3\n" \
    "      for (k = 1; k <= 3; k++) {\n" \
    "        if (a[k] !~ /^[0-9]+/) ok_c = 0\n" \
    "        if (b[k] !~ /^[0-9]+/) ok_i = 0\n" \
    "      }\n" \
    "      if (!ok_c) exit 1\n" \
    "      if (!ok_i) exit 0\n" \
    "      for (k = 1; k <= 3; k++)\n" \
    "        if (a[k] + 0 != b[k] + 0) exit !(a[k] + 0 > b[k] + 0)\n" \
    "      exit 1\n" \
    "    }'\n" \
    "}\n"

#define SKYTALE_UPDATE_VERSION_GATE \
    "NEW_VERSION=$(head -n 1 \"$TMP/VERSION\" 2>/dev/null || true)\n" \
    "OLD_VERSION=$(head -n 1 \"$BIN/VERSION\" 2>/dev/null || true)\n" \
    "release_newer \"$NEW_VERSION\" \"$OLD_VERSION\" || " \
    "{ log \"refusing ${NEW_VERSION:-none}: not newer than installed ${OLD_VERSION:-none}\"; rm -rf \"$TMP\"; exit 1; }\n"

/* Prove the accepted binary runs before anything in $BIN is touched.
 *
 * This is a full startup, so it is given a throwaway SKYTALE_HOME: it
 * reads no config, keys or cache from the user's home and writes none
 * there. SKYTALE_NO_UPDATE=1 keeps it from starting its own updater,
 * which -- running from $TMP with a VERSION beside it -- would
 * O_TRUNC-rewrite the update.sh this shell is still reading and then
 * rm -rf the scratch tree out from under it. Every other variable is the
 * updater's own environment, except as SKYTALE_UPDATE_SMOKE_KEY says.
 *
 * $SMOKE sits beside $TMP rather than inside it: $TMP holds the unpacked
 * release and the install phase removes it wholesale. */
/* SKYTALE_API_KEY is set empty and the run is --offline: it has no API
 * key and sends no request. */
#define SKYTALE_UPDATE_SMOKE_KEY "SKYTALE_API_KEY= "
#define SKYTALE_UPDATE_SMOKE_ARGS " --offline"

#define SKYTALE_UPDATE_SMOKE \
    "rm -rf \"$SMOKE\" && mkdir -p \"$SMOKE\"\n" \
    SKYTALE_UPDATE_SMOKE_KEY "SKYTALE_NO_UPDATE=1 SKYTALE_HOME=\"$SMOKE\" \"$TMP/$NAME\"" SKYTALE_UPDATE_SMOKE_ARGS " </dev/null 2>&1 | head -5 | grep -q 'MCP server ready' || " \
    "{ log 'the new binary did not start'; rm -rf \"$TMP\" \"$SMOKE\"; exit 1; }\n" \
    "rm -rf \"$SMOKE\"\n"

/* Install the closed objects BEFORE the binary. lib/ has to describe the
 * binary that is about to land, or the audit build script links stale
 * closed objects it cannot reproduce the running binary from.
 *
 * Nothing else from the tarball is installed. The shipped sources, deps/
 * and the audit build script are the bytes the user read, and auto-update
 * is on by default: an updater that replaced them would swap the audited
 * sources under whoever audited them, between sessions and unprompted. The
 * user refreshes them deliberately with fetch_release.sh, which checks the
 * source shipped inside the signed release against the tree on disk byte
 * for byte -- a check nobody can make if the updater already overwrote it.
 *
 * The binary swap itself must stay atomic: an mv-away/mv-in pair leaves a
 * window with NO binary at $BIN/<product>, and an updater that dies or
 * races another one in that window strands the install. cp keeps the old
 * binary in place; rename within $BIN (same filesystem) replaces it
 * atomically; $$ keeps concurrent updaters off each other's temp file.
 *
 * VERSION lands last, so it marks a fully installed tree: an update
 * interrupted part way leaves the old version string and the next launch
 * retries the whole thing. */
#define SKYTALE_UPDATE_INSTALL \
    "if [ -e \"$TMP/lib\" ]; then\n" \
    "  rm -rf \"$BIN/lib\"\n" \
    "  cp -Rp \"$TMP/lib\" \"$BIN/lib\"\n" \
    "fi\n" \
    "cp -p \"$BIN/$NAME\" \"$BIN/$NAME.prev\" 2>/dev/null; true\n" \
    "NEW=\"$BIN/.$NAME.new.$$\"\n" \
    "cp \"$TMP/$NAME\" \"$NEW\"\n" \
    "chmod 755 \"$NEW\"\n" \
    "mv -f \"$NEW\" \"$BIN/$NAME\"\n" \
    "mv \"$TMP/VERSION\" \"$BIN/VERSION\" 2>/dev/null; true\n" \
    "rm -rf \"$TMP\"\n"

/* Everything the script needs from its caller. */
typedef struct {
    const char *product;     /* client_product_name: the binary and the tarball stem */
    const char *data_dir;    /* holds update.sh, the download, update.log */
    const char *bin_dir;     /* the install being replaced */
    const char *url_base;    /* release channel root, or a file:// directory */
    const char *platform;    /* <os>-<arch>: the tail of the tarball name */
    const char *pubkey_pem;  /* the compiled-in release key, release_pubkey.h */
} UpdateScriptSpec;

/* Writes the script into out. Returns the byte count, or -1 if the spec is
 * one no script may be written for (update_spec_policy.h) or it did not
 * fit. */
static inline int update_script_render(char *out, size_t out_sz,
                                       const UpdateScriptSpec *spec) {
    if (!update_product_allowed(spec->product) ||
        !update_dir_allowed(spec->data_dir) ||
        !update_dir_allowed(spec->bin_dir))
        return -1;
    /* Every attempt leaves a line in update.log (start, installed, or the
     * failing exit code), so what the updater last did can be read there
     * rather than inferred from a version that did not move. */
    int n = snprintf(out, out_sz,
        "#!/bin/sh\n"
        "set -e\n"
        "DL='%s/update.tar.gz'\n"
        "TMP='%s/update_tmp'\n"
        "SMOKE='%s/update_smoke_home'\n"
        "NAME='%s'\n"
        "BIN='%s'\n"
        "URL='%s/%s-%s.tar.gz'\n"
        "LOG='%s/update.log'\n"
        "log() { echo \"$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ) $*\" >> \"$LOG\"; }\n"
        "trap 'rc=$?; [ $rc -eq 0 ] || log \"failed rc=$rc\"' EXIT\n"
        SKYTALE_UPDATE_NEWER_FN
        "log \"start $URL\"\n"
        SKYTALE_UPDATE_FETCH
        SKYTALE_UPDATE_VERIFY
        SKYTALE_UPDATE_UNPACK
        SKYTALE_UPDATE_VERSION_GATE
        SKYTALE_UPDATE_SMOKE
        SKYTALE_UPDATE_INSTALL
        "log \"installed $(cat \"$BIN/VERSION\" 2>/dev/null || echo unknown)\"\n"
        "rm -f '%s/update.sh'\n",
        spec->data_dir, spec->data_dir, spec->data_dir, spec->product, spec->bin_dir,
        spec->url_base, spec->product, spec->platform, spec->data_dir, spec->pubkey_pem,
        spec->data_dir);
    if ((size_t)n >= out_sz) return -1;   /* a negative n wraps above out_sz */
    return n;
}

/* The production spec: the release channel and the verifying key are both
 * compiled in, so only the paths vary. A caller may build an
 * UpdateScriptSpec itself to point at a file:// release and its own key. */
static inline int update_script_render_release(char *out, size_t out_sz,
                                               const char *product,
                                               const char *data_dir,
                                               const char *bin_dir,
                                               const char *platform) {
    const UpdateScriptSpec spec = {
        .product = product,
        .data_dir = data_dir,
        .bin_dir = bin_dir,
        .url_base = SKYTALE_RELEASE_URL_BASE,
        .platform = platform,
        .pubkey_pem = SKYTALE_RELEASE_PUBKEY_PEM,
    };
    return update_script_render(out, out_sz, &spec);
}

#endif /* SKYTALE_UPDATE_SCRIPT_H */
