#!/usr/bin/env bash
#
# Build the Skytale Vulnerability Scanner's host from source.
#
# The scanner is two programs. The HOST holds your keys, reads your files and
# is the only thing that touches the network. The PLANNER is the scanner's
# dataset-specific logic: it runs inside a sandbox that gives it no network,
# no files, no new processes and no environment, only a pipe to the host.
# This script compiles the host, every line of it, and then proves the
# sandbox holds.
#
# What you're compiling (everything in src/, read it first):
#   src/crypto/      -- OpenFHE key generation, Encrypt and Decrypt, the
#                       ciphertext serializer and the at-rest key sealing
#   src/egress/      -- http_egress.c: EVERY network transfer in the host,
#                       its header allowlist, its pins and the rule that only
#                       the local encryptor's own output may be sent;
#                       verify_egress.c is the self-test run below
#   src/update/      -- the updater, the one path that reaches the network
#                       outside the egress (curl via /bin/sh): its release
#                       URL, its signature check, the directories it may
#                       write
#   src/host/        -- the MCP server on stdin/stdout, the command line, the
#                       config and identity files, the warmup fetch, the
#                       request loop that carries your ciphertext, and the
#                       host's side of the planner link
#   src/planner_ipc/ -- the pipe format between host and planner, the sandbox
#                       that confines the planner, the cap on its searches, and
#                       verify_sandbox.c + sandbox_probe.c, the sandbox
#                       self-test run below
#   src/common/      -- the version and product constants, the shape of one
#                       encrypted search, a checked allocator, a bounded
#                       string append and whether this build carries the
#                       query traces at all
#   src/macos/       -- macOS only: the OpenSSL calls the host makes, over the
#                       CommonCrypto in libSystem, so this build needs no
#                       Homebrew OpenSSL, and the published FIPS and RFC
#                       vectors that hold it to the standard
#
# What you're NOT compiling (shipped as a stripped binary):
#   lib/skytale-planner -- the scanner's dataset-specific logic.
#                      Closed, but confined: it is started by the sandbox you
#                      compiled, so it cannot read your keys or files or reach
#                      the network, whatever it contains. This script runs a
#                      stand-in that attempts every escape and requires each
#                      refused. The pipe carries none of your keys.
#
# The shipped host IS this script's output on both platforms, linked from the
# release's own sources and dependencies: on Linux inside the toolchain image
# builder.Dockerfile describes, on macOS with the clang and SDK pinned in
# MACOS_TOOLCHAIN beside this script. So the digest check at the end compares
# like with like, and a DIGEST MATCH means the host you run is the source you
# just compiled. On macOS the two binaries are compared with their code
# signatures removed: the ad-hoc signature is Apple's codesign output, not
# something a link produces, so it is not part of what you compiled.
#
# Prerequisites: podman (to build the pinned toolchain image), or a C/C++
#   compiler on this host instead; --build-openfhe also needs curl, cmake
#   and make.
# Usage: cd ~/.skytale/bin && bash build_auditable.sh [--build-openfhe]
#   --build-openfhe  rebuild OpenFHE from its pinned upstream source and
#                    use those archives and headers instead of the shipped ones
# Env:   SKYTALE_AUDIT_NO_CONTAINER=1  compile on this host, not in the image
#        SKYTALE_AUDIT_REQUIRE_MATCH=1 exit non-zero on DIGEST DIFFER

set -euo pipefail

BUILD_OPENFHE=""
for arg in "$@"; do
    case "$arg" in
        --build-openfhe) BUILD_OPENFHE=1 ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $arg (the only option is --build-openfhe)" >&2; exit 2 ;;
    esac
done

DIR="$(cd "$(dirname "$0")" && pwd)"
SELF="$(basename "$0")"
DEPS="$DIR/deps"
PRODUCT="skytale"
[ -f "$DIR/$PRODUCT.sha256" ] || { echo "no $PRODUCT.sha256 beside this script: not a release directory" >&2; exit 1; }
AUDITABLE="$DIR/${PRODUCT}_auditable"

# --- Step 0: re-exec in the pinned toolchain image ---
# A digest comparison is only meaningful against the compiler that produced
# the shipped bytes. builder.Dockerfile (beside this script) describes that
# toolchain and BASE_IMAGE names the digest-pinned base it is built on, both
# shipped with the release, so the image you build here is the image the
# release was linked in. Building on whatever compiler this host carries
# instead is an honest DIFFER, not a failed audit.
if [ "$(uname -s)" = "Linux" ] && [ -z "${SKYTALE_AUDIT_NO_CONTAINER:-}" ] \
   && [ ! -f /run/.containerenv ] && [ ! -f /.dockerenv ]; then
    if command -v podman &>/dev/null && [ -f "$DIR/builder.Dockerfile" ] && [ -f "$DIR/BASE_IMAGE" ]; then
        echo "--- Building the pinned toolchain image (first run ~10 min, cached after) ---"
        podman build -f "$DIR/builder.Dockerfile" \
            --build-arg BASE_IMAGE="$(cat "$DIR/BASE_IMAGE")" \
            -t skytale-vulnerability-scanner-builder "$DIR"
        exec podman run --rm -v "$DIR:$DIR" -w "$DIR" \
            -e SKYTALE_AUDIT_REQUIRE_MATCH="${SKYTALE_AUDIT_REQUIRE_MATCH:-}" \
            skytale-vulnerability-scanner-builder bash "$DIR/$SELF" "$@"
    fi
    echo "note: no podman, or no builder.Dockerfile/BASE_IMAGE beside this script;"
    echo "      compiling with this host's toolchain, so DIGEST DIFFER is expected."
fi

echo "=== $PRODUCT auditable build ==="
echo ""
echo "This compiles the whole host: everything that touches your keys, your"
echo "files or the network. Read the source files in $DIR/src/ before building."
echo ""

# --- Is a DIGEST DIFFER at the end an honest result? ---
# Only a run that structurally cannot reproduce the shipped bytes tolerates
# one, and each such run records its reason here. The reason is printed with
# the mismatch, and it is also what keeps SKYTALE_AUDIT_REQUIRE_MATCH=1 from
# failing a user whose machine was never able to match.
DIFFER_OK=""

# macOS: clang and ld64 stamp their own version and the SDK into the Mach-O
# load commands, so the same sources on another Xcode link to other bytes.
# MACOS_TOOLCHAIN ships beside this script with the pair the release used;
# this reports what it found against that pin, because a user who cannot
# match it should be told which toolchain to install rather than left with an
# unexplained DIFFER.
macos_toolchain() {
    # || true: pipefail, and a Mac with no command line tools has a cc that
    # only errors -- the missing-compiler message belongs to the check below.
    # The version is on cc's first line, so sed takes it from there rather
    # than through a head that would close the pipe under it.
    found_clang="$(cc --version 2>/dev/null | sed -n '1s/.*(\(clang-[0-9.]*\)).*/\1/p' || true)"
    found_sdk="$(xcrun --sdk macosx --show-sdk-version 2>/dev/null || true)"
    echo "macOS toolchain found:   clang ${found_clang:-unknown}, SDK ${found_sdk:-unknown}, deployment target $MACOSX_DEPLOYMENT_TARGET"
    if [ ! -f "$DIR/MACOS_TOOLCHAIN" ]; then
        echo "  no MACOS_TOOLCHAIN beside this script: nothing to compare against,"
        echo "  so expect DIGEST DIFFER."
        DIFFER_OK="the release shipped no macOS toolchain pin"
        return
    fi
    pin_clang="$(sed -n 's/^CLANG=//p' "$DIR/MACOS_TOOLCHAIN")"
    pin_sdk="$(sed -n 's/^SDK=//p' "$DIR/MACOS_TOOLCHAIN")"
    echo "macOS toolchain pinned:  clang $pin_clang, SDK $pin_sdk"
    if [ "$found_clang" = "$pin_clang" ] && [ "$found_sdk" = "$pin_sdk" ]; then
        echo "  the release's own toolchain: this build can reproduce its bytes."
        return
    fi
    echo "  NOT the release's toolchain: install the pinned Xcode (or its command"
    echo "  line tools) to reproduce the shipped bytes; this run ends in DIGEST DIFFER."
    DIFFER_OK="this Mac has clang ${found_clang:-unknown} / SDK ${found_sdk:-unknown}, the release pinned clang $pin_clang / SDK $pin_sdk"
}

if [ "$(uname -s)" = "Darwin" ]; then
    # The deployment target lands in LC_BUILD_VERSION, so it must not be
    # whatever macOS this machine runs: the constant here is the one
    # definition the release and your run both link against. ZERO_AR_DATE
    # keeps --build-openfhe's archives timestamp-free, the way
    # SOURCE_DATE_EPOCH below keeps it out of the objects.
    export MACOSX_DEPLOYMENT_TARGET=13.0
    export ZERO_AR_DATE=1
    macos_toolchain
    echo ""
fi

# --- Step 1: Get OpenFHE ---
# The release ships OpenFHE prebuilt: its static archives in deps/lib and
# its headers in deps/include, beside libcurl's (Linux). deps/lib/SHA256SUMS
# publishes the hash of each of those archives and the default path checks
# them, so the one input this build does not compile is still pinned.
# --build-openfhe compiles OpenFHE instead, from the same source the release
# was built from: the archives deps.lock pins by sha256, fetched
# through the fetch_dep.sh beside this script, with one line changed --
# HYBRID key switching uses 30-bit auxiliary primes rather than the library
# default (the parameter table in SECURITY.md). Its archives and headers
# then replace the shipped ones; nothing else under deps/ is touched, so
# libcurl stays the shipped one.
#
# The pins, the fetch, the patch and the cmake flags live in deps_recipe.sh,
# which every build of this dependency runs -- this one, and the one that
# produced the archives shipped beside it: a second copy is how a rebuild
# quietly becomes a different OpenFHE than the one the binary links.
. "$DIR/deps_recipe.sh"

# The digest the macOS comparison uses: the binary's bytes with its code
# signature removed. The ad-hoc signature is Apple's codesign output rather
# than the linker's, so it is not part of what you compiled -- and it is
# stripped from a COPY, because arm64 refuses to exec an unsigned binary and
# both the host you built and the one you run have to stay runnable.
unsigned_digest() {
    unsigned_tmp="$(mktemp -d)"
    cp "$1" "$unsigned_tmp/host"
    codesign --remove-signature "$unsigned_tmp/host" 2>/dev/null || true
    deps_sha256_of "$unsigned_tmp/host"
    rm -rf "$unsigned_tmp"
}

openfhe_provide "$DEPS" "$BUILD_OPENFHE"

if ! command -v cc &>/dev/null; then
    echo "Error: C compiler not found." >&2
    if [ "$(uname -s)" = "Darwin" ]; then
        echo "  Install the Xcode Command Line Tools: xcode-select --install" >&2
    else
        echo "  Install your distribution's C/C++ toolchain (e.g. build-essential)." >&2
    fi
    exit 1
fi

# --- Step 2: Compile the host ---
CXX="${CXX:-c++}"
CC="${CC:-cc}"
SRC="$DIR/src"
OBJ="$DIR/.objects"
rm -rf "$OBJ"
mkdir -p "$OBJ"

# One folder per module; the sources include each other by file name.
INCLUDES="-I$SRC/host -I$SRC/planner_ipc -I$SRC/crypto -I$SRC/egress -I$SRC/update -I$SRC/common -I$DEPS/include"

# Crypto: the system OpenSSL on Linux, the shipped shim on macOS. macOS has
# no OpenSSL of its own, and the shim spares you installing Homebrew's
# openssl@3 just to run this build.
SSL_LDFLAGS=""
SHIM_OBJ=""
if [ "$(uname -s)" = "Darwin" ]; then
    INCLUDES="-I$SRC/macos/include $INCLUDES"
    # The shim verifies RSA signatures through the Security framework.
    SSL_LIBS="-framework Security -framework CoreFoundation"
    SHIM_OBJ="$OBJ/openssl_shim.o"
else
    SSL_LIBS="-lssl -lcrypto"
fi

# libcurl: the static archive the release linked, shipped under deps/. System
# curl otherwise.
if [ -f "$DEPS/lib/libcurl.a" ]; then
    CURL_LIB="$DEPS/lib/libcurl.a"
else
    CURL_LIB="-lcurl"
fi

# Two things make the same inputs produce different bytes: the directory the
# release was unpacked into, which reaches the objects through __FILE__ and
# the debug paths, and the clock, through __DATE__ and __TIME__.
# -ffile-prefix-map rewrites the first to a fixed stand-in and
# SOURCE_DATE_EPOCH pins the second.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
REPRO="-ffile-prefix-map=$DIR=/skytale"

# The host reports the release it was built from, and its updater compares
# the VERSION file beside it to that string: so the string is that file.
VERSION_STRING="$(tr -d '[:space:]' < "$DIR/VERSION")"

# The self-tests and the sandbox probe are programs of their own, not parts
# of the host; everything else under these folders is the host.
NOT_THE_HOST="verify_egress.c verify_sandbox.c sandbox_probe.c"
is_the_host() {
    for skip in $NOT_THE_HOST; do [ "$1" = "$skip" ] && return 1; done
    return 0
}

echo "--- Compiling the host from src/ (read what you compile) ---"
# SKYTALE_PRODUCT names the scanner to the code that decides by it: the
# updater and the releases allowlist accept only the scanner's own release.
# SKYTALE_RELEASE_BUILD is what the shipped host is compiled with: it
# compiles the query traces out (src/common/trace_build.h), so the digest
# check at the end compares like with like.
# The ONE definition of the scanner's hardening: the release's own build reads
# these two lines by name. _FORTIFY_SOURCE needs -O1+ (all compiles here are
# -O2); the link half is ELF-only, macOS is PIE already.
SVS_HARDEN_CFLAGS="-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE"
SVS_HARDEN_LDFLAGS_LINUX="-pie -Wl,-z,relro,-z,now"
CFLAGS="-O2 -std=gnu11 -ffunction-sections -fdata-sections $SVS_HARDEN_CFLAGS -DSKYTALE_PRODUCT=CLIENT_PRODUCT_SVS -DSKYTALE_RELEASE_BUILD"
CXXFLAGS="-O2 -std=c++17 $SVS_HARDEN_CFLAGS"
# C collation, so the compile (and link) order is the same on every machine.
export LC_ALL=C
objects=()
for c in "$SRC"/host/*.c "$SRC"/planner_ipc/*.c "$SRC"/egress/*.c "$SRC"/update/*.c; do
    name="$(basename "$c")"
    is_the_host "$name" || continue
    extra=()
    [ "$name" = "svs_host_net.c" ] && extra=("-DSKYTALE_VERSION=\"$VERSION_STRING\"")
    # shellcheck disable=SC2086  # $INCLUDES and $CFLAGS intentionally word-split
    $CC $CFLAGS $REPRO $INCLUDES ${extra[@]+"${extra[@]}"} -c "$c" -o "$OBJ/${name%.c}.o"
    objects+=("$OBJ/${name%.c}.o")
    echo "  Compiled: ${c#"$SRC"/}"
done
for cpp in "$SRC"/crypto/*.cpp; do
    name="$(basename "$cpp")"
    # shellcheck disable=SC2086
    $CXX $CXXFLAGS $REPRO $INCLUDES -c "$cpp" -o "$OBJ/${name%.cpp}.o"
    objects+=("$OBJ/${name%.cpp}.o")
    echo "  Compiled: ${cpp#"$SRC"/}"
done
if [ -n "$SHIM_OBJ" ]; then
    # shellcheck disable=SC2086
    $CC -O2 -std=c11 $SVS_HARDEN_CFLAGS $REPRO $INCLUDES -c "$SRC/macos/openssl_shim.c" -o "$SHIM_OBJ"
    echo "  Compiled: macos/openssl_shim.c (crypto over CommonCrypto)"
fi

# Run the egress self-test from the objects just built. This is the step that
# lets you check the egress yourself: it proves the egress REFUSES every
# exfiltration route -- an unsealed body, a
# body altered after sealing, a PUBLIC body that is not the key upload,
# query text in the URL or a header value, a header off the allowlist.
echo ""
echo "--- Self-test: proving the egress refuses what it should ---"
# shellcheck disable=SC2086
$CC $CFLAGS $INCLUDES -o "$OBJ/verify_egress" "$SRC/egress/verify_egress.c" \
    "$OBJ/http_egress.o" "$OBJ/egress_header_policy.o" "$OBJ/egress_pins.o" \
    "$OBJ/ciphertext_seal.o" $SHIM_OBJ \
    $SSL_LDFLAGS "$CURL_LIB" $SSL_LIBS
"$OBJ/verify_egress" || { echo "SELF-TEST FAILED -- do not trust this build" >&2; exit 1; }

# A passing self-test only means something if it can FAIL. Prove it has
# teeth: sabotage a copy of the gate each way, rebuild, and require the
# self-test to reject each sabotage. If a mutation slips through, the
# test is theatre and the build stops.
echo ""
echo "--- Mutation check: the self-test must catch a broken gate ---"
MUT="$OBJ/mut"
mkdir -p "$MUT"
# The gate is three sources in src/egress/; a mutation names the one it
# sabotages and the other two link as the objects built above.
GATE_SOURCES="http_egress egress_header_policy egress_pins"
mutation_caught() {
    name="$1"; file="$2"; sed_expr="$3"
    sed "$sed_expr" "$SRC/egress/$file" > "$MUT/$file"
    # Each expression pins a literal line of its file. When that line is
    # reworded the sed quietly matches nothing, the unmutated gate passes
    # its own self-test, and the failure reads as a surviving mutation --
    # naming the wrong cause. Refuse the no-op by name.
    if cmp -s "$MUT/$file" "$SRC/egress/$file"; then
        echo "MUTATION IS A NO-OP ($name) -- its expression no longer matches $file. Do not trust this build." >&2
        exit 1
    fi
    gate_objs=""
    for g in $GATE_SOURCES; do
        [ "$g.c" = "$file" ] || gate_objs="$gate_objs $OBJ/$g.o"
    done
    # shellcheck disable=SC2086
    if $CC $CFLAGS $INCLUDES -o "$MUT/ve" "$SRC/egress/verify_egress.c" \
        "$MUT/$file" $gate_objs "$OBJ/ciphertext_seal.o" $SHIM_OBJ \
        $SSL_LDFLAGS "$CURL_LIB" $SSL_LIBS 2>/dev/null \
        && "$MUT/ve" >/dev/null 2>&1; then
        echo "MUTATION SURVIVED ($name) -- the self-test does not actually check this. Do not trust this build." >&2
        exit 1
    fi
    echo "  caught: $name"
}
# Neuter each admission rule in turn.
mutation_caught "seal check bypassed" http_egress.c \
    's/if (!seal_matches(req->body, req->body_len))/if (0 \&\& !seal_matches(req->body, req->body_len))/'
mutation_caught "URL check bypassed" http_egress.c \
    's/^static int url_ok(const EgressPolicy \*p, const char \*url) {/static int url_ok(const EgressPolicy *p, const char *url) { (void)p; (void)url; return 1;/'
mutation_caught "header value unchecked" egress_header_policy.c \
    's/if (!value_ok(pins, hr->rule, v)) return header_value_refusal(hr->rule);/(void)hr; (void)v;/'
mutation_caught "endpoint binding removed" egress_header_policy.c \
    's/strstr(HEADER_RULES\[i\]\.endpoints, path_tok))/1)/'
mutation_caught "Range value rule opened" egress_header_policy.c \
    's/^static int range_ok(const EgressPins \*pins, const char \*v) {/static int range_ok(const EgressPins *pins, const char *v) { (void)pins; (void)v; return 1;/'
mutation_caught "policy re-pin allowed" egress_pins.c \
    's/if (p->pinned) return;/(void)0;/'
mutation_caught "index re-pin allowed" egress_pins.c \
    's/if (p->index_pinned) return;/(void)0;/'
# Skip the gate on each send path in turn.
mutation_caught "egress_perform ungated" http_egress.c \
    '/^CURLcode egress_perform(/,/^}/s/if (egress_enforce(req) != 0) return CURLE_SEND_ERROR;//'
mutation_caught "egress_conn_perform ungated" http_egress.c \
    '/^CURLcode egress_conn_perform(/,/^}/s/if (egress_enforce(req) != 0) return CURLE_SEND_ERROR;//'
mutation_caught "egress_multi_add ungated" http_egress.c \
    's/if (egress_enforce(req) != 0) return -1;//'
rm -rf "$MUT"

# The crypto the shim stands in for is not a detail you can take on faith:
# the secret-key file (AES-256-GCM, PBKDF2), the ciphertext seal and the
# device fingerprint (HMAC-SHA256) and the warmup and public-key digests
# (SHA-256) all run through it, and a shim that is
# merely close would give wrong answers instead of failing. So hold it to
# published known-answer vectors (FIPS 180-4, RFC 4231, RFC 7914) and a
# GCM round trip that must refuse a corrupted tag.
if [ -n "$SHIM_OBJ" ]; then
    echo ""
    echo "--- Crypto shim against published vectors ---"
    # shellcheck disable=SC2086
    $CC -O2 -std=c11 $INCLUDES -o "$OBJ/shim_vectors" "$SRC/macos/shim_vectors.c" \
        "$SHIM_OBJ" $SSL_LIBS
    "$OBJ/shim_vectors" || { echo "SHIM VECTORS FAILED -- do not trust this build" >&2; exit 1; }
fi

# The planner is closed, so what you can establish about it is what it is
# allowed to do. The sandbox that confines it is src/planner_ipc/
# planner_sandbox.c, compiled here; sandbox_probe.c is a stand-in planner that
# tries to open a socket, read a file, write a file, start a process, signal
# the host and read the environment; verify_sandbox.c starts it exactly as the
# host starts the real planner and requires every attempt refused while the
# pipe still carries bytes. On Linux the probe links statically because the
# sandbox forbids the file opens a shared loader makes.
echo ""
echo "--- Self-test: proving the sandbox confines the planner ---"
PROBE_LINK=""
[ "$(uname -s)" = "Linux" ] && PROBE_LINK="-static"
# shellcheck disable=SC2086
$CC -O2 -std=gnu11 $PROBE_LINK -o "$OBJ/sandbox_probe" "$SRC/planner_ipc/sandbox_probe.c"
# shellcheck disable=SC2086
$CC -O2 -std=gnu11 $INCLUDES -o "$OBJ/verify_sandbox" "$SRC/planner_ipc/verify_sandbox.c" \
    "$SRC/planner_ipc/planner_sandbox.c"
"$OBJ/verify_sandbox" "$OBJ/sandbox_probe" \
    || { echo "SANDBOX SELF-TEST FAILED -- do not trust this build" >&2; exit 1; }

# The same proof of teeth for the sandbox: sabotage a copy of
# planner_sandbox.c each way, rebuild the self-test, and require it to
# fail. A sabotage that matches nothing is refused by name, as above.
echo ""
echo "--- Mutation check: the sandbox self-test must catch a broken sandbox ---"
SMUT="$OBJ/sandbox_mut"
mkdir -p "$SMUT"
sandbox_mutation_caught() {
    name="$1"; sed_expr="$2"
    sed "$sed_expr" "$SRC/planner_ipc/planner_sandbox.c" > "$SMUT/planner_sandbox.c"
    if cmp -s "$SMUT/planner_sandbox.c" "$SRC/planner_ipc/planner_sandbox.c"; then
        echo "MUTATION IS A NO-OP ($name) -- its expression no longer matches planner_sandbox.c. Do not trust this build." >&2
        exit 1
    fi
    # shellcheck disable=SC2086
    if $CC -O2 -std=gnu11 $INCLUDES -o "$SMUT/vs" "$SRC/planner_ipc/verify_sandbox.c" \
        "$SMUT/planner_sandbox.c" 2>/dev/null \
        && "$SMUT/vs" "$OBJ/sandbox_probe" >/dev/null 2>&1; then
        echo "MUTATION SURVIVED ($name) -- the sandbox self-test does not actually check this. Do not trust this build." >&2
        exit 1
    fi
    echo "  caught: $name"
}
sandbox_mutation_caught "environment passed to the planner" \
    's/char \*const envp\[\] = {NULL};/extern char **environ; char *const *envp = environ;/'
if [ "$(uname -s)" = "Linux" ]; then
    sandbox_mutation_caught "seccomp filter not installed" \
        's/if (planner_install_filter(f, n, ops->prctl_fn) != 0) return 126;/(void)f; (void)n;/'
    sandbox_mutation_caught "sockets allowed" \
        's/ALLOW_NR(__NR_read), ALLOW_NR(__NR_write),/ALLOW_NR(__NR_read), ALLOW_NR(__NR_write), ALLOW_NR(__NR_socket), ALLOW_NR(__NR_connect),/'
    sandbox_mutation_caught "file opens allowed" \
        's/ALLOW_NR(__NR_read), ALLOW_NR(__NR_write),/ALLOW_NR(__NR_read), ALLOW_NR(__NR_write), ALLOW_NR(__NR_openat),/'
else
    sandbox_mutation_caught "profile allows everything" \
        's/"(deny default)"/"(allow default)"/'
    sandbox_mutation_caught "sandbox-exec skipped" \
        's|plan->launcher = "/usr/bin/sandbox-exec";|plan->launcher = path;|'
fi
rm -rf "$SMUT"

# The planner the host will start. It ships beside the host in lib/ and the
# host finds it there.
PLANNER="$DIR/lib/skytale-planner"
if [ ! -f "$PLANNER" ] || [ ! -x "$PLANNER" ]; then
    echo "lib/skytale-planner is missing or not executable -- the host has no planner to start" >&2
    exit 1
fi

# --- Step 3: Link ---
echo ""
echo "--- Linking the host you compiled ---"

if [ "$(uname -s)" = "Darwin" ]; then
    # Security beside IOKit: keystore_secret.h reads the Keychain item
    # that wraps the private-context key. Same frameworks as CMake.
    CURL_FLAGS="$CURL_LIB -framework IOKit -framework CoreFoundation -framework Security"
    LINK_FLAGS=""
else
    CURL_FLAGS="$CURL_LIB $SSL_LIBS"
    # The shipped Linux binary is this link, so it carries libstdc++ and
    # libgcc rather than depending on the user's. -ldl is for
    # keystore_secret.h, which dlopens libsecret instead of linking it.
    LINK_FLAGS="-static-libstdc++ -static-libgcc -Wl,--gc-sections -ldl $SVS_HARDEN_LDFLAGS_LINUX"
fi

# shellcheck disable=SC2086  # SSL_LDFLAGS / CURL_FLAGS / LINK_FLAGS intentionally word-split into multiple flags
$CXX -o "$AUDITABLE" \
    "${objects[@]}" \
    $SHIM_OBJ \
    "$DEPS/lib/libOPENFHEpke_static.a" \
    "$DEPS/lib/libOPENFHEbinfhe_static.a" \
    "$DEPS/lib/libOPENFHEcore_static.a" \
    $SSL_LDFLAGS $CURL_FLAGS $LINK_FLAGS \
    -lpthread

# macOS: the pins have to reach the Mach-O, not just the compile lines. minos
# must be the deployment target this script fixed rather than whatever macOS
# linked it, and the only UUID must be the single content-derived one ld64
# writes -- that pair, with no timestamp load command, is what makes a second
# Mac's link land on the same bytes. Checked here so a leak is named now
# instead of surfacing as an unexplained DIGEST DIFFER on someone else's Mac.
if [ "$(uname -s)" = "Darwin" ] && command -v otool &>/dev/null; then
    LOADS="$(otool -l "$AUDITABLE")"
    # Matched against the variable, not through a pipe into grep -q: otool
    # prints hundreds of kilobytes here, grep -q closes the pipe on its first
    # match, and pipefail then reports the write that lost its reader -- so
    # the piped form fails this check precisely when the pin IS present.
    case "$LOADS" in
        *"minos $MACOSX_DEPLOYMENT_TARGET"*) ;;
        *)  echo "LINKED FOR THE WRONG DEPLOYMENT TARGET: the Mach-O does not carry" >&2
            echo "  minos $MACOSX_DEPLOYMENT_TARGET, so this machine's macOS version reached the bytes." >&2
            exit 1 ;;
    esac
    # grep -c reads to the end, so it keeps its reader; it exits non-zero on a
    # count of zero, which is one of the counts being reported.
    UUIDS="$(printf '%s\n' "$LOADS" | grep -c LC_UUID || true)"
    if [ "$UUIDS" != "1" ]; then
        echo "UNEXPECTED LC_UUID COUNT ($UUIDS): ld64 writes exactly one, derived" >&2
        echo "  from the output's contents; anything else is not reproducible." >&2
        exit 1
    fi
fi

# Clean up every intermediate this script made. Not just tidiness: this
# script may run inside a directory that is then archived, so anything left
# here would ship in the archive.
rm -rf "$OBJ"

# Strip, because this output is what the release ships on both platforms. The
# strip has to happen HERE: both sides of the digest comparison must run the
# same steps. GNU strip records no timestamp; Apple's re-signs the arm64
# binary ad hoc, which the codesign below then redoes the same way.
if command -v strip &>/dev/null; then
    strip "$AUDITABLE"
fi

if [ "$(uname -s)" = "Darwin" ]; then
    codesign --force --sign - "$AUDITABLE" 2>/dev/null || true
fi

echo ""
echo "--- Verifying ---"

# Smoke test: the host you built starts the planner in lib/ inside its
# sandbox and reaches "MCP server ready", then exits on end of input. It
# runs in a throwaway home (removed afterwards) with no API key, and
# --offline, so it sends no request and does not update: nothing goes on
# the network, and your own scanner home is neither read nor written.
SMOKE_HOME="$(mktemp -d)"
echo "Starting the host offline (throwaway home, no API key, no updater, no network)..."
if echo '' | env -u SKYTALE_API_KEY SKYTALE_HOME="$SMOKE_HOME" \
        "$AUDITABLE" --offline 2>&1 | grep -q "MCP server ready"; then
    rm -rf "$SMOKE_HOME"
    echo "Binary runs: OK"
else
    rm -rf "$SMOKE_HOME"
    echo "Binary failed to start" >&2
    exit 1
fi

# --- Reproducible-build check: is the binary you RUN the source you READ? ---
# Compute the digest of what you just built and compare it to the published
# digest of the shipped host ($PRODUCT.sha256 beside this script, and
# published as <product>-<platform>.binary.sha256 next to the release
# download, so you can take it from somewhere other than the archive you are
# checking).
MINE="$(deps_sha256_of "$AUDITABLE")"
echo ""
echo "Your build:   $MINE"
PUB="$(tr -d '[:space:]' < "$DIR/$PRODUCT.sha256")"
echo "Shipped:      $PUB"
# The binary beside this script is the one you run, so it is hashed too:
# the release's digest alone says what was shipped, not what is installed.
INSTALLED=""
[ -f "$DIR/$PRODUCT" ] && INSTALLED="$(deps_sha256_of "$DIR/$PRODUCT")"
[ -z "$INSTALLED" ] || echo "Installed:    $INSTALLED  ($DIR/$PRODUCT)"
echo "Planner:      $(deps_sha256_of "$PLANNER")  (lib/skytale-planner, not rebuilt here)"

# What the verdict compares. On Linux: your build against the published
# digest of the shipped bytes. On macOS: the same two binaries with their
# code signatures removed, since no user's link reproduces Apple's signature.
# The published digest still anchors that comparison -- the binary whose
# signature is stripped on a copy here is the installed one it names, and the
# INSTALLED check below is what says so.
SUBJECT="$MINE"
AGAINST="$PUB"
if [ "$(uname -s)" = "Darwin" ]; then
    SUBJECT="$(unsigned_digest "$AUDITABLE")"
    AGAINST=""
    if [ -n "$INSTALLED" ]; then
        AGAINST="$(unsigned_digest "$DIR/$PRODUCT")"
    else
        DIFFER_OK="there is no shipped host beside this script to compare against"
    fi
    echo "Unsigned:     $SUBJECT  (your build, code signature removed)"
    echo "              ${AGAINST:-none}  (the shipped host, code signature removed)"
fi
if [ "$SUBJECT" = "$AGAINST" ] && [ -n "$INSTALLED" ] && [ "$INSTALLED" != "$PUB" ]; then
    echo "INSTALLED DIFFER: your build is the host beside this script, but that"
    echo "  host is not the one the release published: an update replaced it, or"
    echo "  it was altered. Run fetch_release.sh for the release you have"
    echo "  installed, then this script."
    [ -z "${SKYTALE_AUDIT_REQUIRE_MATCH:-}" ] || exit 1
elif [ "$SUBJECT" = "$AGAINST" ]; then
    echo "DIGEST MATCH: the host you run IS the source you just compiled."
else
    echo "DIGEST DIFFER: the shipped host is not byte-identical to your build."
    echo "  The release host is this script's own output -- on Linux in the"
    echo "  builder.Dockerfile image, on macOS with the toolchain MACOS_TOOLCHAIN"
    echo "  pins -- so a DIFFER names one of:"
    echo "  1. Toolchain: this build did not run in that image (no podman, or"
    echo "     SKYTALE_AUDIT_NO_CONTAINER=1 set), or, on macOS, this machine's"
    echo "     clang and SDK are not the pinned pair reported above."
    echo "  2. Inputs: --build-openfhe rebuilt OpenFHE instead of linking the"
    echo "     shipped archives, or a file beside this script was altered."
    if [ -n "$DIFFER_OK" ]; then
        echo "  Not a failed audit: $DIFFER_OK."
    elif [ -n "${SKYTALE_AUDIT_REQUIRE_MATCH:-}" ]; then
        exit 1
    fi
fi

# The digest above came inside the archive it describes, so it shares the
# archive's trust. The release also publishes it on its own: fetch that and
# compare. It names the LATEST release, so an older archive differs from it
# without anything being wrong; the build does not fail on it.
# SKYTALE_AUDIT_OFFLINE=1 skips the fetch.
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) PUB_PLATFORM=darwin-arm64 ;;
    Linux-x86_64) PUB_PLATFORM=linux-x86_64 ;;
    *) PUB_PLATFORM="" ;;
esac
if [ -z "${SKYTALE_AUDIT_OFFLINE:-}" ] && [ -n "$PUB_PLATFORM" ] && command -v curl >/dev/null; then
    PUB_URL="https://skytalelabs.com/releases/$PRODUCT-$PUB_PLATFORM.binary.sha256"
    PUBLISHED="$(curl -sfL --max-time 20 "$PUB_URL" 2>/dev/null | tr -d '[:space:]' | cut -c1-64)" || PUBLISHED=""
    if [ -z "$PUBLISHED" ]; then
        echo "Published:    could not fetch $PUB_URL"
    elif [ "$PUBLISHED" = "$PUB" ]; then
        echo "Published:    $PUBLISHED  ($PUB_URL)"
        echo "PUBLISHED MATCH: this archive's digest is the one the release published."
    else
        echo "Published:    $PUBLISHED  ($PUB_URL)"
        echo "PUBLISHED DIFFER: the latest release publishes another digest. Either a"
        echo "  newer release is out (compare VERSION here with the published one), or"
        echo "  this archive's $PRODUCT.sha256 was altered."
    fi
fi

echo ""
echo "=== Build complete ==="
echo ""
echo "Your auditable host: $AUDITABLE"
echo ""
echo "What you compiled: everything that touches your keys, your files or the"
echo "network -- the encryption (src/crypto), the one egress and its self-test"
echo "(src/egress), the updater (src/update), the MCP server, config and request"
echo "loop (src/host), and the sandbox that confines the planner"
echo "(src/planner_ipc). The egress self-test refused every unsealed body."
echo ""
echo "What you did not compile: the planner (lib/skytale-planner). It is closed,"
echo "and it is confined: the sandbox you compiled starts it with no network,"
echo "no files, no new processes and an empty environment, and the sandbox"
echo "self-test above refused every escape a stand-in planner attempted."
echo ""
echo "What remains: the planner chooses how many searches to make and when,"
echo "within a cap the host sets, and the server sees that count and timing;"
echo "nothing here hides them. The updater runs curl outside the egress"
echo "(SKYTALE_NO_UPDATE=1 turns it off). See SECURITY.md."
echo ""
echo "To use this binary instead of the shipped one:"
echo "  cp $AUDITABLE $DIR/$PRODUCT"
