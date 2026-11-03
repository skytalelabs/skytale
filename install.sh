#!/usr/bin/env bash
# skytale installer. Rendered from the shared install.sh.in template:
# edit the template, never this file.
# Usage: bash install.sh                  (or curl -sL https://skytalelabs.com/install.sh | bash)
#        bash install.sh --key API_KEY    (install with a key you already have)
#
# Downloads a single static binary (no Python, no pip, no venv) and
# configures the MCP hosts on this machine (Claude Code, plus Cursor, Codex CLI
# and Claude Desktop when detected) to use it as an MCP server.
#
# Installs to ~/.skytale/ (override the location with SKYTALE_HOME=/custom/dir):
#   bin/skytale     (MCP server binary, tokenizer embedded)
#   data/             (runtime state, created on first use)
#
# Two orthogonal knobs:
#   SKYTALE_HOME  WHERE to install (the binary reads it at runtime too, so a
#                 client in a custom dir coexists with ~/.skytale). Not special.
#   --cli-only    WHETHER to wire any MCP host. Default wires them; --cli-only
#                 installs just the CLI and leaves every host config untouched
#                 (for CI, scripts, or anyone who drives skytale directly).

set -euo pipefail

PRODUCT=skytale
USAGE_HINT='Audit with: %s --audit requirements.txt'
FIRST_USE=audit

# Location override; nothing special about a custom dir. Resolved to an
# absolute path because MCP hosts launch the server themselves: Cursor does
# not expand `~` in `command`, and no host resolves a relative path against
# the cwd the installer happened to run in.
SKYTALE_HOME="${SKYTALE_HOME:-$HOME/.skytale}"
case "$SKYTALE_HOME" in
    \~) SKYTALE_HOME="$HOME" ;;
    \~/*) SKYTALE_HOME="$HOME/${SKYTALE_HOME#\~/}" ;;
    /*) ;;
    *) SKYTALE_HOME="$PWD/$SKYTALE_HOME" ;;
esac
SKYTALE_CONFIG="$SKYTALE_HOME/config"
SKYTALE_BIN="$SKYTALE_HOME/bin/$PRODUCT"
SERVER_URL="${SKYTALE_SERVER_URL:-https://api.skytalelabs.com}"
BASE_URL="${SKYTALE_DOWNLOAD_URL:-https://skytalelabs.com/releases}"
IS_TTY=0; [ -t 1 ] && IS_TTY=1

# --- Cleanup ---
CLEANUP_FILES=""
# Cursor/wrap restore is for the animations only -- a piped install must emit
# no escape codes at all.
# The trailing `return 0` is load-bearing: an EXIT trap whose last command
# fails replaces the script's own exit status, so a non-TTY install would exit 1
# on a clean run.
cleanup() {
    [ -n "$CLEANUP_FILES" ] && rm -rf "$CLEANUP_FILES"
    [ "$IS_TTY" -eq 1 ] && printf '\033[?25h\033[?7h' 2>/dev/null
    return 0
}
trap cleanup EXIT

# --- Release verification ---

# The public half of the release signing key: the same PEM compiled into
# the binary (release_pubkey.h) and the only key a release is ever
# signed with. It is audited in this
# script's text and never fetched, so a compromise of the release host or
# of the TLS/DNS chain in front of it cannot produce a tarball this
# installer accepts. The private half never leaves the release operator's
# machine. Rotating the key means rotating it here too.
RELEASE_PUBKEY_PEM='-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEApxHARYmQho51Z9gEaqUX
eA+DpNA9n653FE6QT9SznyA2bsI36HZFH/qen2kgPeurbqChL6S1gjuAnyAiUMPi
IwcoPlaKT0KWKLjtNjlW0ZfQaL6DJKGAgnGBpyMVjRGHjWxmNBK1NCwQ9YdZXNIO
PeeRgDmuvTeDd2HhrLB+9bgwZOwGiXtsPgyU+4izIU/v4SQjE+b3trKagWwvtFof
rZjtIoxjJ0Ee2yureJ98Nm8/PRlFe0bqx0SLIBcPpIU2PofcxJhL2vFaSNpvGF5x
PlBhdBC3Hn9GynO2cIMdLkoUJyIUP+DpUixXnDHTq8rmjqUKbOCnez4wUF7yqmdG
H+G46Yb+3WpQKwWOztMZxEyqn3Nw2A2J6UPvXj2kl1HSGif0GhqqUSLME6qBzdGo
s/wfLLvA838Js6KeWnQafdC+A9PNfMuOsifCD/UziTeK6cmyRvJTjvDaBDgg/oDX
mgjEkdeivzHlOnDsHqyOCS/qFITkMnsCM248ldL9pl19/g0u6XL05cuPr8u4i/xV
HuyeBZaQvDMSHY0AUwI14itM5go67ymtVuXauChTuk82Nteq6sha3ntcd/Nnkm9h
gbuAxJwL8MmdY+B8LTpuUuJe4Q/umOr5FWcjF7mWK+yN5TeLPmQCnXcnjiKdO3G3
/jYwFVV09MVXeNgQXXATr3cCAwEAAQ==
-----END PUBLIC KEY-----'

# Fetch a small proof file (.sha256, .sig) with whatever downloader
# this machine has, to a FILE so the downloader's exit status is the
# verdict. Non-zero for a 404, a dropped connection or an empty body:
# every one of those used to mean "install something unverified".
fetch_sidecar() {
    local url="$1" dest="$2"
    if command -v curl &>/dev/null; then
        curl -fsSL "$url" -o "$dest" || return 1
    elif command -v wget &>/dev/null; then
        wget -q "$url" -O "$dest" || return 1
    else
        echo "Error: curl or wget required" >&2
        return 1
    fi
    [ -s "$dest" ] || return 1
}

# Prove the tarball was signed by the release key -- the same check the
# self-updater runs before it replaces the binary
# (update_script.h).
#
# The .sha256 is fetched from the same host as the tarball, so the two
# share one point of trust: whoever can publish a trojaned tarball can
# publish a digest that matches it. The signature is the out-of-band
# half. Fail closed on a machine with no openssl(1): an unverifiable
# release is not an installable one, and the alternative is a one-command
# downgrade (strip openssl from PATH, install anything).
#
# $3 is the key to verify against, for the --verify-release seam only;
# the install path leaves it empty and gets the embedded key.
verify_release_signature() {
    local tarball="$1" sig="$2" keyfile="${3:-}" status=0
    if ! command -v openssl &>/dev/null; then
        echo "Error: openssl is required to verify the release signature" >&2
        echo "  Install openssl and re-run -- an unverified release is not installed." >&2
        return 1
    fi
    if [ ! -s "$sig" ]; then
        echo "Error: release signature missing or empty: $sig" >&2
        return 1
    fi
    if [ -z "$keyfile" ]; then
        keyfile="$tarball.pub"
        printf '%s\n' "$RELEASE_PUBKEY_PEM" > "$keyfile"
    fi
    openssl dgst -sha256 -verify "$keyfile" -signature "$sig" "$tarball" >/dev/null 2>&1 || status=1
    rm -f "$tarball.pub"
    if [ "$status" -ne 0 ]; then
        echo "Error: release signature does not match the Skytale release key" >&2
        echo "  The download was tampered with or mis-signed -- nothing was installed." >&2
        return 1
    fi
}

# --- MCP host config ---

# Whatever JSON parser this machine has. Resolved once so "no interpreter"
# stays distinguishable from "the interpreter ran and failed", which under
# set -e aborts the install instead of printing a misleading warning.
MCP_JSON_RUNTIME=""
if command -v python3 &>/dev/null; then
    MCP_JSON_RUNTIME=python3
elif command -v node &>/dev/null; then
    MCP_JSON_RUNTIME=node
fi

# Merge our stdio server entry into one MCP host's JSON config, leaving every
# other server the user has configured there intact. $3 picks the entry shape:
# "stdio" for Claude Code's ~/.claude.json, "args" for Claude Desktop and
# Cursor. Requires MCP_JSON_RUNTIME; callers check that first.
write_mcp_entry() {
    local config_path="$1" binary_path="$2" shape="$3"
    mkdir -p "$(dirname "$config_path")"
    if [ "$MCP_JSON_RUNTIME" = python3 ]; then
        python3 - "$config_path" "$binary_path" "$shape" "$PRODUCT" <<'PYEOF'
import json, sys
config_path, binary_path, shape, name = sys.argv[1:5]
try:
    with open(config_path) as f:
        config = json.load(f)
except (FileNotFoundError, json.JSONDecodeError):
    config = {}
if not isinstance(config, dict):
    config = {}
if not isinstance(config.get("mcpServers"), dict):
    config["mcpServers"] = {}
if shape == "stdio":
    config["mcpServers"][name] = {"type": "stdio", "command": binary_path}
else:
    config["mcpServers"][name] = {"command": binary_path, "args": []}
with open(config_path, "w") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
PYEOF
    else
        node -e "
const fs = require('fs');
const [configPath, binaryPath, shape, name] = process.argv.slice(1);
let config = {};
try { config = JSON.parse(fs.readFileSync(configPath, 'utf8')); } catch {}
if (config === null || typeof config !== 'object' || Array.isArray(config)) config = {};
if (config.mcpServers === null || typeof config.mcpServers !== 'object') config.mcpServers = {};
config.mcpServers[name] = shape === 'stdio'
    ? { type: 'stdio', command: binaryPath }
    : { command: binaryPath, args: [] };
fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
" "$config_path" "$binary_path" "$shape" "$PRODUCT"
    fi
}

# Cursor ships the same stdio MCP protocol, so it needs only a JSON entry
# pointing at the same binary. Wire it when the machine actually has Cursor:
# the config dir (created on first launch) or the app itself.
cursor_present() {
    [ -d "$HOME/.cursor" ] && return 0
    [ -d "$HOME/Library/Application Support/Cursor" ] && return 0
    [ -d "$HOME/.config/Cursor" ] && return 0
    [ -d "/Applications/Cursor.app" ] && return 0
    command -v cursor &>/dev/null && return 0
    return 1
}

# Claude Desktop takes the same JSON entry shape as Cursor. Wire it when the
# machine actually has it: the config dir (created on first launch) or the app.
# The narrow three-path version of this probe missed a machine that had the app
# on 2026-09-20, so it also covers the per-user app bundle, the Linux package
# layouts, and an XDG_CONFIG_HOME that is not ~/.config (Electron honours it,
# so the config dir moves with it).
claude_desktop_present() {
    [ -d "$HOME/Library/Application Support/Claude" ] && return 0
    [ -d "/Applications/Claude.app" ] && return 0
    [ -d "$HOME/Applications/Claude.app" ] && return 0
    [ -d "${XDG_CONFIG_HOME:-$HOME/.config}/Claude" ] && return 0
    [ -d "$HOME/.config/Claude" ] && return 0
    [ -d "/opt/Claude" ] && return 0
    [ -d "/opt/claude-desktop" ] && return 0
    [ -d "/usr/lib/claude-desktop" ] && return 0
    [ -f "/usr/share/applications/claude-desktop.desktop" ] && return 0
    [ -f "$HOME/.local/share/applications/claude-desktop.desktop" ] && return 0
    command -v claude-desktop &>/dev/null && return 0
    return 1
}

# Claude Code is wired by default, detected or not -- its config file appears
# on first run, so "no ~/.claude.json yet" is not "no Claude Code". The probe
# exists to report an honest verdict in the host table.
claude_code_present() {
    [ -f "$HOME/.claude.json" ] && return 0
    [ -d "$HOME/.claude" ] && return 0
    command -v claude &>/dev/null && return 0
    return 1
}

# Codex speaks the same stdio MCP protocol, but keeps its servers in TOML.
# Merge by text, not by re-serialising the file: the machine may have no TOML
# writer (tomllib reads only), and a rewrite would drop the user's comments and
# formatting. Drop any previous [mcp_servers.<product>] table, then append ours --
# so a re-run is idempotent and unrelated tables survive untouched.
write_codex_entry() {
    local config_path="$1" binary_path="$2"
    mkdir -p "$(dirname "$config_path")"
    python3 - "$config_path" "$binary_path" "$PRODUCT" <<'PYEOF'
import re, sys
config_path, binary_path, name = sys.argv[1:4]
table = "[mcp_servers.%s]" % name
# A table header owns its own line; an array value's continuation lines do not
# match, so a multi-line `args = [...]` inside another table is not mistaken
# for one.
HEADER = re.compile(r"^\s*\[\[?[^\[\]]+\]\]?\s*(#.*)?$")
try:
    with open(config_path) as f:
        lines = f.read().splitlines()
except FileNotFoundError:
    lines = []
kept, dropping = [], False
for line in lines:
    if HEADER.match(line):
        dropping = line.split("#")[0].strip() == table
    if not dropping:
        kept.append(line)
while kept and not kept[-1].strip():
    kept.pop()
escaped = binary_path.replace("\\", "\\\\").replace('"', '\\"')
entry = '%s\ncommand = "%s"\n' % (table, escaped)
with open(config_path, "w") as f:
    f.write("\n".join(kept) + "\n\n" if kept else "")
    f.write(entry)
PYEOF
}

# Wire Codex when the machine actually has it: the config dir (created on first
# run) or the CLI itself.
codex_present() {
    [ -d "$HOME/.codex" ] && return 0
    command -v codex &>/dev/null && return 0
    return 1
}

# --- Host selection ---

# Where each host keeps its server list. Resolved before the probes so the
# detection table can name the exact file each host would get.
CLAUDE_CONFIG="$HOME/.claude.json"
CURSOR_CONFIG="$HOME/.cursor/mcp.json"
CODEX_CONFIG="$HOME/.codex/config.toml"
case "$(uname -s)" in
    Darwin) DESKTOP_CONFIG="$HOME/Library/Application Support/Claude/claude_desktop_config.json" ;;
    *)      DESKTOP_CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/Claude/claude_desktop_config.json" ;;
esac

DETECTED_CLAUDE_CODE=0
DETECTED_CURSOR=0
DETECTED_CODEX=0
DETECTED_DESKTOP=0

# Turn the flags and the probes into one selection, so every host is decided in
# one place. What the probes saw is kept separately from what will be wired:
# the table shows both, which is how a probe miss becomes visible instead of a
# silent skip.
resolve_host_selection() {
    if claude_code_present; then DETECTED_CLAUDE_CODE=1; fi
    if cursor_present; then DETECTED_CURSOR=1; fi
    if codex_present; then DETECTED_CODEX=1; fi
    if claude_desktop_present; then DETECTED_DESKTOP=1; fi
    if [ "$CONFIGURE_CURSOR" = auto ]; then CONFIGURE_CURSOR="$DETECTED_CURSOR"; fi
    if [ "$CONFIGURE_CODEX" = auto ]; then CONFIGURE_CODEX="$DETECTED_CODEX"; fi
    if [ "$CONFIGURE_DESKTOP" = auto ]; then CONFIGURE_DESKTOP="$DETECTED_DESKTOP"; fi
}

# One table row: choice number, whether it will be wired, the probe verdict,
# and the config file it would be written to.
host_row() {
    local number="$1" selected="$2" detected="$3" label="$4" config_path="$5"
    local mark="[ ]" verdict="not detected"
    [ "$selected" = 1 ] && mark="[x]"
    [ "$detected" = 1 ] && verdict="detected"
    printf '  %s %s %-15s %-13s %s\n' "$number" "$mark" "$label" "$verdict" "$config_path"
}

print_host_table() {
    echo ""
    echo "MCP hosts ([x] = will be wired):"
    host_row 1 "$CONFIGURE_CLAUDE_CODE" "$DETECTED_CLAUDE_CODE" "Claude Code" "$CLAUDE_CONFIG"
    host_row 2 "$CONFIGURE_CURSOR" "$DETECTED_CURSOR" "Cursor" "$CURSOR_CONFIG"
    host_row 3 "$CONFIGURE_CODEX" "$DETECTED_CODEX" "Codex CLI" "$CODEX_CONFIG"
    host_row 4 "$CONFIGURE_DESKTOP" "$DETECTED_DESKTOP" "Claude Desktop" "$DESKTOP_CONFIG"
}

# A --cursor/--no-cursor/--desktop/--no-desktop flag is an explicit
# instruction; the prompt must not undo it.
select_host() {
    case "$1" in
        1) CONFIGURE_CLAUDE_CODE=1 ;;
        2) if [ -n "$CURSOR_PINNED" ]; then
               echo "  Cursor is pinned by $CURSOR_PINNED -- leaving it as is."
           else CONFIGURE_CURSOR=1; fi ;;
        3) CONFIGURE_CODEX=1 ;;
        4) if [ -n "$DESKTOP_PINNED" ]; then
               echo "  Claude Desktop is pinned by $DESKTOP_PINNED -- leaving it as is."
           else CONFIGURE_DESKTOP=1; fi ;;
        *) echo "  Ignoring \"$1\" (expected 1-4)." ;;
    esac
}

deselect_unpinned_hosts() {
    CONFIGURE_CLAUDE_CODE=0
    CONFIGURE_CODEX=0
    if [ -z "$CURSOR_PINNED" ]; then CONFIGURE_CURSOR=0; fi
    if [ -z "$DESKTOP_PINNED" ]; then CONFIGURE_DESKTOP=0; fi
}

# Let the user correct the autodetected list before anything is written. Under
# `curl ... | bash` stdin is the script itself, so the answer has to come from
# the terminal directly; with no terminal (CI, piped non-interactive) there is
# no prompt and pure autodetection stands.
select_hosts_interactively() {
    [ "$IS_TTY" -eq 1 ] || return 0
    [ -r /dev/tty ] || return 0
    local answer="" choice
    printf 'Enter to accept, numbers to choose (e.g. "1 4"), "n" for none: '
    read -r answer </dev/tty || return 0
    case "$answer" in
        "") return 0 ;;
        n|N|none|NONE) deselect_unpinned_hosts ;;
        # The numbers ARE the selection, not edits to it: typing the hosts you
        # want used to switch off the pre-ticked ones you named.
        *) deselect_unpinned_hosts
           for choice in $answer; do select_host "$choice"; done ;;
    esac
    print_host_table
}

# --- Flags ---
CONFIGURE_MCP=1         # wire Claude Code + Cursor + Codex + Desktop MCP by default; --cli-only turns it off
CONFIGURE_CLAUDE_CODE=1 # default-on: the one host we wire without requiring a probe hit
CONFIGURE_CURSOR=auto   # detection is the fallback; --cursor/--no-cursor decide outright,
                        # so an onboarding page can hand a beta user one exact install line
CONFIGURE_CODEX=auto    # detection only; no flag pins it
CONFIGURE_DESKTOP=auto  # same contract as CONFIGURE_CURSOR: --desktop/--no-desktop override detection
CURSOR_PINNED=""        # which flag decided the host, if any -- the interactive
DESKTOP_PINNED=""       # prompt refuses to change a flag-pinned host
SELECT_HOSTS_ONLY=0     # internal seam, handled after the whole flag list is parsed

while [ $# -gt 0 ]; do
    case "$1" in
        --help|-h)
            cat <<'USAGE'
Skytale installer - encrypted dependency audits.

Usage:
  bash install.sh                  # register a free key and install
  bash install.sh --key API_KEY    # install with a key you already have
  bash install.sh --cursor         # also configure Cursor
  bash install.sh --no-desktop     # skip Claude Desktop
  bash install.sh --cli-only       # install the CLI only, no MCP config
  curl -sL https://skytalelabs.com/install.sh | bash -s -- <options>   # the same, from the site

Claude Code is configured by default, and Cursor, Codex CLI and Claude Desktop
when detected. The detected hosts are listed before anything is written, and on
a terminal you can replace that list by typing the numbers you want; a piped,
non-interactive install takes the detected list as is.
  --cursor      configure Cursor whether or not it is detected
  --no-cursor   leave Cursor's config alone
  --desktop     configure Claude Desktop whether or not it is detected
  --no-desktop  leave Claude Desktop's config alone

Env:
  SKYTALE_HOME=/custom/dir   install location (default ~/.skytale)
USAGE
            exit 0
            ;;
        --detect-desktop)
            # Internal seam: report the Claude Desktop probe's verdict as an
            # exit status and stop, so detection is testable without a download.
            claude_desktop_present && exit 0
            exit 1
            ;;
        --select-hosts)
            # Internal seam: run the detection table and the selection prompt
            # alone, then report the verdict. Deferred until the whole flag
            # list is parsed so --no-desktop --select-hosts works either way.
            SELECT_HOSTS_ONLY=1
            shift
            ;;
        --write-codex-config)
            # Internal seam: merge the Codex entry and exit, so the TOML merge
            # is testable without a download. Arg: <config-path>.
            shift
            write_codex_entry "${1:?--write-codex-config needs a config path}" "$SKYTALE_BIN"
            exit 0
            ;;
        --verify-release)
            # Internal seam: run the signature gate on one file and report
            # its verdict as an exit status, so the gate is testable without
            # a download. Args: <tarball> <signature> [public-key-file]; the
            # key argument exists for the test's throwaway pair.
            shift
            verify_release_signature "${1:?--verify-release needs a tarball}" \
                "${2:?--verify-release needs a signature file}" "${3:-}" || exit 1
            exit 0
            ;;
        --write-mcp-config)
            # Internal seam: merge one host entry and exit, so the merge is
            # testable without a download. Args: <config-path> <stdio|args>.
            shift
            write_mcp_entry "${1:?--write-mcp-config needs a config path}" \
                "$SKYTALE_BIN" "${2:?--write-mcp-config needs an entry shape}"
            exit 0
            ;;
        --cli-only|--no-mcp)
            CONFIGURE_MCP=0
            shift
            ;;
        --cursor)
            CONFIGURE_CURSOR=1
            CURSOR_PINNED=--cursor
            shift
            ;;
        --no-cursor)
            CONFIGURE_CURSOR=0
            CURSOR_PINNED=--no-cursor
            shift
            ;;
        --desktop)
            CONFIGURE_DESKTOP=1
            DESKTOP_PINNED=--desktop
            shift
            ;;
        --no-desktop)
            CONFIGURE_DESKTOP=0
            DESKTOP_PINNED=--no-desktop
            shift
            ;;
        --key)
            shift
            SKYTALE_API_KEY="${1:-}"
            if [ -z "$SKYTALE_API_KEY" ]; then
                echo "Error: --key needs an API key" >&2
                echo "Usage: bash install.sh --key YOUR_API_KEY" >&2
                exit 1
            fi
            shift
            ;;
        *)
            shift
            ;;
    esac
done

if [ "$SELECT_HOSTS_ONLY" = "1" ]; then
    resolve_host_selection
    print_host_table
    select_hosts_interactively
    printf 'hosts: claude_code=%s cursor=%s codex=%s desktop=%s\n' \
        "$CONFIGURE_CLAUDE_CODE" "$CONFIGURE_CURSOR" "$CONFIGURE_CODEX" "$CONFIGURE_DESKTOP"
    exit 0
fi

# =====================================================================
# Phase 0: Banner
# =====================================================================
# The animation runs BEFORE any network work. It used to sit in Phase 4,
# after the download, so a slow connection saw a blank terminal for the
# whole transfer and users killed the installer thinking it had hung.

BANNER='        _          _        _
    ___| | ___   _| |_ __ _| | ___
   / __| |/ / | | | __/ _` | |/ _ \
   \__ \   <| |_| | || (_| | |  __/
   |___/_|\_\\__, |\__\__,_|_|\___|
             |___/

     Skytale
     Encrypted dependency audits built on fully homomorphic encryption (FHE).
     Your package names leave as ciphertext the server cannot decrypt.
     FHEasy Mode.'

decrypt_banner() {
    local sw=4
    local R=$'\033[0m'
    local -a rc=($'\033[38;5;51m' $'\033[38;5;45m' $'\033[38;5;39m' $'\033[38;5;75m' $'\033[38;5;111m' $'\033[38;5;105m' $'\033[38;5;141m' $'\033[38;5;117m')
    local C_CYAN=$'\033[1;36m' C_DIM_CYAN=$'\033[0;36m'
    local scramble="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

    local -a lines=()
    while IFS= read -r l; do lines+=("$l"); done <<< "$BANNER"
    local nlines=${#lines[@]} maxlen=0
    for l in "${lines[@]}"; do [ "${#l}" -gt "$maxlen" ] && maxlen=${#l}; done

    printf '\033[?25l\033[?7l'
    printf '\n'
    local total=$((maxlen + sw + 1))
    for ((f=0; f<total; f++)); do
        [ "$f" -gt 0 ] && printf '\033[%dA' "$nlines"
        for ((row=0; row<nlines; row++)); do
            local line="${lines[$row]}"
            if [ ${#line} -eq 0 ]; then printf '\033[2K\n'; continue; fi
            local lc=$C_CYAN
            [ "$row" -gt 11 ] && lc=$C_DIM_CYAN
            local out=""
            for ((col=0; col<maxlen; col++)); do
                local c="${line:$col:1}"
                if [ -z "$c" ] || [ "$c" = " " ]; then
                    out+=" "
                elif [ "$col" -lt "$((f - sw))" ]; then
                    out+="${lc}${c}${R}"
                else
                    out+="${rc[$(( (f + col) % 8 ))]}${scramble:$((RANDOM % 62)):1}${R}"
                fi
            done
            printf '\033[2K%s\n' "$out"
        done
        sleep 0.07
    done
    sleep 0.5
    printf '\033[?25h\033[?7h\n'
}

# One dim status line per slow step, TTY only -- non-TTY output stays exactly
# the plain text it was (the release e2e greps it).
step_note() { [ "$IS_TTY" -eq 1 ] && printf '     \033[0;36m%s\033[0m\n' "$1"; return 0; }

[ "$IS_TTY" -eq 1 ] && decrypt_banner

# =====================================================================
# Phase 1: Resolve API key (fast -- validates server before downloading)
# =====================================================================


# Priority: 1) --key (already set)  2) env var  3) existing config  4) register
if [ -n "${SKYTALE_API_KEY:-}" ]; then
    true
elif [ -f "$SKYTALE_CONFIG" ] && grep -q '^api_key=' "$SKYTALE_CONFIG" 2>/dev/null; then
    SKYTALE_API_KEY="$(grep '^api_key=' "$SKYTALE_CONFIG" | cut -d= -f2-)"
fi
SKYTALE_API_KEY="${SKYTALE_API_KEY:-}"
SKYTALE_API_KEY="${SKYTALE_API_KEY%"${SKYTALE_API_KEY##*[![:space:]]}"}"

# Load or generate UUID
mkdir -p "$SKYTALE_HOME"
if [ -f "$SKYTALE_CONFIG" ] && grep -q '^uuid=' "$SKYTALE_CONFIG" 2>/dev/null; then
    SKYTALE_UUID="$(grep '^uuid=' "$SKYTALE_CONFIG" | cut -d= -f2-)"
else
    SKYTALE_UUID="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n' | sed 's/^\(.\{8\}\)\(.\{4\}\)\(.\{4\}\)\(.\{4\}\)/\1-\2-\3-\4-/')"
fi

# Connectivity check -- verify server is reachable before downloading.
# Uses /up (the only public endpoint, just returns {"ok":1}). All other
# endpoints are auth-gated so anonymous probes don't see anything
# operationally useful.
step_note "Checking $SERVER_URL ..."
if [ -z "$SKYTALE_API_KEY" ]; then
    if ! curl -sf --connect-timeout 5 --max-time 10 "$SERVER_URL/up" >/dev/null 2>&1; then
        echo "Error: cannot reach $SERVER_URL (check your network connection)" >&2
        exit 1
    fi
    NEEDS_REGISTER=1
else
    # Validate existing key against server. A 401 is NEVER grounds to
    # silently mint a replacement: a registered key carries server-side
    # tier/limit state that a fresh registration loses (one transient 401
    # during an outage once re-registered a paid key as a free one, and
    # every later audit ran out of allowance). Retry to absorb transient auth-layer hiccups, then
    # fail loud and leave the config untouched -- re-registering is an
    # explicit operator action, not a fallback.
    ATTEMPT=0
    while :; do
        ATTEMPT=$((ATTEMPT + 1))
        VALIDATE_TMP="$(mktemp)"
        HTTP_CODE="$(curl -s -w '%{http_code}' -o "$VALIDATE_TMP" --connect-timeout 5 --max-time 10 \
            -H "Authorization: Bearer $SKYTALE_API_KEY" "$SERVER_URL/validate-key" 2>/dev/null)" || HTTP_CODE="000"
        if [ "$HTTP_CODE" = "401" ]; then
            rm -f "$VALIDATE_TMP"
            if [ "$ATTEMPT" -lt 3 ]; then
                sleep $((ATTEMPT * 2))
                continue
            fi
            echo "Error: server rejected the existing API key (HTTP 401, 3 attempts)." >&2
            echo "  Keeping $SKYTALE_CONFIG untouched -- not registering a replacement key." >&2
            echo "  If the key really is dead:" >&2
            echo "    - re-run with your known key:  install.sh --key YOUR_API_KEY" >&2
            echo "    - or remove $SKYTALE_CONFIG and re-run to register a fresh key" >&2
            echo "      (fresh keys start on the free tier; upgrades do not carry over)." >&2
            exit 1
        elif [ "$HTTP_CODE" = "000" ]; then
            # Server unreachable -- keep existing key and hope for the best.
            NEEDS_REGISTER=0
        else
            NEEDS_REGISTER=0
        fi
        rm -f "$VALIDATE_TMP"
        break
    done
fi

# =====================================================================
# Phase 2: Download binary (skip if already up to date)
# =====================================================================

ARCH="$(uname -m)"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$ARCH" in
    x86_64)  ARCH="x86_64" ;;
    arm64)   ARCH="arm64" ;;
    aarch64) ARCH="arm64" ;;
    *) echo "Error: unsupported architecture: $ARCH" >&2; exit 1 ;;
esac
PLATFORM="${OS}-${ARCH}"

# Intel Mac (darwin-x86_64) is not yet supported -- no binary exists.
if [ "$PLATFORM" = "darwin-x86_64" ]; then
    echo "" >&2
    echo "Skytale does not support Intel Macs (darwin-x86_64) yet." >&2
    echo "We currently ship: macOS Apple Silicon (arm64) and Linux (x86_64)." >&2
    echo "" >&2
    echo "If you're on an Apple Silicon Mac, try running in a native arm64 terminal." >&2
    echo "Otherwise, please reach out at https://skytalelabs.com" >&2
    echo "" >&2
    exit 1
fi

# Fetch remote version (used for skip-check and CDN cache-busting).
REMOTE_VERSION="$(curl -fsSL "$BASE_URL/$PRODUCT-${PLATFORM}.version" 2>/dev/null)" || REMOTE_VERSION=""
# Reject anything that isn't a plain version string (e.g. HTML served by CDN on 404).
# Version format: hex + digits + date, optional dots/hyphens. Max 64 chars.
if [ -n "$REMOTE_VERSION" ] && ! printf '%s' "$REMOTE_VERSION" | grep -Eq '^[A-Za-z0-9._-]{1,64}$'; then
    REMOTE_VERSION=""
fi

# Version check -- skip download if installed version matches remote.
SKIP_DOWNLOAD=0
if [ -f "$SKYTALE_HOME/bin/VERSION" ]; then
    INSTALLED_VERSION="$(cat "$SKYTALE_HOME/bin/VERSION")"
    if [ -n "$REMOTE_VERSION" ] && [ "$INSTALLED_VERSION" = "$REMOTE_VERSION" ]; then
        SKIP_DOWNLOAD=1
    fi
fi

mkdir -p "$SKYTALE_HOME/bin" "$SKYTALE_HOME/data"

if [ "$SKIP_DOWNLOAD" -eq 0 ]; then
    DLDIR="$(mktemp -d)"
    CLEANUP_FILES="$DLDIR"

    CACHE_BUST=""
    [ -n "$REMOTE_VERSION" ] && CACHE_BUST="?v=$REMOTE_VERSION"
    TARBALL_URL="$BASE_URL/$PRODUCT-${PLATFORM}.tar.gz${CACHE_BUST}"
    SHA256_URL="$BASE_URL/$PRODUCT-${PLATFORM}.tar.gz.sha256${CACHE_BUST}"
    SIG_URL="$BASE_URL/$PRODUCT-${PLATFORM}.tar.gz.sig${CACHE_BUST}"

    # The tarball is the slowest step of the install, so on a TTY it is fetched
    # with the downloader's own progress bar (percentage + speed, on stderr)
    # instead of curl's silent -s. Non-TTY installs stay silent: their output is
    # parsed by the release e2e.
    DL_CURL_FLAGS=(-fsSL)
    DL_WGET_FLAGS=(-q)
    if [ "$IS_TTY" -eq 1 ]; then
        DL_CURL_FLAGS=(-f '-#' -S -L)
        DL_WGET_FLAGS=(-q --show-progress)
    fi

    step_note "Downloading $PRODUCT (${PLATFORM}) ..."
    if command -v curl &>/dev/null; then
        if ! curl "${DL_CURL_FLAGS[@]}" "$TARBALL_URL" -o "$DLDIR/skytale.tar.gz"; then
            echo "Error: download failed from $TARBALL_URL" >&2
            echo "Check your network connection and try again." >&2
            exit 1
        fi
    elif command -v wget &>/dev/null; then
        if ! wget "${DL_WGET_FLAGS[@]}" "$TARBALL_URL" -O "$DLDIR/skytale.tar.gz"; then
            echo "Error: download failed from $TARBALL_URL" >&2
            exit 1
        fi
    else
        echo "Error: curl or wget required" >&2
        exit 1
    fi

    # sha256 verify is MANDATORY (project-54g layer 1). Used to be skipped
    # silently if the .sha256 fetch returned 404 / network-dropped / was
    # blocked by an attacker -- same shape as the do_self_update bug
    # closed by 96y. Make the fetch fatal so the only way to reach the
    # tarball-extract step is with a verified hash.
    if ! fetch_sidecar "$SHA256_URL" "$DLDIR/expected.sha256"; then
        echo "Error: failed to fetch $SHA256_URL (cannot verify download integrity)" >&2
        exit 1
    fi
    EXPECTED="$(awk '{print $1}' "$DLDIR/expected.sha256")"
    if command -v shasum &>/dev/null; then
        ACTUAL="$(shasum -a 256 "$DLDIR/skytale.tar.gz" | awk '{print $1}')"
    elif command -v sha256sum &>/dev/null; then
        ACTUAL="$(sha256sum "$DLDIR/skytale.tar.gz" | awk '{print $1}')"
    else
        echo "Error: neither shasum nor sha256sum available (cannot verify download)" >&2
        exit 1
    fi
    if [ "$ACTUAL" != "$EXPECTED" ]; then
        echo "Error: checksum mismatch (download corrupted or tampered)" >&2
        echo "  expected: $EXPECTED" >&2
        echo "  got:      $ACTUAL" >&2
        exit 1
    fi

    # Signature verify is MANDATORY, and it is the half the sha256 cannot
    # do: the digest comes off the same host as the tarball. The updater
    # verified it before first install did, so until then a
    # tampered CDN object plus a matching digest installed clean. Fetch
    # failure is fatal for the same reason the .sha256 fetch is.
    if ! fetch_sidecar "$SIG_URL" "$DLDIR/skytale.tar.gz.sig"; then
        echo "Error: failed to fetch $SIG_URL (cannot verify the release signature)" >&2
        exit 1
    fi
    verify_release_signature "$DLDIR/skytale.tar.gz" "$DLDIR/skytale.tar.gz.sig" || exit 1

    if ! tar -xzf "$DLDIR/skytale.tar.gz" -C "$SKYTALE_HOME/bin"; then
        echo "Error: failed to extract tarball (file may be corrupted)" >&2
        exit 1
    fi
    chmod +x "$SKYTALE_BIN"

    if [ "$OS" = "darwin" ]; then
        xattr -cr "$SKYTALE_HOME/bin" 2>/dev/null || true
        codesign --force --sign - "$SKYTALE_BIN" 2>/dev/null || true
    fi

    # Smoke test: verify the binary actually runs. Its output is captured
    # whole and matched after: piped to `grep -q`, which exits on the first
    # match, the writer could take SIGPIPE, and pipefail then failed the
    # check on a heavily loaded machine (39 runs in 500) though it matched.
    SMOKE_OUT="$(printf '\n' | "$SKYTALE_BIN" 2>&1 || true)"
    if [[ "$SMOKE_OUT" != *"MCP server ready"* ]]; then
        echo "Error: binary failed to start (wrong platform or missing dependencies?)" >&2
        exit 1
    fi

    rm -rf "$DLDIR"
    CLEANUP_FILES=""
fi

# Register with device identity if no key yet.
if [ "$NEEDS_REGISTER" -eq 1 ]; then
    DEVICE_ID="$("$SKYTALE_BIN" --setup 2>/dev/null)" || DEVICE_ID=""
    REG_BODY="{}"
    if [ -n "$DEVICE_ID" ]; then
        REG_BODY="{\"device_hash\":\"$DEVICE_ID\"}"
    fi
    # The status and the server's own words, not just the body: /register is
    # rate limited per IP, and a refusal the server MEANT ("Too many
    # registrations") reached the user as "is the server reachable?" -- which
    # sends them hunting a network fault that is not there. `-s` without `-f`
    # so an error body survives to be quoted.
    REG_OUT="$(curl -s --connect-timeout 5 --max-time 10 -w '\n%{http_code}' \
        -X POST -H 'Content-Type: application/json' \
        -d "$REG_BODY" "$SERVER_URL/register" 2>/dev/null || true)"
    REG_CODE="${REG_OUT##*$'\n'}"
    REG_RESP="${REG_OUT%$'\n'*}"
    if [ -n "$REG_RESP" ]; then
        SKYTALE_API_KEY="$(printf '%s' "$REG_RESP" | sed -n 's/.*"api_key"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
    fi
    if [ -z "$SKYTALE_API_KEY" ]; then
        if [ -z "$REG_CODE" ] || [ "$REG_CODE" = "000" ]; then
            echo "Error: failed to register API key (no response from $SERVER_URL -- is it reachable?)" >&2
        else
            echo "Error: failed to register API key (HTTP $REG_CODE from $SERVER_URL/register)" >&2
            REG_WHY="$(printf '%s' "$REG_RESP" | sed -n 's/.*"error"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
            if [ -n "$REG_WHY" ]; then echo "  server said: $REG_WHY" >&2; fi
        fi
        echo "You can retry or pass a key manually:" >&2
        echo "  curl -sL https://skytalelabs.com/install.sh | bash -s YOUR_API_KEY" >&2
        exit 1
    fi
fi

# =====================================================================
# Phase 3: Write config and configure the MCP hosts
# =====================================================================

# Merge config -- preserve user-added keys not set by the installer.
NEW_CONFIG="$(mktemp)"
printf 'api_key=%s\nuuid=%s\n' "$SKYTALE_API_KEY" "$SKYTALE_UUID" > "$NEW_CONFIG"
if [ -f "$SKYTALE_CONFIG" ]; then
    while IFS= read -r line; do
        key="${line%%=*}"
        if [ -n "$key" ] && ! grep -q "^${key}=" "$NEW_CONFIG" 2>/dev/null; then
            printf '%s\n' "$line" >> "$NEW_CONFIG"
        fi
    done < "$SKYTALE_CONFIG"
fi
mv "$NEW_CONFIG" "$SKYTALE_CONFIG"
chmod 600 "$SKYTALE_CONFIG"

# Migrate: remove old uuid file
rm -f "$SKYTALE_HOME/uuid"

# Clear stale caches (server-side data may have changed between versions).
rm -f "$SKYTALE_HOME/data/page_cache_"*.bin
rm -f "$SKYTALE_HOME/data/warmup"*.bin "$SKYTALE_HOME/data/warmup"*.hash

# Configure the MCP hosts -- just the command path, no secrets.
# --cli-only skips all of them: install the binary, leave every config alone.
# The config paths and the probes live with the other host code above.
CONFIGURED_CLAUDE_CODE=0
CONFIGURED_CURSOR=0
CONFIGURED_CODEX=0
CONFIGURED_DESKTOP=0

if [ "$CONFIGURE_MCP" = "0" ]; then
    echo "CLI-only install at $SKYTALE_HOME -- not touching Claude/Cursor/Codex/Desktop MCP config." >&2
    if [ "$SKYTALE_HOME" != "$HOME/.$PRODUCT" ]; then
        echo "  Run it with: SKYTALE_HOME=$SKYTALE_HOME $SKYTALE_BIN" >&2
    fi
elif [ -z "$MCP_JSON_RUNTIME" ]; then
    echo "Warning: neither python3 nor Node.js found. Please manually add to $CLAUDE_CONFIG" >&2
    echo "  (and to $CURSOR_CONFIG if you use Cursor):" >&2
    cat <<MANUAL
{
  "mcpServers": {
    "$PRODUCT": {
      "type": "stdio",
      "command": "$SKYTALE_BIN"
    }
  }
}
MANUAL
    echo "  (and to $CODEX_CONFIG if you use Codex CLI):" >&2
    cat <<MANUAL
[mcp_servers.$PRODUCT]
command = "$SKYTALE_BIN"
MANUAL
    echo "" >&2
else
    # Decide every host first, show the verdict, and let a terminal user correct
    # it -- all before a single config file is touched.
    resolve_host_selection
    print_host_table
    select_hosts_interactively
    echo ""

    if [ "$CONFIGURE_CLAUDE_CODE" = "1" ]; then
        write_mcp_entry "$CLAUDE_CONFIG" "$SKYTALE_BIN" stdio
        CONFIGURED_CLAUDE_CODE=1
        echo "Configured Claude Code at $CLAUDE_CONFIG"
    fi

    if [ "$CONFIGURE_CURSOR" = "1" ]; then
        write_mcp_entry "$CURSOR_CONFIG" "$SKYTALE_BIN" args
        CONFIGURED_CURSOR=1
        echo "Configured Cursor at $CURSOR_CONFIG"
    fi

    # Codex CLI: same binary, TOML config. The TOML merge is text-based python3
    # only -- Node.js cannot stand in for it here.
    if [ "$CONFIGURE_CODEX" = "1" ]; then
        if [ "$MCP_JSON_RUNTIME" = python3 ]; then
            write_codex_entry "$CODEX_CONFIG" "$SKYTALE_BIN"
            CONFIGURED_CODEX=1
            echo "Configured Codex CLI at $CODEX_CONFIG"
        else
            echo "Warning: python3 not found. Please manually add to $CODEX_CONFIG:" >&2
            cat <<MANUAL
[mcp_servers.$PRODUCT]
command = "$SKYTALE_BIN"
MANUAL
            echo "" >&2
        fi
    fi

    if [ "$CONFIGURE_DESKTOP" = "1" ]; then
        write_mcp_entry "$DESKTOP_CONFIG" "$SKYTALE_BIN" args
        CONFIGURED_DESKTOP=1
        echo "Configured Claude Desktop at $DESKTOP_CONFIG"
    fi
fi

# =====================================================================
# Phase 4: Send keys and report what was wired
# =====================================================================

# Send public keys in background
KEYS_OUT="$(mktemp /tmp/skytale_keys_XXXXXX)"
CLEANUP_FILES="$KEYS_OUT"
"$SKYTALE_BIN" <<'MCPEOF' >"$KEYS_OUT" 2>/dev/null &
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"installer","version":"1.0.0"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"connect","arguments":{}}}
MCPEOF
KEYS_PID=$!

if [ "$IS_TTY" -eq 1 ]; then

# Wait for key send with scramble animation
R=$'\033[0m'
C_CYAN=$'\033[1;36m' C_DIM=$'\033[0;36m'
KEY_COLORS=($'\033[38;5;51m' $'\033[38;5;45m' $'\033[38;5;39m' $'\033[38;5;75m' $'\033[38;5;111m' $'\033[38;5;105m' $'\033[38;5;141m' $'\033[38;5;117m')
KEY_CHARS="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
KEY_LABEL="     Setting up encryption: "
KEY_MSG="Encryption ready."
printf '\033[?25l'
KEY_F=0
while kill -0 "$KEYS_PID" 2>/dev/null; do
    local_out="${C_DIM}${KEY_LABEL}${R}"
    for ((i=0; i<${#KEY_MSG}; i++)); do
        ch="${KEY_MSG:$i:1}"
        if [ "$ch" = " " ]; then
            local_out+=" "
        else
            local_out+="${KEY_COLORS[$(( (KEY_F + i) % 8 ))]}${KEY_CHARS:$((RANDOM % 62)):1}${R}"
        fi
    done
    printf '\r\033[2K%s' "$local_out"
    KEY_F=$((KEY_F + 1))
    sleep 0.05
done
wait "$KEYS_PID"
KEYS_RC=$?
if [ "$KEYS_RC" -eq 0 ] && ! grep -q '"error"' "$KEYS_OUT" 2>/dev/null; then
    KEY_MSG="Encryption ready."
else
    KEY_MSG="Will finish on first $FIRST_USE."
fi
KEY_SW=4
for ((f=0; f<${#KEY_MSG}+KEY_SW+1; f++)); do
    local_out="${C_DIM}${KEY_LABEL}${R}"
    for ((i=0; i<${#KEY_MSG}; i++)); do
        ch="${KEY_MSG:$i:1}"
        if [ "$ch" = " " ]; then
            local_out+=" "
        elif [ "$i" -lt "$((f - KEY_SW))" ]; then
            local_out+="${C_DIM}${ch}${R}"
        elif [ "$i" -lt "$f" ]; then
            local_out+="${KEY_COLORS[$(( (f + i) % 8 ))]}${KEY_CHARS:$((RANDOM % 62)):1}${R}"
        else
            local_out+="${KEY_COLORS[$(( (KEY_F + i) % 8 ))]}${KEY_CHARS:$((RANDOM % 62)):1}${R}"
        fi
    done
    printf '\r\033[2K%s' "$local_out"
    sleep 0.02
done
printf '\n'
if [ "$CONFIGURE_MCP" = "1" ]; then
    if [ "$CONFIGURED_CLAUDE_CODE" = "1" ]; then
        printf '\n     %sStart a new Claude Code session to begin.%s\n' "$C_DIM" "$R"
    else
        printf "\n     %s$USAGE_HINT%s\n" "$C_DIM" "$SKYTALE_BIN" "$R"
    fi
    if [ "$CONFIGURED_CURSOR" = "1" ]; then
        printf '     %sCursor is wired too (%s) -- restart Cursor to pick it up.%s\n' "$C_DIM" "$CURSOR_CONFIG" "$R"
    fi
    if [ "$CONFIGURED_CODEX" = "1" ]; then
        printf '     %sCodex CLI is wired too (%s) -- restart Codex to pick it up.%s\n' "$C_DIM" "$CODEX_CONFIG" "$R"
    fi
    if [ "$CONFIGURED_DESKTOP" = "1" ]; then
        printf '     %sClaude Desktop is wired too (%s) -- restart Claude Desktop to pick it up.%s\n' "$C_DIM" "$DESKTOP_CONFIG" "$R"
    fi
else
    printf "\n     %sCLI ready. $USAGE_HINT%s\n" "$C_DIM" "$SKYTALE_BIN" "$R"
fi
# The binary uninstalls itself, so the removal uses the install directory it
# really runs out of instead of guessing ~/.skytale from a fetched script.
printf '     %sUninstall any time: %s --uninstall%s\n' "$C_DIM" "$SKYTALE_BIN" "$R"
printf '\033[?25h'

else
    # Non-TTY: plain text output
    wait "$KEYS_PID" || true
    if ! grep -q '"error"' "$KEYS_OUT" 2>/dev/null; then
        echo "Encryption ready."
    else
        echo "Will finish on first $FIRST_USE."
    fi
    if [ "$CONFIGURE_MCP" = "1" ]; then
        if [ "$CONFIGURED_CLAUDE_CODE" = "1" ]; then
            echo "Start a new Claude Code session to begin."
        else
            # shellcheck disable=SC2059  # USAGE_HINT is this script's own format string
            printf "$USAGE_HINT\n" "$SKYTALE_BIN"
        fi
        if [ "$CONFIGURED_CURSOR" = "1" ]; then
            echo "Cursor is wired too ($CURSOR_CONFIG) -- restart Cursor to pick it up."
        fi
        if [ "$CONFIGURED_CODEX" = "1" ]; then
            echo "Codex CLI is wired too ($CODEX_CONFIG) -- restart Codex to pick it up."
        fi
        if [ "$CONFIGURED_DESKTOP" = "1" ]; then
            echo "Claude Desktop is wired too ($DESKTOP_CONFIG) -- restart Claude Desktop to pick it up."
        fi
    else
        # shellcheck disable=SC2059  # USAGE_HINT is this script's own format string
        printf "CLI ready. $USAGE_HINT\n" "$SKYTALE_BIN"
    fi
    echo "Uninstall any time: $SKYTALE_BIN --uninstall"
fi

rm -f "$KEYS_OUT"
CLEANUP_FILES=""
