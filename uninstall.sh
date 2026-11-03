#!/usr/bin/env bash
# skytale uninstaller, the FALLBACK path: `skytale --uninstall` is the
# supported one, because the binary knows the install directory it is
# actually running out of. Use this script when that binary is gone or will
# not start.
# Rendered from the shared uninstall.sh.in template: edit the template,
# never this file.
# Usage: bash uninstall.sh                (or curl -sL https://skytalelabs.com/uninstall.sh | bash)

set -euo pipefail

PRODUCT=skytale

# The same location override, resolved the same way, as install.sh: this
# script used to hardcode $HOME/.skytale, so a SKYTALE_HOME install was
# reported as "nothing to uninstall" and left in place whole.
SKYTALE_HOME="${SKYTALE_HOME:-$HOME/.skytale}"
case "$SKYTALE_HOME" in
    \~) SKYTALE_HOME="$HOME" ;;
    \~/*) SKYTALE_HOME="$HOME/${SKYTALE_HOME#\~/}" ;;
    /*) ;;
    *) SKYTALE_HOME="$PWD/$SKYTALE_HOME" ;;
esac

if [ ! -d "$SKYTALE_HOME" ]; then
    echo "Nothing to uninstall (no $SKYTALE_HOME directory)."
    exit 0
fi

# Remove our MCP entry from every host install.sh writes, leaving the user's
# other servers in place.
for MCP_CONFIG in "$HOME/.claude.json" "$HOME/.cursor/mcp.json" \
                  "$HOME/Library/Application Support/Claude/claude_desktop_config.json" \
                  "$HOME/.config/Claude/claude_desktop_config.json" \
                  "${XDG_CONFIG_HOME:-$HOME/.config}/Claude/claude_desktop_config.json"; do
    if [ -f "$MCP_CONFIG" ] && command -v python3 &>/dev/null; then
        python3 -c "
import json
try:
    with open('$MCP_CONFIG') as f: config = json.load(f)
    config.get('mcpServers', {}).pop('$PRODUCT', None)
    with open('$MCP_CONFIG', 'w') as f: json.dump(config, f, indent=2); f.write('\n')
except: pass
"
    fi
done

# Remove the MCP entry from Codex CLI's TOML, leaving the rest of the file
# (other servers, user settings) untouched. A stale entry would point Codex at
# a binary we are about to delete.
CODEX_CONFIG="$HOME/.codex/config.toml"
if [ -f "$CODEX_CONFIG" ] && command -v python3 &>/dev/null; then
    python3 - "$CODEX_CONFIG" "$PRODUCT" <<'PYEOF'
import re, sys
HEADER = re.compile(r"^\s*\[\[?[^\[\]]+\]\]?\s*(#.*)?$")
path, name = sys.argv[1:3]
with open(path) as f:
    lines = f.read().splitlines()
kept, dropping = [], False
for line in lines:
    if HEADER.match(line):
        dropping = line.split("#")[0].strip() == "[mcp_servers.%s]" % name
    if not dropping:
        kept.append(line)
while kept and not kept[-1].strip():
    kept.pop()
with open(path, "w") as f:
    f.write("\n".join(kept) + "\n" if kept else "")
PYEOF
fi

# Remove local files
chmod -R u+rwX "$SKYTALE_HOME" 2>/dev/null || true
rm -rf "$SKYTALE_HOME"

echo "$PRODUCT uninstalled. Your API key is still valid if you reinstall."
