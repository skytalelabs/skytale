#!/usr/bin/env bash
# Names the cache the action keeps between jobs: the scanner's home, with
# the binary and the keys. The key file opens only under the id audit.mjs
# derives from the API key, so the name carries a hash of that key: a
# rotated key restores nothing and binds a fresh home. This is the one
# step besides the audit that reads the API key, and it makes no request.
# Prints the home and the cache name prefix as step outputs.
set -euo pipefail

PRODUCT=skytale
HOME_DIR="${SVS_ACTION_HOME:-$HOME/.$PRODUCT-ci}"
[ -n "${SKYTALE_API_KEY:-}" ] || {
    echo "::error::No api-key given. Pass your Skytale API key from a secret: api-key: \${{ secrets.SKYTALE_API_KEY }}"
    exit 1
}
KEY_ID="$(printf '%s' "$SKYTALE_API_KEY" | openssl dgst -sha256 | awk '{print substr($NF, 1, 16)}')"
{
    echo "home=$HOME_DIR"
    echo "prefix=$PRODUCT-ci-$SVS_RUNNER-$KEY_ID-"
} >> "${GITHUB_OUTPUT:-/dev/null}"
