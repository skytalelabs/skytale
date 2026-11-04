#!/usr/bin/env bash
# Installs the scanner for one CI job from the signed release, into the
# action's home rather than the runner user's. Nothing downloaded runs
# until its signature checks out against release.pub, the release key this
# action carries: a compromised download host can at worst serve a tarball
# that fails the check, which stops the job. No script from the download
# host runs at all, and the API key never reaches this step. Prints the
# home and the binary as step outputs.
set -euo pipefail

PRODUCT=skytale
BASE_URL="${SKYTALE_DOWNLOAD_URL:-https://skytalelabs.com/releases}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TEMP="${RUNNER_TEMP:-$(mktemp -d)}"
# The home cache_key.sh named, so a cached binary is found where it was saved.
HOME_DIR="${SVS_ACTION_HOME:?cache_key.sh names the home}"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) PLATFORM=linux-x86_64 ;;
    Darwin-arm64) PLATFORM=darwin-arm64 ;;
    *) echo "::error::No release for $(uname -s)-$(uname -m): the scanner ships for Linux x86_64 and macOS arm64."
       exit 1 ;;
esac
command -v openssl >/dev/null || {
    echo "::error::openssl is needed to check the release signature, and this runner has none."
    exit 1
}

# The secret key is stored encrypted under the machine's identifier, which
# on Linux is /etc/machine-id, and many container images ship without one.
# A job container gets a random identifier of its own: its keys live only
# as long as the job does.
if [ "$(uname -s)" = Linux ] && [ ! -s /etc/machine-id ]; then
    ID="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
    if [ -w /etc ]; then
        printf '%s\n' "$ID" > /etc/machine-id
    elif sudo -n true 2>/dev/null; then
        printf '%s\n' "$ID" | sudo tee /etc/machine-id >/dev/null
    else
        echo "::error::This runner has no /etc/machine-id and the job cannot write one. Run the job as root or on an image that has one."
        exit 1
    fi
fi

BIN="$HOME_DIR/bin/$PRODUCT"
NAME="$PRODUCT-$PLATFORM.tar.gz"
mkdir -p "$HOME_DIR/bin"

# A persistent home that already holds the published version keeps it.
LATEST="$(curl -fsSL "$BASE_URL/$PRODUCT-$PLATFORM.version" 2>/dev/null || true)"
if [ -x "$BIN" ] && [ -n "$LATEST" ] && [ "$(cat "$HOME_DIR/bin/VERSION" 2>/dev/null)" = "$LATEST" ]; then
    echo "Already installed: $LATEST"
else
    DL="$(mktemp -d "$TEMP/skytale-download.XXXXXX")"
    trap 'rm -rf "$DL"' EXIT
    curl -fsSL "$BASE_URL/$NAME" -o "$DL/$NAME"
    curl -fsSL "$BASE_URL/$NAME.sig" -o "$DL/$NAME.sig"
    if ! openssl dgst -sha256 -verify "$HERE/release.pub" -signature "$DL/$NAME.sig" "$DL/$NAME" >/dev/null 2>&1; then
        echo "::error::The downloaded release does not carry the Skytale release signature. Nothing was installed."
        exit 1
    fi
    echo "Signature OK: $NAME"
    tar -xzf "$DL/$NAME" -C "$HOME_DIR/bin"
fi

echo "Installed $("$BIN" --version | head -1)"
{
    echo "home=$HOME_DIR"
    echo "bin=$BIN"
    echo "version=$(cat "$HOME_DIR/bin/VERSION")"
} >> "${GITHUB_OUTPUT:-/dev/null}"
