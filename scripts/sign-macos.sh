#!/bin/sh
# Sign and notarize a compiled macOS binary locally using the Developer ID
# certificate in your Keychain and a saved `xcrun notarytool` keychain profile.
#
# Invoked automatically by GoReleaser's build post-hook for darwin targets.
# Snapshot builds (--snapshot) and non-darwin targets exit 0 without signing.
#
# Required environment variables for real releases:
#   MACOS_SIGN_IDENTITY   e.g. "Developer ID Application: Your Name (TEAMID)"
#   MACOS_NOTARY_PROFILE  keychain profile created with `xcrun notarytool store-credentials`
set -eu

bin="${1:?usage: sign-macos.sh BINARY_PATH}"

if [ "${TARGET_OS:-darwin}" != "darwin" ]; then
    exit 0
fi
if [ "${IS_SNAPSHOT:-false}" = "true" ] || [ "${SKIP_MACOS_SIGN:-0}" = "1" ]; then
    echo "sign-macos: skipping signing for $bin (snapshot or SKIP_MACOS_SIGN=1)"
    exit 0
fi
if [ "$(uname -s)" != "Darwin" ]; then
    echo "sign-macos: error: darwin release signing requires macOS (set SKIP_MACOS_SIGN=1 to bypass)" >&2
    exit 1
fi
if [ -z "${MACOS_SIGN_IDENTITY:-}" ]; then
    echo "sign-macos: error: MACOS_SIGN_IDENTITY is not set" >&2
    exit 1
fi
if [ -z "${MACOS_NOTARY_PROFILE:-}" ]; then
    echo "sign-macos: error: MACOS_NOTARY_PROFILE is not set" >&2
    exit 1
fi

echo "sign-macos: signing $bin"
codesign --force --options runtime --timestamp --sign "$MACOS_SIGN_IDENTITY" "$bin"
codesign --verify --strict --verbose=2 "$bin"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
zip="$tmp/$(basename "$bin").zip"
ditto -c -k --keepParent "$bin" "$zip"

echo "sign-macos: submitting $bin for notarization"
out="$(xcrun notarytool submit "$zip" --keychain-profile "$MACOS_NOTARY_PROFILE" --wait --output-format json)"
echo "$out"
if ! printf '%s' "$out" | grep -Eq '"status"[[:space:]]*:[[:space:]]*"Accepted"'; then
    echo "sign-macos: error: notarization was not accepted" >&2
    exit 1
fi
