#!/usr/bin/env bash
# ================================================================
# sign-and-publish.sh — sign the extension on AMO and (optionally) publish it
# ================================================================
# Firefox (Release/ESR/Developer) only installs PERMANENTLY an add-on signed
# by Mozilla. Signing is done through AMO (addons.mozilla.org) using API
# credentials, which are per-account:
#
#   1. Create/sign in to an account at https://addons.mozilla.org
#   2. Open https://addons.mozilla.org/developers/addon/api/key/
#   3. Copy the "JWT issuer" (API key) and "JWT secret".
#
# Then run (either export the vars, or pass --api-key/--api-secret):
#
#   WEB_EXT_API_KEY=user:1234567:89 \
#   WEB_EXT_API_SECRET=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789 \
#   bash scripts/sign-and-publish.sh
#
# Modes (via CHANNEL):
#   CHANNEL=unlisted  (default) -> a self-distributed signed .xpi. NOT listed on
#                                 AMO, no review wait. This is what you want to
#                                 keep using it yourself + hand out install links.
#   CHANNEL=listed              -> submitted for public listing on AMO (reviewed).
#
# The signed .xpi lands in web-ext-artifacts/.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"
WEBEXT="${WEB_EXT_BIN:-/home/nerdy-prince/.local/asg-tools/node_modules/.bin/web-ext}"
CHANNEL="${CHANNEL:-unlisted}"

# Allow --api-key/--api-secret on the CLI too.
while [ $# -gt 0 ]; do
  case "$1" in
    --api-key) WEB_EXT_API_KEY="$2"; shift 2;;
    --api-secret) WEB_EXT_API_SECRET="$2"; shift 2;;
    *) echo "unknown arg: $1"; exit 2;;
  esac
done

if [ -z "${WEB_EXT_API_KEY:-}" ] || [ -z "${WEB_EXT_API_SECRET:-}" ]; then
  echo "ERROR: WEB_EXT_API_KEY and WEB_EXT_API_SECRET must be set."
  echo "Get them at https://addons.mozilla.org/developers/addon/api/key/"
  exit 2
fi

export WEB_EXT_API_KEY WEB_EXT_API_SECRET

echo "Linting first..."
"$WEBEXT" lint --source-dir . --ignore-files "test/**" "dist/**" "scripts/**" "web-ext-artifacts/**" || true

echo "Signing (channel=$CHANNEL)..."
"$WEBEXT" sign \
  --source-dir . \
  --artifacts-dir web-ext-artifacts \
  --channel "$CHANNEL" \
  --ignore-files "test/**" "dist/**" "scripts/**" "web-ext-artifacts/**" \
  --no-input

echo
echo "Signed artifacts:"
ls -la web-ext-artifacts/ 2>/dev/null || true
echo
echo "Installing a signed .xpi PERMANENTLY:"
echo "  Firefox -> about:addons -> gear icon -> 'Install Add-on From File...' -> pick the .xpi"
echo "  (or open the .xpi URL directly in Firefox)"
