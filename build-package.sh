#!/usr/bin/env bash
#
# build-package.sh - build the installable Splunk app package.
#
# The repository root is the app, but Splunk requires the app folder (and the
# [package] id in app.conf) to be named splunk_gzip_alerts, with no hyphens.
# This script copies the runtime files into that folder and writes a tarball
# with it at the top level. Tests, git data and local/ are left out.
#
# Usage examples:
#   ./build-package.sh                  # writes dist/splunk-gzip-alerts-<version>.tar.gz
#   ./build-package.sh /tmp/out         # writes the tarball in /tmp/out
#   splunk-appinspect inspect dist/splunk-gzip-alerts-2.2.1.tar.gz --mode precert
#   $SPLUNK_HOME/bin/splunk install app dist/splunk-gzip-alerts-2.2.1.tar.gz -auth admin:changeme

set -euo pipefail

APP_ID="splunk_gzip_alerts"
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$ROOT/dist}"

VERSION="$(sed -n 's/^version *= *//p' "$ROOT/default/app.conf" | head -n 1 | tr -d '[:space:]')"
[ -n "$VERSION" ] || { echo "cannot read version from default/app.conf" >&2; exit 1; }

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/$APP_ID" "$OUT_DIR"
for item in README appserver bin default metadata; do
    cp -R "$ROOT/$item" "$STAGE/$APP_ID/$item"
done
cp "$ROOT/LICENSE" "$STAGE/$APP_ID/LICENSE"
find "$STAGE" -name '__pycache__' -type d -prune -exec rm -rf {} +
find "$STAGE" -name '.DS_Store' -delete

PACKAGE="$OUT_DIR/splunk-gzip-alerts-$VERSION.tar.gz"
tar -C "$STAGE" --owner=0 --group=0 -czf "$PACKAGE" "$APP_ID"
echo "$PACKAGE"
