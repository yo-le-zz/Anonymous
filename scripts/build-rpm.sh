#!/usr/bin/env bash
# Empaquette les binaires de dist/ en .rpm (Fedora). Lancé par build.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -n 1)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/SOURCES"
cp dist/anonymous dist/anonymous-server README.md packaging/server.toml \
   packaging/systemd/anonymous-server.service "$WORK/SOURCES/"

for spec in packaging/rpm/*.spec; do
    rpmbuild -bb --define "_topdir $WORK" --define "app_version $VERSION" "$spec"
done
cp "$WORK"/RPMS/*/*.rpm dist/
