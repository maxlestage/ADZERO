#!/bin/sh
# Génère apps/ios/ADZERO.xcodeproj (XcodeGen) avec la version du workspace.
#
#   crates/adzero-ffi/build-apple.sh && apps/ios/generate.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
if [ ! -f "$root/target/apple/AdzeroEngine.swift" ]; then
    echo "Moteur absent : lancer d'abord crates/adzero-ffi/build-apple.sh" >&2
    exit 1
fi
ADZERO_VERSION=$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' "$root/Cargo.toml" | head -1)
ADZERO_BUILD=$(echo "$ADZERO_VERSION" | awk -F. '{ print $1 * 10000 + $2 * 100 + $3 }')
export ADZERO_VERSION ADZERO_BUILD
cd "$here"
xcodegen generate --spec project.yml
