#!/bin/sh
# Compile et lance le test Swift contre la bibliothèque du moteur.
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
bindings=$("$root/crates/adzero-ffi/bindings.sh" debug | tail -1)
out="$root/target/swift-test"
mkdir -p "$out"
swiftc -O \
    -I "$bindings/swift" \
    -Xcc -fmodule-map-file="$bindings/swift/AdzeroEngineFFI.modulemap" \
    "$bindings/swift/AdzeroEngine.swift" "$root/crates/adzero-ffi/tests/swift/main.swift" \
    -L "$root/target/debug" -ladzero_ffi \
    -Xlinker -rpath -Xlinker "$root/target/debug" \
    -o "$out/adzero-swift-test"
"$out/adzero-swift-test"
