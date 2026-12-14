#!/bin/sh
# XCFramework du moteur (iOS, simulateur iOS, macOS) et liaisons Swift.
# À lancer sur macOS avec Xcode.
#
#   crates/adzero-ffi/build-apple.sh
#
# Résultat dans target/apple/ : AdzeroEngineFFI.xcframework et
# AdzeroEngine.swift, à ajouter à l'application ou à un paquet Swift.
# tvOS (Apple TV) demande une chaîne Rust nightly (cible de niveau 3) : à venir.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
out=target/apple
rm -rf "$out"
mkdir -p "$out/headers"

export IPHONEOS_DEPLOYMENT_TARGET=15.0
export MACOSX_DEPLOYMENT_TARGET=12.0
targets="aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin"
for triple in $targets; do
    rustup target add "$triple" >/dev/null
    cargo build --release --locked -p adzero-ffi --lib --target "$triple"
done

cargo run -q -p adzero-ffi --features bindgen --bin uniffi-bindgen -- generate \
    --library "target/aarch64-apple-darwin/release/libadzero_ffi.dylib" --language swift --no-format \
    --out-dir "$out/swift"
cp "$out/swift/AdzeroEngineFFI.h" "$out/headers/"
cp "$out/swift/AdzeroEngineFFI.modulemap" "$out/headers/module.modulemap"

# Une bibliothèque par plateforme : les architectures d'une même plateforme
# sont réunies avec lipo.
lipo -create target/aarch64-apple-ios-sim/release/libadzero_ffi.a \
    target/x86_64-apple-ios/release/libadzero_ffi.a -output "$out/libadzero_ffi-ios-sim.a"
lipo -create target/aarch64-apple-darwin/release/libadzero_ffi.a \
    target/x86_64-apple-darwin/release/libadzero_ffi.a -output "$out/libadzero_ffi-macos.a"

xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios/release/libadzero_ffi.a -headers "$out/headers" \
    -library "$out/libadzero_ffi-ios-sim.a" -headers "$out/headers" \
    -library "$out/libadzero_ffi-macos.a" -headers "$out/headers" \
    -output "$out/AdzeroEngineFFI.xcframework"
cp "$out/swift/AdzeroEngine.swift" "$out/"
cp licenses/THIRD-PARTY-mobile.txt "$out/THIRD-PARTY.txt"
echo "$root/$out"
