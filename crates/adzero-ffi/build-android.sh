#!/bin/sh
# Bibliothèques Android du moteur (jniLibs) et liaisons Kotlin.
#
#   ANDROID_NDK_HOME=... crates/adzero-ffi/build-android.sh
#
# Résultat dans target/android/ : jniLibs/<abi>/libadzero_ffi.so et
# kotlin/adzero/engine/adzero_ffi.kt (dépendance : net.java.dev.jna:jna@aar).
set -eu
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:?indiquer ANDROID_NDK_HOME}}
api=${ANDROID_API:-24}
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
host=$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64
toolchain="$ndk/toolchains/llvm/prebuilt/$host/bin"
out=target/android
rm -rf "$out"

# Cible Rust : préfixe du compilateur du NDK : ABI Android. armeabi-v7a : beaucoup
# de téléviseurs et de boîtiers Android TV ont un système 32 bits.
for spec in aarch64-linux-android:aarch64-linux-android:arm64-v8a \
    armv7-linux-androideabi:armv7a-linux-androideabi:armeabi-v7a \
    x86_64-linux-android:x86_64-linux-android:x86_64; do
    triple=${spec%%:*}
    rest=${spec#*:}
    clang=${rest%%:*}
    abi=${rest#*:}
    upper=$(echo "$triple" | tr 'a-z-' 'A-Z_')
    lower=$(echo "$triple" | tr '-' '_')
    rustup target add "$triple" >/dev/null
    # Pages de 16 Kio : exigé pour les applications sur Android 15 et plus.
    env "CC_$lower=$toolchain/$clang$api-clang" \
        "AR_$lower=$toolchain/llvm-ar" \
        "CARGO_TARGET_${upper}_LINKER=$toolchain/$clang$api-clang" \
        "CARGO_TARGET_${upper}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
        cargo build --release --locked -p adzero-ffi --lib --target "$triple"
    install -D -m 0644 "target/$triple/release/libadzero_ffi.so" "$out/jniLibs/$abi/libadzero_ffi.so"
done

cargo run -q -p adzero-ffi --features bindgen --bin uniffi-bindgen -- generate \
    --library "$out/jniLibs/arm64-v8a/libadzero_ffi.so" --language kotlin --no-format --out-dir "$out/kotlin"
cp licenses/THIRD-PARTY-mobile.txt "$out/THIRD-PARTY.txt"
find "$out" -type f
