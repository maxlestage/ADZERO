#!/bin/sh
# Génère les liaisons Kotlin et Swift du moteur dans target/bindings/.
#
#   crates/adzero-ffi/bindings.sh [debug|release]
set -eu
profile=${1:-debug}
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
flag=""
[ "$profile" = release ] && flag="--release"
cargo build $flag -p adzero-ffi --lib
case "$(uname)" in
    Darwin) lib="target/$profile/libadzero_ffi.dylib" ;;
    *) lib="target/$profile/libadzero_ffi.so" ;;
esac
rm -rf target/bindings
for language in kotlin swift; do
    cargo run -q -p adzero-ffi --features bindgen --bin uniffi-bindgen -- \
        generate --library "$lib" --language "$language" --no-format --out-dir "target/bindings/$language"
done
echo "$root/target/bindings"
