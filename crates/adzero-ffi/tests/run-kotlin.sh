#!/bin/sh
# Compile et lance le test Kotlin (JVM, JNA) contre la bibliothèque du moteur.
#
#   KOTLINC=chemin/kotlinc JNA_JAR=chemin/jna.jar crates/adzero-ffi/tests/run-kotlin.sh
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
kotlinc=${KOTLINC:-kotlinc}
jna=${JNA_JAR:?indiquer JNA_JAR (jna-5.x.jar)}
bindings=$("$root/crates/adzero-ffi/bindings.sh" debug | tail -1)
out="$root/target/kotlin-test"
mkdir -p "$out"
"$kotlinc" -nowarn -cp "$jna" -d "$out/test.jar" \
    "$bindings/kotlin/adzero/engine/adzero_ffi.kt" "$root/crates/adzero-ffi/tests/kotlin/Main.kt"
java -Djna.library.path="$root/target/debug" -cp "$out/test.jar:$jna:$(dirname "$kotlinc")/../lib/kotlin-stdlib.jar" MainKt
