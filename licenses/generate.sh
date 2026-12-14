#!/bin/sh
# Régénère les mentions des logiciels tiers (cargo-about).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
cargo about generate -m crates/adzero-cli/Cargo.toml licenses/notices.hbs -o licenses/THIRD-PARTY-gateway.txt
cargo about generate -m crates/adzero-ffi/Cargo.toml licenses/notices.hbs -o licenses/THIRD-PARTY-mobile.txt
