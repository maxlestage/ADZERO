#!/bin/sh
# Site public d'ADZERO : copie site/ dans DOSSIER avec la version du
# workspace, puis vérifie la page.
#
#   site/build.sh dist
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:?indiquer le dossier de sortie}
version=$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' "$root/Cargo.toml" | head -1)
rm -rf "$out"
mkdir -p "$out"
for f in index.html 404.html style.css favicon.svg; do
    sed "s/{{VERSION}}/$version/g" "$root/site/$f" > "$out/$f"
done
touch "$out/.nojekyll"

fail() { echo "site : $*" >&2; exit 1; }
! grep -n '{{' "$out"/*.html || fail "variable non remplacée"
# Aucune ressource chargée ailleurs que sur le site (liens <a> permis).
! grep -nE '(src|srcset|href)="(https?:)?//' "$out"/*.html | grep -v '<a ' || fail "ressource extérieure"
! grep -nE 'url\((https?:)?//|@import' "$out/style.css" || fail "ressource extérieure dans la feuille de style"
# Chaque ancre interne mène à une section.
for id in $(grep -o 'href="#[^"]*"' "$out/index.html" | sed 's/href="#\(.*\)"/\1/' | sort -u); do
    grep -q "id=\"$id\"" "$out/index.html" || fail "ancre #$id sans section"
done
echo "site $version → $out"
