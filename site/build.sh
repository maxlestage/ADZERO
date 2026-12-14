#!/bin/sh
# Site public d'ADZERO (PWA) : copie site/ dans DOSSIER avec la version du
# workspace et l'adresse publique, nomme le cache du service worker d'après
# le contenu, puis vérifie le résultat.
#
#   site/build.sh dist                      (SITE_URL pour une autre adresse)
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:?indiquer le dossier de sortie}
site_url=${SITE_URL:-https://maxlestage.github.io/ADZERO}
version=$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' "$root/Cargo.toml" | head -1)
rm -rf "$out"
mkdir -p "$out/icons"
for f in index.html 404.html offline.html style.css app.js manifest.webmanifest favicon.svg; do
    sed -e "s/{{VERSION}}/$version/g" -e "s|{{SITE_URL}}|$site_url|g" "$root/site/$f" > "$out/$f"
done
cp "$root"/site/icons/*.png "$out/icons/"
# Le cache change dès qu'un fichier change : le service worker se met à jour.
cache=$(cd "$out" && find . -type f -print | LC_ALL=C sort | xargs cat | sha256sum | cut -c1-12)
sed "s/{{CACHE}}/$version-$cache/" "$root/site/sw.js" > "$out/sw.js"
touch "$out/.nojekyll"

fail() { echo "site : $*" >&2; exit 1; }
! grep -n '{{' "$out"/*.html "$out"/*.js "$out/manifest.webmanifest" || fail "variable non remplacée"
# Aucune ressource chargée ailleurs que sur le site (liens <a> et adresse canonique permis).
! grep -nE '(src|srcset|href)="(https?:)?//' "$out"/*.html | grep -vE '<a |rel="canonical"' \
    || fail "ressource extérieure"
! grep -nE 'url\((https?:)?//|@import' "$out/style.css" || fail "ressource extérieure dans la feuille de style"
! grep -nE "(fetch|import|importScripts)\(['\"]https?:" "$out"/*.js || fail "ressource extérieure dans un script"
# Chaque ancre interne mène à une section.
for id in $(grep -o 'href="#[^"]*"' "$out/index.html" | sed 's/href="#\(.*\)"/\1/' | sort -u); do
    grep -q "id=\"$id\"" "$out/index.html" || fail "ancre #$id sans section"
done
# Chaque fichier cité (pages, manifeste, service worker) existe.
python3 - "$out" <<'PY' || fail "manifeste ou fichier cité absent"
import json, os, re, sys
out = sys.argv[1]
manifest = json.load(open(os.path.join(out, "manifest.webmanifest")))
cited = [i["src"] for i in manifest["icons"] + manifest["screenshots"]]
cited += [i["src"] for s in manifest["shortcuts"] for i in s.get("icons", [])]
for page in ("index.html", "offline.html"):
    cited += re.findall(r'(?:src|href)="((?:icons/|[a-z0-9-]+\.)[^"#:]*)"', open(os.path.join(out, page)).read())
cited += [p for p in re.findall(r"'([^']+)'", open(os.path.join(out, "sw.js")).read().split("PRECACHE = [")[1].split("]")[0]) if p != "./"]
missing = sorted({c for c in cited if not os.path.isfile(os.path.join(out, c))})
if missing:
    print("absents :", missing, file=sys.stderr)
    sys.exit(1)
PY
echo "site $version → $out (cache $version-$cache)"
