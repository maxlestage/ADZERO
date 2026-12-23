#!/bin/sh
# Site public d'ADZERO (PWA) : copie site/ dans DOSSIER avec la version du
# workspace et l'adresse publique, nomme le cache du service worker d'après
# le contenu, puis vérifie le résultat.
#
#   site/build.sh dist                      (SITE_URL pour une autre adresse)
#
# Les pages servies à n'importe quelle profondeur (404.html, offline.html)
# citent leurs fichiers par un chemin absolu, tiré de SITE_URL : /ADZERO/ sur
# GitHub Pages, / pour un domaine personnalisé.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:?indiquer le dossier de sortie}
site_url=${SITE_URL:-https://maxlestage.github.io/ADZERO}
site_url=${site_url%/}
case $site_url in
    http://?*|https://?*) ;;
    *) echo "site : SITE_URL doit commencer par http:// ou https:// ($site_url)" >&2; exit 1 ;;
esac
# Chemin de l'adresse, toujours terminé par / : https://a.example/ADZERO → /ADZERO/.
base_path=$(printf '%s\n' "$site_url" | sed -E 's|^https?://[^/]*||')/
version=$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' "$root/Cargo.toml" | head -1)
rm -rf "$out"
mkdir -p "$out/icons"
# Le pied de page (pied.html) est le même sur toutes les pages. {{HOME}} mène aux
# sections de l'accueil : rien sur l'accueil (simple ancre), son chemin ailleurs.
for f in index.html mentions-legales.html 404.html offline.html style.css app.js manifest.webmanifest favicon.svg; do
    home=$base_path
    [ "$f" != index.html ] || home=
    sed -e "/^{{FOOTER}}$/{" -e "r $root/site/pied.html" -e "d" -e "}" "$root/site/$f" \
        | sed -e "s|{{HOME}}|$home|g" -e "s/{{VERSION}}/$version/g" -e "s|{{SITE_URL}}|$site_url|g" -e "s|{{BASE_PATH}}|$base_path|g" \
        > "$out/$f"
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
# Chaque ancre mène à une section, sur la même page ou sur une autre. « #top »,
# sans élément de ce nom, est le haut de la page pour le navigateur.
for page in "$out"/*.html; do
    for link in $(grep -oE "href=\"($base_path[a-z0-9.-]*)?#[^\"]*\"" "$page" | sed 's/href="\(.*\)"/\1/' | sort -u); do
        id=${link#*#}
        case ${link%%#*} in
            '') target=$page ;;
            "$base_path") target=$out/index.html ;;
            *) target=$out/${link#"$base_path"}; target=${target%%#*} ;;
        esac
        [ "$id" = top ] || grep -q "id=\"$id\"" "$target" || fail "ancre $link sans section ($page)"
    done
done
! grep -n 'id="top"' "$out"/*.html || fail "id=\"top\" : « #top » ne mènerait plus en haut de la page"
# Chaque fichier cité (pages, manifeste, service worker) existe.
python3 - "$out" "$base_path" <<'PY' || fail "manifeste ou fichier cité absent"
import json, os, re, sys
out, base = sys.argv[1], sys.argv[2]
manifest = json.load(open(os.path.join(out, "manifest.webmanifest")))
cited = [i["src"] for i in manifest["icons"] + manifest["screenshots"]]
cited += [i["src"] for s in manifest["shortcuts"] for i in s.get("icons", [])]
for page in ("index.html", "mentions-legales.html", "offline.html", "404.html"):
    cited += re.findall(r'(?:src|href)="((?:icons/|[a-z0-9-]+\.)[^"#:]*)"', open(os.path.join(out, page)).read())
    # Chemins absolus : tous sous le chemin de SITE_URL.
    for link in re.findall(r'(?:src|href)="(/[^"#]*)"', open(os.path.join(out, page)).read()):
        if not link.startswith(base):
            print(page, ": chemin hors du site :", link, file=sys.stderr)
            sys.exit(1)
        if link != base:
            cited.append(link[len(base):])
cited += [p for p in re.findall(r"'([^']+)'", open(os.path.join(out, "sw.js")).read().split("PRECACHE = [")[1].split("]")[0]) if p != "./"]
missing = sorted({c for c in cited if not os.path.isfile(os.path.join(out, c))})
if missing:
    print("absents :", missing, file=sys.stderr)
    sys.exit(1)
PY
echo "site $version → $out (cache $version-$cache)"
