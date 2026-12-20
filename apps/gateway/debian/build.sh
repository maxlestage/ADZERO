#!/bin/sh
# Construit le paquet Debian de la passerelle ADZERO.
#
#   apps/gateway/debian/build.sh amd64|arm64 [BINAIRE]
#
# Sans BINAIRE, le programme est compilé avec cargo-zigbuild pour glibc 2.31
# (Debian 11, Ubuntu 20.04, Raspberry Pi OS bullseye et plus récents).
# Le paquet est écrit dans target/deb/.
set -eu

arch=${1:?usage : build.sh amd64|arm64 [BINAIRE]}
case "$arch" in
    amd64) triple=x86_64-unknown-linux-gnu ;;
    arm64) triple=aarch64-unknown-linux-gnu ;;
    *) echo "architecture inconnue : $arch (amd64 ou arm64)" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/../../.." && pwd)
here="$root/apps/gateway"
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml")
maintainer=${ADZERO_DEB_MAINTAINER:-"ADZERO <adzero@users.noreply.github.com>"}

binary=${2:-}
if [ -z "$binary" ]; then
    (cd "$root" && cargo zigbuild --release --locked -p adzero-cli --target "$triple.2.31")
    binary="$root/target/$triple/release/adzero"
fi
[ -x "$binary" ] || { echo "binaire introuvable : $binary" >&2; exit 1; }

out="$root/target/deb"
stage="$out/adzero_${version}_$arch"
rm -rf "$stage"
mkdir -p "$stage/DEBIAN"

install -D -m 0755 "$binary" "$stage/usr/bin/adzero"
install -D -m 0644 "$here/systemd/adzero.service" "$stage/usr/lib/systemd/system/adzero.service"
install -D -m 0644 "$here/systemd/adzero-upgrade.service" "$stage/usr/lib/systemd/system/adzero-upgrade.service"
install -D -m 0644 "$here/systemd/adzero-upgrade.timer" "$stage/usr/lib/systemd/system/adzero-upgrade.timer"
install -D -m 0644 "$here/systemd/adzero.sysusers" "$stage/usr/lib/sysusers.d/adzero.conf"
# Clé publique des publications : sans elle, la mise à jour automatique
# n'installe rien (rien ne pourrait être vérifié).
if [ -f "$root/keys/adzero.pub" ]; then
    install -D -m 0644 "$root/keys/adzero.pub" "$stage/usr/share/adzero/adzero.pub"
fi
install -D -m 0644 "$here/adzero.env" "$stage/etc/adzero/adzero.env"
install -D -m 0644 "$here/README.md" "$stage/usr/share/doc/adzero/README.md"
install -D -m 0644 "$root/documentation/api.md" "$stage/usr/share/doc/adzero/api.md"
install -D -m 0644 "$root/documentation/guide.md" "$stage/usr/share/doc/adzero/guide.md"
install -D -m 0644 "$here/debian/copyright" "$stage/usr/share/doc/adzero/copyright"
install -D -m 0644 "$root/licenses/THIRD-PARTY-gateway.txt" "$stage/usr/share/doc/adzero/THIRD-PARTY.txt"
gzip -9n -c "$root/CHANGELOG.md" > "$stage/usr/share/doc/adzero/CHANGELOG.md.gz"
# Le journal au format Debian renvoie au journal du projet.
date=$(date -R -u -d "@${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)}")
printf 'adzero (%s) stable; urgency=medium\n\n  * ADZERO %s : voir CHANGELOG.md.gz.\n\n -- %s  %s\n' \
    "$version" "$version" "$maintainer" "$date" | gzip -9n > "$stage/usr/share/doc/adzero/changelog.gz"
chmod 0644 "$stage/usr/share/doc/adzero/"*.gz
for script in postinst prerm postrm; do
    install -m 0755 "$here/debian/$script" "$stage/DEBIAN/$script"
done
echo /etc/adzero/adzero.env > "$stage/DEBIAN/conffiles"

size=$(du -sk --exclude=DEBIAN "$stage" | cut -f1)
cat > "$stage/DEBIAN/control" <<CONTROL
Package: adzero
Version: $version
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $size
Depends: libc6 (>= 2.30), systemd
Section: non-free/net
Priority: optional
Homepage: https://github.com/maxlestage/ADZERO
Description: passerelle DNS qui bloque publicités et traqueurs, en local
 ADZERO sert de DNS au réseau domestique : il bloque les domaines
 publicitaires et les traqueurs des listes choisies par l'utilisateur et
 transmet le reste au résolveur amont. Il protège aussi les appareils qui
 ne peuvent rien installer (téléviseurs connectés).
 .
 Tout reste sur la passerelle : aucun cloud, aucune donnée de visionnage.
 Les publicités insérées dans le flux vidéo ne sont jamais bloquées par le
 réseau, pour ne pas couper le programme.
CONTROL

dpkg-deb --root-owner-group -Zxz --build "$stage" "$out/adzero_${version}_$arch.deb" >/dev/null
rm -rf "$stage"
echo "$out/adzero_${version}_$arch.deb"
