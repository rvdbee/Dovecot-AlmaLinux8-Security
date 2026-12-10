#!/usr/bin/env bash
# Bepaalt via de ondertekende Debian-archieven (InRelease -> Sources) welke
# dovecot-bronversies er in trixie, trixie-updates, trixie-security, forky en
# sid staan. Draait in de vastgezette debian:trixie-container.
# Gebruik: debian-versions.sh <repo-root> <uitvoermap>
# Uitvoer: <uitvoermap>/debian-versions.txt met regels "<suite> <versie>".
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; OUT="$2"
# shellcheck source=/dev/null
. "$ROOT/sources/debian.env"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
export DEBIAN_FRONTEND=noninteractive
ARCHIVE_KEYRING="$(awk '/^Signed-By:/{print $2; exit}' /etc/apt/sources.list.d/debian.sources)"
[ -f "$ARCHIVE_KEYRING" ] || { echo "debian-archive-keyring ontbreekt"; exit 1; }
# Alleen bronindexen; geen binaire pakketten uit forky/sid.
cat >/etc/apt/sources.list.d/watch-src.sources <<SRC
Types: deb-src
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates forky sid
Components: main
Signed-By: ${ARCHIVE_KEYRING}

Types: deb-src
URIs: http://deb.debian.org/debian-security
Suites: trixie-security
Components: main
Signed-By: ${ARCHIVE_KEYRING}
SRC
apt-get update -q > "$OUT/apt-update.log" 2>&1 || { cat "$OUT/apt-update.log"; exit 1; }
# apt-get update faalt al bij een ongeldige handtekening; leg de controle vast.
for f in /var/lib/apt/lists/*InRelease; do
  printf '%s: ' "$(basename "$f")"
  gpgv --keyring "$ARCHIVE_KEYRING" "$f" 2>&1 | grep -oE 'Good signature from "[^"]*"' | head -1 || echo "GEEN geldige handtekening"
done > "$OUT/inrelease.txt" 2>/dev/null
cat "$OUT/inrelease.txt"
# madison-regels: "dovecot | <versie> | <uri> <suite>/main Sources"
apt-cache madison "$DEBIAN_SOURCE_PACKAGE" | awk -F'|' '/Sources/ {gsub(/ /,"",$2); split($3,a," "); split(a[2],b,"/"); print b[1], $2}' \
  | sort -u > "$OUT/debian-versions.txt"
cat "$OUT/debian-versions.txt"
[ -s "$OUT/debian-versions.txt" ] || { echo "geen versies gevonden"; exit 1; }
