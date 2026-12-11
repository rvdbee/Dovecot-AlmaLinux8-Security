#!/usr/bin/env bash
# Neemt de patches van een geverifieerde Debian-bron over in patches/debian/
# en meldt wat er in patches/series met de hand moet worden aangepast.
#
# Invoer is de uitvoer van scripts/inventory/debian-source.sh (bijvoorbeeld
# het artifact 'inventory-debian' van de workflow Broninventarisatie, gedraaid
# met de nieuwe versie). Dat script faalt bij een ongeldige handtekening, dus
# een volledige uitvoermap betekent een geverifieerde bron.
#
# Wijzigt alleen de werkmap. Opnemen gebeurt via een pull request met review
# en een groene run van 'Build en test' (zie docs/onderhoud.md).
# Gebruik: import-debian-patches.sh <repo-root> <debian-uitvoer>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; DEB="$(cd "$2" && pwd)"
P="$ROOT/patches"; SRC="$DEB/debian/patches"
[ -f "$DEB/verification.md" ] && [ -f "$SRC/series" ] || { echo "geen geverifieerde Debian-uitvoer in $DEB" >&2; exit 1; }

active() { grep -vE '^\s*(#|$)' "$1" | awk '{print $1}'; }

rm -f "$P"/debian/*.patch
while read -r p; do
  install -D -m 0644 "$SRC/$p" "$P/debian/$p"
done < <(active "$SRC/series")
cp "$SRC/series" "$P/debian/series.debian"

echo "== Nieuw in Debian, nog niet in patches/series of patches/excluded.txt:"
new=0
while read -r p; do
  if ! grep -qx "debian/$p" "$P/series" && ! grep -q "^debian/$p|" "$P/excluded.txt"; then
    echo "  debian/$p"; new=$((new+1))
  fi
done < <(active "$SRC/series")
echo "== In patches/series maar niet meer in Debian:"
gone=0
while read -r p; do
  case "$p" in debian/*) ;; *) continue;; esac
  if ! active "$SRC/series" | grep -qx "${p#debian/}"; then echo "  $p"; gone=$((gone+1)); fi
done < <(active "$P/series")

# DirectAdmin-patches staan niet in de repository; hun vastgelegde checksums
# blijven ongewijzigd staan (zie scripts/directadmin/fetch.sh).
( cd "$P" && { { grep '  directadmin/' SHA256SUMS
                 find debian tests upstream -type f -name '*.patch' -print0 | xargs -0 sha256sum; } | LC_ALL=C sort -k2
               sha256sum debian/series.debian; } ) > "$P/SHA256SUMS.new"
mv "$P/SHA256SUMS.new" "$P/SHA256SUMS"

cat <<TXT

Klaar: $new nieuwe en $gone vervallen patches.
Vervolgstappen (docs/onderhoud.md):
  1. Nieuwe patches op Debians volgorde in patches/series zetten, met CVE-commentaar.
  2. security/cves.json aanvullen (CVE, ernst, blootstelling DA01) en
     scripts/report/render.py uitvoeren.
  3. BUILD_REVISION in build/build.env ophogen; DEBIAN_VERSION/DEBIAN_ADVISORY in
     sources/debian.env bijwerken.
  4. Pull request openen; 'Build en test' moet volledig groen zijn.
TXT
