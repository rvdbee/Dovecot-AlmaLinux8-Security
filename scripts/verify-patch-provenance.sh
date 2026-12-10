#!/usr/bin/env bash
# Bewijst de herkomst van de patches in deze repository:
#  - patches/debian/* moeten byte-identiek zijn aan debian/patches/* uit het
#    zojuist via de Debian-vertrouwensketen geverifieerde bronpakket;
#  - patches/debian/series.debian moet identiek zijn aan Debians series;
#  - patches/directadmin/* moeten byte-identiek zijn aan custombuild/patches/*
#    uit het officiële DirectAdmin-pakket (indien meegegeven).
# Gebruik: verify-patch-provenance.sh <repo-root> <debian-uitvoer> [directadmin-uitvoer]
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; DEB="$(cd "$2" && pwd)"; DA="${3:-}"
. "$ROOT/scripts/lib/annotate.sh"
fail=0
cmp -s "$ROOT/patches/debian/series.debian" "$DEB/debian/patches/series" \
  || { annotate error "Debian series wijkt af" "patches/debian/series.debian is niet gelijk aan debian/patches/series van de geverifieerde bron"; fail=1; }
for f in "$ROOT"/patches/debian/*.patch; do
  b="$(basename "$f")"
  if ! cmp -s "$f" "$DEB/debian/patches/$b"; then
    annotate error "Debian-patch wijkt af" "$b is niet byte-identiek aan de geverifieerde Debian-bron"; fail=1
  fi
done
# Alle actieve Debian-patches moeten in de repository aanwezig zijn
while read -r p; do
  case "$p" in ''|'#'*) continue;; esac
  [ -f "$ROOT/patches/debian/$p" ] || { annotate error "Debian-patch ontbreekt" "$p ontbreekt in patches/debian"; fail=1; }
done < "$DEB/debian/patches/series"
if [ -n "$DA" ] && [ -d "$DA/custombuild/patches" ]; then
  for f in "$ROOT"/patches/directadmin/*.patch; do
    b="$(basename "$f")"
    if [ -f "$DA/custombuild/patches/$b" ]; then
      cmp -s "$f" "$DA/custombuild/patches/$b" \
        || { annotate warning "DirectAdmin-patch gewijzigd" "$b verschilt van de actuele DirectAdmin-versie; beoordeel de wijziging"; }
    else
      annotate warning "DirectAdmin-patch verdwenen" "$b staat niet meer in het actuele DirectAdmin-pakket"
    fi
  done
fi
[ "$fail" -eq 0 ] || exit 1
msg="Alle $(find "$ROOT/patches/debian" -name '*.patch' | wc -l) Debian-patches en series.debian zijn byte-identiek aan de geverifieerde Debian-bron ($(sed -n 's/^DEBIAN_VERSION=//p' "$ROOT/sources/debian.env"))."
echo "$msg" > "$DEB/patch-provenance.txt"
annotate notice "Patchherkomst" "$msg"
