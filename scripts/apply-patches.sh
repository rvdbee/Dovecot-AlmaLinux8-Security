#!/usr/bin/env bash
# Past patches/series strikt toe op een bronboom in Debian-indeling
# (Dovecot core in de root, Pigeonhole in pigeonhole/).
#
# - Controleert eerst de SHA-256 van elke patch (patches/SHA256SUMS).
# - Controleert dat elke actieve patch uit Debians series óf in onze reeks
#   óf met reden in patches/excluded.txt staat (niets stilzwijgend overslaan).
# - patch --fuzz=0: elke afwijking in context laat de build falen.
# - Een mislukte patch stopt de build onmiddellijk.
#
# Gebruik: DA_DIR=<map van fetch.sh> apply-patches.sh <repo-root> <bronboom> <logmap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; TREE="$(cd "$2" && pwd)"; LOGDIR="$3"
P="$ROOT/patches"
mkdir -p "$LOGDIR"; LOGDIR="$(cd "$LOGDIR" && pwd)"
. "$ROOT/scripts/lib/annotate.sh"

# DirectAdmin-patches staan niet in de repository (licentie DirectAdmin); ze
# komen uit het officiële pakket dat scripts/directadmin/fetch.sh ophaalt en
# controleert (DA_DIR). Hier wordt een samengevoegde patchmap gemaakt, zodat
# ook die patches tegen patches/SHA256SUMS worden gecontroleerd.
PM="$(mktemp -d)"; trap 'rm -rf "$PM"' EXIT
cp -a "$P/." "$PM/"
mkdir -p "$PM/directadmin"
for f in $(sed -n 's#^[0-9a-f]\{64\}  directadmin/##p' "$P/SHA256SUMS"); do
  [ -n "${DA_DIR:-}" ] && [ -f "$DA_DIR/patches/$f" ] \
    || { annotate error "DirectAdmin-patch ontbreekt" "$f niet gevonden in DA_DIR/patches (scripts/directadmin/fetch.sh)"; exit 1; }
  cp "$DA_DIR/patches/$f" "$PM/directadmin/$f"
done
P="$PM"

( cd "$P" && sha256sum --check --strict --quiet SHA256SUMS ) \
  || { annotate error "Patchintegriteit" "SHA-256 van één of meer patches klopt niet met patches/SHA256SUMS"; exit 1; }

# Dekking van de Debian-reeks
missing=0
while read -r d; do
  case "$d" in ''|'#'*) continue;; esac
  if ! grep -qx "debian/$d" "$P/series" && ! grep -q "^debian/$d|" "$P/excluded.txt"; then
    annotate error "Debian-patch niet verwerkt" "debian/$d staat niet in patches/series en niet in patches/excluded.txt"
    missing=$((missing+1))
  fi
done < "$P/debian/series.debian"
[ "$missing" -eq 0 ] || exit 1

# Elke patch in de reeks moet in SHA256SUMS staan
while read -r s; do
  case "$s" in ''|'#'*) continue;; esac
  grep -q "  $s\$" "$P/SHA256SUMS" || { annotate error "Patch zonder checksum" "$s staat niet in patches/SHA256SUMS"; exit 1; }
done < "$P/series"

n=0; offsets=0
: > "$LOGDIR/applied.tsv"
while read -r s; do
  case "$s" in ''|'#'*) continue;; esac
  n=$((n+1))
  log="$LOGDIR/$(printf '%03d' "$n")-$(basename "$s").log"
  if ! patch -d "$TREE" -p1 --batch --forward --fuzz=0 --no-backup-if-mismatch < "$P/$s" > "$log" 2>&1; then
    cat "$log"
    annotate error "Patch mislukt: $s" "$(cat "$log")"
    exit 1
  fi
  if grep -q 'offset' "$log"; then offsets=$((offsets+1)); status=offset; else status=clean; fi
  printf '%d\t%s\t%s\t%s\n' "$n" "$s" "$status" "$(sha256sum "$P/$s" | cut -d' ' -f1)" >> "$LOGDIR/applied.tsv"
done < "$P/series"
# Geen .rej/.orig-restanten toegestaan
if find "$TREE" \( -name '*.rej' -o -name '*.orig' \) | grep -q .; then
  annotate error "Patchrestanten" "Er zijn .rej/.orig-bestanden ontstaan"; exit 1
fi
echo "Toegepast: $n patches ($offsets met regelverschuiving, 0 met fuzz)."
annotate notice "Patches toegepast" "$n patches toegepast zonder fuzz ($offsets met alleen regelverschuiving)."
