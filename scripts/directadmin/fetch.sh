#!/usr/bin/env bash
# Haalt de DirectAdmin-bestanden op die de build en de tests nodig hebben,
# rechtstreeks uit het officiële DirectAdmin-pakket. Deze bestanden staan niet
# in de repository: de licentie van DirectAdmin staat het verspreiden van
# kopieën niet toe (zie docs/supply-chain.md, Licenties). Ze worden ook nooit
# als (openbaar) workflow-artifact geüpload.
#
# Controles:
#  1. het pakket van de vastgezette commit (directadmin/pin.env) moet de
#     vastgelegde SHA-256 hebben;
#  2. elk bestand uit directadmin/SHA256SUMS moet byte-identiek zijn.
# Is het vastgezette pakket niet meer te downloaden (DirectAdmin bewaart oude
# versies niet altijd), dan wordt het actuele pakket gebruikt, maar alleen als
# alle bestanden uit directadmin/SHA256SUMS daarin byte-identiek zijn; dat
# wordt als waarschuwing gemeld.
#
# Uitvoer (<uitvoermap>, indeling zoals custombuild/ in het pakket):
#   configure/{dovecot,exim,roundcube,maildirlock,systemd,logrotate}/...
#   patches/dovecot-*.patch, patches/exim*.patch
#   versions.txt
#   .verified   (commit en pakket-SHA-256; volgende aanroepen controleren alleen)
#
# Gebruik: fetch.sh <repo-root> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; OUT="$2"
. "$ROOT/directadmin/pin.env"
. "$ROOT/scripts/lib/annotate.sh"
SUMS="$ROOT/directadmin/SHA256SUMS"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
CURL=(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 4 --retry-delay 5 --max-time 600)

fail() { annotate error "DirectAdmin-bestanden" "$*"; exit 1; }
verify_files() { ( cd "$1" && sha256sum --check --strict --quiet "$SUMS" ); }

# Al opgehaald en gecontroleerd? Dan alleen opnieuw controleren.
if [ -f "$OUT/.verified" ]; then
  verify_files "$OUT" || fail "bestanden in $OUT wijken af van directadmin/SHA256SUMS"
  echo "DirectAdmin-bestanden aanwezig en gecontroleerd ($(cat "$OUT/.verified"))."
  exit 0
fi

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pkg="directadmin_${DA_COMMIT}_linux_amd64.tar.gz"
used="$DA_COMMIT"
if "${CURL[@]}" -o "$T/$pkg" "$DA_DOWNLOAD_BASE/$pkg"; then
  got="$(sha256sum "$T/$pkg" | cut -d' ' -f1)"
  [ "$got" = "$DA_PACKAGE_SHA256" ] \
    || fail "SHA-256 van $pkg is $got, verwacht $DA_PACKAGE_SHA256 (directadmin/pin.env)"
  echo "Pakket $pkg: SHA-256 klopt ($got)."
else
  # Terugval: actueel pakket, alleen met byte-identieke bestanden.
  txt="$(dig +short -t txt current-version.directadmin.com 2>/dev/null || true)"
  used="$(printf '%s' "$txt" | sed -n 's/.*commit=\([0-9a-f]\{40\}\).*/\1/p' | head -1)"
  [ -n "$used" ] || fail "$pkg niet beschikbaar en geen actuele versie gevonden (DNS TXT current-version.directadmin.com)"
  pkg="directadmin_${used}_linux_amd64.tar.gz"
  "${CURL[@]}" -o "$T/$pkg" "$DA_DOWNLOAD_BASE/$pkg" || fail "ook het actuele pakket $pkg is niet te downloaden"
  got="$(sha256sum "$T/$pkg" | cut -d' ' -f1)"
  annotate warning "DirectAdmin-pakket" "Vastgezet pakket (commit $DA_COMMIT) niet meer beschikbaar; actueel pakket $used (SHA-256 $got) gebruikt. Alle bestanden worden tegen directadmin/SHA256SUMS gecontroleerd; werk directadmin/pin.env bij na beoordeling."
fi
echo "Pakketgrootte: $(stat -c %s "$T/$pkg") bytes"

mkdir -p "$T/x"
tar -xzf "$T/$pkg" -C "$T/x"
CB="$(find "$T/x" -type d -name custombuild -print -quit)"
[ -n "$CB" ] || fail "geen custombuild-map in $pkg"
[ -f "$CB/versions.txt" ] || fail "geen custombuild/versions.txt in $pkg"

# Alleen wat de tests en de build gebruiken.
( cd "$CB"
  for d in configure/dovecot configure/exim configure/roundcube configure/maildirlock; do
    [ -d "$d" ] && find "$d" -type f -print0
  done
  for f in configure/systemd/dovecot.service configure/systemd/exim.service \
           configure/logrotate/dovecot configure/logrotate/exim versions.txt; do
    [ -f "$f" ] && printf '%s\0' "$f"
  done
  find patches -maxdepth 1 -type f \( -name 'dovecot-*.patch' -o -name 'exim*.patch' \) -print0
) | ( cd "$CB" && xargs -0 cp --parents -t "$OUT" )

verify_files "$OUT" || fail "bestanden uit $pkg wijken af van directadmin/SHA256SUMS; beoordeel de wijziging van DirectAdmin voordat de lijst wordt bijgewerkt"
# Checksums van alle opgehaalde bestanden in het log (geen inhoud), zodat
# wijzigingen in bestanden buiten directadmin/SHA256SUMS ook zichtbaar zijn.
echo "::group::Opgehaalde DirectAdmin-bestanden (SHA-256)"
( cd "$OUT" && find . -type f ! -name .verified -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum )
echo "::endgroup::"
echo "DirectAdmin ${DA_VERSION} (commit ${used}), pakket-SHA-256 ${got}" > "$OUT/.verified"
echo "DirectAdmin-bestanden opgehaald en gecontroleerd: $(cat "$OUT/.verified")."
