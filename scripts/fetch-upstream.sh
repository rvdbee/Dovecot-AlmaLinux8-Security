#!/usr/bin/env bash
# Downloadt en verifieert de upstream-tarballs van Dovecot en Pigeonhole.
# Faalt hard bij elke afwijking. Gebruik: fetch-upstream.sh <repo-root> <uitvoermap>
#
# Controles:
#  1. Ondertekeningssleutel: SHA-512 van het sleutelbestand en vingerafdruk
#     moeten overeenkomen met de vastgelegde waarden (onafhankelijk bevestigd).
#  2. OpenPGP-handtekening (.sig) op elke tarball met uitsluitend die sleutel.
#  3. SHA-512 van elke tarball tegen een onafhankelijke derde bron (Alpine).
#  4. SHA-256 tegen sources/sha256sums.lock wanneer aanwezig.
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; OUT="$2"
. "$ROOT/sources/upstream.env"
. "$ROOT/scripts/lib/annotate.sh"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
CURL=(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 4 --retry-delay 5 --max-time 300)

fail() { annotate error "Bronverificatie mislukt" "$*"; exit 1; }

"${CURL[@]}" -o "$OUT/dovecot-key.asc" "$DOVECOT_KEY_URL"
echo "$DOVECOT_KEY_SHA512  $OUT/dovecot-key.asc" | sha512sum -c --quiet - \
  || fail "SHA-512 van $DOVECOT_KEY_URL wijkt af van de vastgelegde waarde"

export GNUPGHOME="$OUT/gnupg"; mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
gpg --batch --quiet --import "$OUT/dovecot-key.asc"
FPRS="$(gpg --batch --with-colons --fingerprint | awk -F: '/^fpr:/{print $10}')"
echo "$FPRS" | grep -qx "$DOVECOT_KEY_FPR" || fail "Vingerafdruk $DOVECOT_KEY_FPR niet gevonden in sleutelbestand"
gpg --batch --export "$DOVECOT_KEY_FPR" > "$OUT/dovecot-key.gpg"

verify_one() {
  local name="$1" url="$2" alpine="$3"
  "${CURL[@]}" -o "$OUT/$name" "$url"
  "${CURL[@]}" -o "$OUT/$name.sig" "$url.sig"
  gpgv --keyring "$OUT/dovecot-key.gpg" "$OUT/$name.sig" "$OUT/$name" 2>"$OUT/$name.gpgv" \
    || { cat "$OUT/$name.gpgv"; fail "OpenPGP-handtekening ongeldig voor $name"; }
  echo "$alpine  $OUT/$name" | sha512sum -c --quiet - \
    || fail "SHA-512 van $name wijkt af van onafhankelijke referentie (Alpine)"
  if [ -s "$ROOT/sources/sha256sums.lock" ] && grep -q " $name\$" "$ROOT/sources/sha256sums.lock"; then
    ( cd "$OUT" && grep " $name\$" "$ROOT/sources/sha256sums.lock" | sha256sum -c --quiet - ) \
      || fail "SHA-256 van $name wijkt af van sources/sha256sums.lock"
  fi
}

verify_one "$DOVECOT_TARBALL" "$DOVECOT_URL" "$DOVECOT_SHA512_ALPINE"
verify_one "$PIGEONHOLE_TARBALL" "$PIGEONHOLE_URL" "$PIGEONHOLE_SHA512_ALPINE"

{
  echo "# Upstream-bronverificatie"
  echo
  echo "Sleutel: \`$DOVECOT_KEY_FPR\` (SHA-512 sleutelbestand klopt)"
  echo
  for n in "$DOVECOT_TARBALL" "$PIGEONHOLE_TARBALL"; do
    echo "## $n"
    echo '```'
    grep -E 'Good signature|using|Signature made' "$OUT/$n.gpgv"
    echo "sha256 $(sha256sum "$OUT/$n" | cut -d' ' -f1)"
    echo "sha512 $(sha512sum "$OUT/$n" | cut -d' ' -f1)"
    echo '```'
  done
} > "$OUT/verification.md"
( cd "$OUT" && sha256sum "$DOVECOT_TARBALL" "$PIGEONHOLE_TARBALL" ) > "$OUT/sha256sums.txt"
annotate_file notice "Upstream verificatie" "$OUT/verification.md"
summary < "$OUT/verification.md"
