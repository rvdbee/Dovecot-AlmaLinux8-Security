#!/usr/bin/env bash
# Haalt het Debian-bronpakket op en verifieert de volledige vertrouwensketen:
#   Debian archive keyring -> InRelease (OpenPGP) -> Sources (SHA256)
#   -> .dsc (SHA256 + OpenPGP-handtekening uploader) -> tarballs (SHA256).
# Draait in een officiële debian:trixie-container (vastgezet op digest).
# Gebruik: debian-source.sh <repo-root> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; OUT="$2"
# shellcheck source=/dev/null
. "$ROOT/sources/debian.env"
# De Security-watch kan een nieuwere revisie laten verifiëren en proefsgewijs
# laten toepassen zonder de vastgelegde versie te wijzigen.
if [ -n "${DEBIAN_VERSION_OVERRIDE:-}" ]; then
  case "$DEBIAN_VERSION_OVERRIDE" in
    *[!0-9A-Za-z.+:~-]*) echo "ongeldige versie: $DEBIAN_VERSION_OVERRIDE" >&2; exit 2;;
  esac
  DEBIAN_VERSION="$DEBIAN_VERSION_OVERRIDE"; DEBIAN_ADVISORY="(nieuwe revisie, nog niet beoordeeld)"
fi
. "$ROOT/scripts/lib/annotate.sh"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
export DEBIAN_FRONTEND=noninteractive

# Alleen bronnen uit het officiële archief; HTTP is hier gebruikelijk voor apt
# omdat de integriteit via de ondertekende InRelease-bestanden loopt.
# debian:trixie levert de archiefsleutels als .pgp (oudere images: .gpg)
# Gebruik exact dezelfde waarde als de basisbronnen van het image (apt weigert
# afwijkende Signed-By-waarden voor dezelfde bron).
ARCHIVE_KEYRING="$(awk '/^Signed-By:/{print $2; exit}' /etc/apt/sources.list.d/debian.sources)"
[ -f "$ARCHIVE_KEYRING" ] || { echo "debian-archive-keyring ontbreekt"; exit 1; }
cat >/etc/apt/sources.list.d/deb-src.sources <<SRC
Types: deb-src
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: ${ARCHIVE_KEYRING}

Types: deb-src
URIs: http://deb.debian.org/debian-security
Suites: trixie-security
Components: main
Signed-By: ${ARCHIVE_KEYRING}
SRC
apt-get update -q
apt-get install -y -q --no-install-recommends dpkg-dev debian-keyring gpgv xz-utils quilt patchutils ca-certificates >/dev/null

{
  echo "# Debian-bronverificatie"
  echo
  echo "Pakket: \`$DEBIAN_SOURCE_PACKAGE\` versie \`$DEBIAN_VERSION\` ($DEBIAN_ADVISORY)"
  echo
  echo "## InRelease-handtekeningen"
  for f in /var/lib/apt/lists/*InRelease; do
    echo "### $(basename "$f")"
    echo '```'
    grep -m1 '^Date:' "$f" || true
    gpgv --keyring "$ARCHIVE_KEYRING" "$f" 2>&1 | grep -E 'Good signature|using|Signature made' || true
    echo '```'
  done
  echo
  echo "## Beschikbare versies in de archieven"
  echo '```'
  apt-cache showsrc "$DEBIAN_SOURCE_PACKAGE" | grep -E '^(Version|Package):' | paste - - | sort -u
  echo '```'
} > "$OUT/verification.md"

mkdir -p "$OUT/dsc"; chown _apt "$OUT/dsc" 2>/dev/null || true
( cd "$OUT/dsc" && apt-get source -q --download-only "${DEBIAN_SOURCE_PACKAGE}=${DEBIAN_VERSION}" )

DSC="$(ls "$OUT"/dsc/*.dsc)"
{
  echo
  echo "## Handtekening van de uploader op de .dsc"
  echo '```'
  KR=()
  for k in /usr/share/keyrings/debian-keyring /usr/share/keyrings/debian-maintainers /usr/share/keyrings/debian-nonupload; do
    for e in pgp gpg; do [ -f "$k.$e" ] && KR+=(--keyring "$k.$e"); done
  done
  gpgv "${KR[@]}" "$DSC" 2>&1 || { echo "HANDTEKENING ONGELDIG"; exit 1; }
  echo '```'
  echo
  echo "## SHA-256 van de bronbestanden (door apt tegen Sources gecontroleerd)"
  echo '```'
  ( cd "$OUT/dsc" && sha256sum ./* )
  echo '```'
} >> "$OUT/verification.md"

# Uitpakken met verplichte geldige handtekening.
( cd "$OUT" && dpkg-source --require-valid-signature -x "$DSC" src >/dev/null )
cp -a "$OUT/src/debian" "$OUT/debian"

# Overzicht van alle patches met hun herkomstkoppen (DEP-3).
{
  echo "# Debian patches (volgorde uit debian/patches/series)"
  echo
  n=0
  while read -r p; do
    case "$p" in ''|'#'*) continue;; esac
    n=$((n+1))
    f="$OUT/debian/patches/$p"
    echo "## $n. $p"
    echo '```'
    # DEP-3 header: alles tot de eerste diff-regel
    awk '/^(---|diff |Index: )/{exit} {print}' "$f" | head -40
    echo '```'
    echo "Bestanden:"
    lsdiff --strip=1 "$f" | sed 's/^/- /'
    echo
  done < "$OUT/debian/patches/series"
} > "$OUT/patches.md"

head -n 200 "$OUT/debian/changelog" > "$OUT/changelog-head.txt"

annotate notice "Debian series ($DEBIAN_VERSION)" "$(cat "$OUT/debian/patches/series")"
annotate_file notice "Debian verificatie" "$OUT/verification.md" 30000
annotate_file notice "Debian changelog (begin)" "$OUT/changelog-head.txt" 60000
summary < "$OUT/verification.md"
summary < "$OUT/patches.md"
cat "$OUT/verification.md" "$OUT/patches.md"
DEBTAR="$(cd "$OUT" && ls dsc/*.debian.tar.*)"
dump_bundle debian "$OUT" "dsc/$(basename "$DSC")" "$DEBTAR" verification.md patches.md
