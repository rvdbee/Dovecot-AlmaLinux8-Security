#!/usr/bin/env bash
# Inventariseert wat DirectAdmin CustomBuild officieel publiceert voor Dovecot:
#  - het actuele DirectAdmin-pakket (bevat custombuild/: build-script,
#    versions.txt, configure/dovecot/*, patches/*)
#  - de bronarchieven en patches op files.directadmin.com
# DirectAdmin publiceert geen handtekeningen; we leggen SHA-256 vast en
# vergelijken de tarballs met de OpenPGP-geverifieerde upstream-tarballs.
# Gebruik: directadmin-source.sh <repo-root> <uitvoermap> [upstream-map]
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; OUT="$2"; UP="${3:-}"
. "$ROOT/scripts/lib/annotate.sh"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
CURL=(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --retry-delay 5 --max-time 600)
REPORT="$OUT/report.md"
echo "# DirectAdmin CustomBuild-inventarisatie ($(date -u +%FT%TZ))" > "$REPORT"

# 1. Actuele DirectAdmin-commit (zelfde methode als het officiële setup.sh)
TXT="$(dig +short -t txt current-version.directadmin.com 2>/dev/null || true)"
COMMIT="$(printf '%s' "$TXT" | sed -n 's/.*commit=\([0-9a-f]*\).*/\1/p' | head -1)"
echo "- current-version TXT: \`$TXT\`" >> "$REPORT"
if [ -n "$COMMIT" ]; then
  FILE="directadmin_${COMMIT}_linux_amd64.tar.gz"
  if "${CURL[@]}" -o "$OUT/$FILE" "https://download.directadmin.com/$FILE"; then
    echo "- pakket: \`$FILE\` sha256 \`$(sha256sum "$OUT/$FILE" | cut -d' ' -f1)\`" >> "$REPORT"
    mkdir -p "$OUT/da"
    tar -xzf "$OUT/$FILE" -C "$OUT/da"
    tar -tzvf "$OUT/$FILE" > "$OUT/package-listing.txt"
    # Alle bestanden in het pakket die naar Dovecot/Pigeonhole verwijzen
    grep -rlaiE 'pigeonhole|dovecot-[0-9]' "$OUT/da" | sed "s#$OUT/da/##" | sort > "$OUT/files-mentioning-dovecot.txt" || true
    # CustomBuild-logica zit in de directadmin-binary; leg de Dovecot-gerelateerde
    # tekenreeksen vast (download-URL's, patchnamen, configure-aanroepen).
    DABIN="$(find "$OUT/da" -maxdepth 2 -type f -name directadmin | head -1)"
    if [ -n "$DABIN" ]; then
      # Go-binaries plakken tekenreeksen aaneen; neem daarom vaste context rond elke treffer.
      LC_ALL=C grep -aoE '[[:print:]]{0,240}([Dd]ovecot|[Pp]igeonhole|maildirlock|managesieve|custom_versions)[[:print:]]{0,240}' "$DABIN" \
        | sort -u | head -5000 > "$OUT/directadmin-strings.txt" || true
      echo "- directadmin-binary: sha256 \`$(sha256sum "$DABIN" | cut -d' ' -f1)\`, $(wc -l < "$OUT/directadmin-strings.txt") Dovecot-gerelateerde tekenreeksen" >> "$REPORT"
    fi
    CB="$(find "$OUT/da" -type d -name custombuild | head -1)"
    echo "- custombuild-map: \`${CB#"$OUT"/}\`" >> "$REPORT"
    if [ -n "$CB" ]; then
      mkdir -p "$OUT/custombuild"
      ( cd "$CB" && find . \( -ipath '*dovecot*' -o -ipath '*pigeonhole*' -o -name 'versions*.txt' -o -path ./build -o -name 'options.conf*' -o -ipath '*exim*' -o -ipath '*roundcube*' \) -type f -print0 \
          | xargs -0 -I{} cp --parents {} "$OUT/custombuild/" )
      {
        echo; echo "## Dovecot-gerelateerde bestanden in custombuild"; echo '```'
        ( cd "$OUT/custombuild" && find . -type f | sort | xargs sha256sum )
        echo '```'
        echo; echo "## versions.txt (dovecot/pigeonhole)"; echo '```'
        grep -rhiE 'dovecot|pigeonhole' "$OUT"/custombuild/versions*.txt 2>/dev/null || true
        echo '```'
      } >> "$REPORT"
      # Bouwfunctie voor dovecot uit het build-script
      if [ -f "$OUT/custombuild/build" ]; then
        awk '/^doDovecot\(\)|^dovecot_build|^doDovecot ?\(/{p=1} p{print} p&&/^}/{exit}' "$OUT/custombuild/build" > "$OUT/build-dovecot-function.sh" || true
        grep -n -iE 'dovecot.*patch|patch.*dovecot|configure\.dovecot|pigeonhole' "$OUT/custombuild/build" > "$OUT/build-dovecot-grep.txt" || true
      fi
    fi
  else
    echo "- pakket \`$FILE\` NIET downloadbaar" >> "$REPORT"
  fi
else
  echo "- geen commit gevonden in TXT-record" >> "$REPORT"
fi

# 2. Bestanden op files.directadmin.com
BASE=https://files.directadmin.com/services/custombuild
{
  echo; echo "## files.directadmin.com"; echo '| bestand | resultaat | sha256 |'; echo '|---|---|---|'
} >> "$REPORT"
mkdir -p "$OUT/files"
for f in dovecot-2.4.1-4.tar.gz dovecot-pigeonhole-2.4.1-4.tar.gz \
         patches/dovecot-2.4.2-min-lua-version.patch patches/dovecot-maildirlock.patch patches/dovecot-log-pid.patch \
         versions.txt; do
  dst="$OUT/files/$(basename "$f")"
  if "${CURL[@]}" -o "$dst" "$BASE/$f" 2>/dev/null; then
    echo "| $f | ok | \`$(sha256sum "$dst" | cut -d' ' -f1)\` |" >> "$REPORT"
  else
    echo "| $f | niet beschikbaar | |" >> "$REPORT"; rm -f "$dst"
  fi
done

# 3. Vergelijking met geverifieerde upstream-tarballs
if [ -n "$UP" ] && [ -d "$UP" ]; then
  echo; echo "## Vergelijking met OpenPGP-geverifieerde upstream" >> "$REPORT"
  for t in dovecot-2.4.1-4.tar.gz dovecot-pigeonhole-2.4.1-4.tar.gz; do
    if [ -f "$OUT/files/$t" ] && [ -f "$UP/$t" ]; then
      if cmp -s "$OUT/files/$t" "$UP/$t"; then
        echo "- $t: **byte-identiek** aan upstream" >> "$REPORT"
      else
        echo "- $t: **WIJKT AF** van upstream" >> "$REPORT"
        annotate warning "DirectAdmin-tarball wijkt af" "$t van files.directadmin.com is niet identiek aan de ondertekende upstream-tarball"
      fi
    fi
  done >> "$REPORT"
fi

annotate_file notice "DirectAdmin inventaris" "$REPORT"
for f in "$OUT/build-dovecot-function.sh" "$OUT/build-dovecot-grep.txt"; do
  [ -s "$f" ] && annotate_file notice "DA $(basename "$f")" "$f"
done
summary < "$REPORT"
cat "$REPORT"
paths=(report.md)
for d in custombuild files directadmin-strings.txt package-listing.txt files-mentioning-dovecot.txt; do [ -e "$OUT/$d" ] && paths+=("$d"); done
# geen tarballs in de bundel (die zijn identiek gecontroleerd met upstream)
dump_bundle directadmin "$OUT" --exclude='*.tar.gz' "${paths[@]}"
