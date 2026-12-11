#!/usr/bin/env bash
# Inventariseert wat DirectAdmin CustomBuild officieel publiceert voor Dovecot:
#  - het actuele DirectAdmin-pakket (bevat custombuild/: build-script,
#    versions.txt, configure/dovecot/*, patches/*)
#  - de bronarchieven en patches op files.directadmin.com
# DirectAdmin publiceert geen handtekeningen; we leggen SHA-256 vast en
# vergelijken de tarballs met de OpenPGP-geverifieerde upstream-tarballs.
#
# De licentie van DirectAdmin staat geen kopieën toe: bestanden uit het pakket
# blijven in $OUT/local/ op de runner en komen nooit in een artifact, een
# bundel of het log. Gedeeld worden alleen het rapport en summary.json
# (versieregels en SHA-256 per bestand).
# Gebruik: directadmin-source.sh <repo-root> <uitvoermap> [upstream-map]
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; OUT="$2"; UP="${3:-}"
. "$ROOT/scripts/lib/annotate.sh"
mkdir -p "$OUT/local"; OUT="$(cd "$OUT" && pwd)"
CURL=(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --retry-delay 5 --max-time 600)
REPORT="$OUT/report.md"
echo "# DirectAdmin CustomBuild-inventarisatie ($(date -u +%FT%TZ))" > "$REPORT"

# 1. Actuele DirectAdmin-commit (zelfde methode als het officiële setup.sh)
TXT="$(dig +short -t txt current-version.directadmin.com 2>/dev/null || true)"
COMMIT="$(printf '%s' "$TXT" | sed -n 's/.*commit=\([0-9a-f]*\).*/\1/p' | head -1)"
echo "- current-version TXT: \`$TXT\`" >> "$REPORT"
if [ -n "$COMMIT" ]; then
  FILE="directadmin_${COMMIT}_linux_amd64.tar.gz"
  if "${CURL[@]}" -o "$OUT/local/$FILE" "https://download.directadmin.com/$FILE"; then
    echo "- pakket: \`$FILE\` sha256 \`$(sha256sum "$OUT/local/$FILE" | cut -d' ' -f1)\`" >> "$REPORT"
    mkdir -p "$OUT/local/da"
    tar -xzf "$OUT/local/$FILE" -C "$OUT/local/da"
    tar -tzvf "$OUT/local/$FILE" > "$OUT/package-listing.txt"
    # Alle bestanden in het pakket die naar Dovecot/Pigeonhole verwijzen
    grep -rlaiE 'pigeonhole|dovecot-[0-9]' "$OUT/local/da" | sed "s#$OUT/local/da/##" | sort > "$OUT/files-mentioning-dovecot.txt" || true
    # CustomBuild-logica zit in de directadmin-binary; leg de Dovecot-gerelateerde
    # tekenreeksen vast (download-URL's, patchnamen, configure-aanroepen).
    DABIN="$(find "$OUT/local/da" -maxdepth 2 -type f -name directadmin | head -1)"
    if [ -n "$DABIN" ]; then
      # Go-binaries plakken tekenreeksen aaneen; neem daarom vaste context rond elke treffer.
      LC_ALL=C grep -aoE '[[:print:]]{0,240}([Dd]ovecot|[Pp]igeonhole|maildirlock|managesieve|custom_versions)[[:print:]]{0,240}' "$DABIN" \
        | sort -u | head -5000 > "$OUT/local/directadmin-strings.txt" || true
      echo "- directadmin-binary: sha256 \`$(sha256sum "$DABIN" | cut -d' ' -f1)\`, $(wc -l < "$OUT/local/directadmin-strings.txt") Dovecot-gerelateerde tekenreeksen" >> "$REPORT"
    fi
    CB="$(find "$OUT/local/da" -type d -name custombuild | head -1)"
    echo "- custombuild-map: \`${CB#"$OUT"/local/}\`" >> "$REPORT"
    if [ -n "$CB" ]; then
      mkdir -p "$OUT/local/custombuild"
      ( cd "$CB" && find . \( -ipath '*dovecot*' -o -ipath '*pigeonhole*' -o -name 'versions*.txt' -o -path ./build -o -name 'options.conf*' -o -ipath '*exim*' -o -ipath '*roundcube*' \) -type f -print0 \
          | xargs -0 -I{} cp --parents {} "$OUT/local/custombuild/" )
      {
        echo; echo "## Dovecot-gerelateerde bestanden in custombuild"; echo '```'
        ( cd "$OUT/local/custombuild" && find . -type f | sort | xargs sha256sum )
        echo '```'
        echo; echo "## versions.txt (dovecot/pigeonhole)"; echo '```'
        grep -rhiE 'dovecot|pigeonhole' "$OUT"/local/custombuild/versions*.txt 2>/dev/null || true
        echo '```'
      } >> "$REPORT"
      # Bouwfunctie voor dovecot uit het build-script
      if [ -f "$OUT/local/custombuild/build" ]; then
        awk '/^doDovecot\(\)|^dovecot_build|^doDovecot ?\(/{p=1} p{print} p&&/^}/{exit}' "$OUT/local/custombuild/build" > "$OUT/local/build-dovecot-function.sh" || true
        grep -n -iE 'dovecot.*patch|patch.*dovecot|configure\.dovecot|pigeonhole' "$OUT/local/custombuild/build" > "$OUT/local/build-dovecot-grep.txt" || true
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
mkdir -p "$OUT/local/files"
for f in dovecot-2.4.1-4.tar.gz dovecot-pigeonhole-2.4.1-4.tar.gz \
         patches/dovecot-2.4.2-min-lua-version.patch patches/dovecot-maildirlock.patch patches/dovecot-log-pid.patch \
         versions.txt; do
  dst="$OUT/local/files/$(basename "$f")"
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
    if [ -f "$OUT/local/files/$t" ] && [ -f "$UP/$t" ]; then
      if cmp -s "$OUT/local/files/$t" "$UP/$t"; then
        echo "- $t: **byte-identiek** aan upstream" >> "$REPORT"
      else
        echo "- $t: **WIJKT AF** van upstream" >> "$REPORT"
        annotate warning "DirectAdmin-tarball wijkt af" "$t van files.directadmin.com is niet identiek aan de ondertekende upstream-tarball"
      fi
    fi
  done >> "$REPORT"
fi

# Samenvatting voor de Security-watch: alleen versieregels en checksums.
python3 -I - "$OUT/local/custombuild" "$OUT/summary.json" "${COMMIT:-}" <<'PY2'
import hashlib, json, os, re, sys
cb, out, commit = sys.argv[1:4]
files = {}
for dp, _, fs in os.walk(cb):
    for fn in fs:
        p = os.path.join(dp, fn); rel = os.path.relpath(p, cb)
        if rel.startswith(("configure/dovecot/", "patches/dovecot-")) or rel in (
                "configure/systemd/dovecot.service", "configure/logrotate/dovecot"):
            files[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest()
vlines = []
vt = os.path.join(cb, "versions.txt")
if os.path.exists(vt):
    vlines = sorted(set(l.strip() for l in open(vt, encoding="utf-8", errors="replace")
                        if re.match(r'^(dovecot|pigeonhole)[^:]*:', l.strip())))
json.dump({"commit": commit, "versions_regels": vlines, "bestanden": files},
          open(out, "w", encoding="utf-8"), indent=1, sort_keys=True)
PY2
annotate_file notice "DirectAdmin inventaris" "$REPORT"
summary < "$REPORT"
cat "$REPORT"
paths=(report.md summary.json)
for d in package-listing.txt files-mentioning-dovecot.txt; do [ -e "$OUT/$d" ] && paths+=("$d"); done
dump_bundle directadmin "$OUT" "${paths[@]}"
