#!/usr/bin/env bash
# Vergelijkt de Debian-orig-tarballs met de upstream-tarballs (welke bestanden
# heeft Debian voor DFSG verwijderd/gewijzigd?) en past de complete Debian-
# patchreeks proefsgewijs toe op de upstream-bron (Debian-indeling: core in de
# root, Pigeonhole in pigeonhole/). Rapporteert per patch het resultaat.
# Gebruik: compare.sh <repo-root> <debian-uitvoer> <upstream-uitvoer> <uitvoermap>
set -uo pipefail
ROOT="$(cd "$1" && pwd)"; DEB="$(cd "$2" && pwd)"; UP="$(cd "$3" && pwd)"; OUT="$4"
. "$ROOT/sources/upstream.env"
. "$ROOT/scripts/lib/annotate.sh"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
W="$OUT/work"; rm -rf "$W"; mkdir -p "$W/up" "$W/deb"

tar -xzf "$UP/$DOVECOT_TARBALL" -C "$W/up"
tar -xzf "$UP/$PIGEONHOLE_TARBALL" -C "$W/up"
UPC="$W/up/dovecot-${DOVECOT_VERSION}"; UPP="$W/up/dovecot-pigeonhole-${PIGEONHOLE_VERSION}"
[ -d "$UPC" ] || UPC="$(find "$W/up" -maxdepth 1 -type d -name 'dovecot-2*' | head -1)"
[ -d "$UPP" ] || UPP="$(find "$W/up" -maxdepth 1 -type d -name 'dovecot-pigeonhole*' | head -1)"

# Debian-orig: hoofdtarball + component-tarballs (orig-<component>.tar.*)
for t in "$DEB"/dsc/*.orig*.tar.*; do
  comp="$(basename "$t" | sed -n 's/.*\.orig-\([^.]*\)\.tar\..*/\1/p')"
  d="$W/deb/${comp:-main}"; mkdir -p "$d"
  tar -xf "$t" -C "$d" --strip-components=1
done

{
  echo "# Vergelijking Debian-orig ↔ upstream"
  echo
  echo "## Core (upstream $DOVECOT_TARBALL ↔ Debian orig)"
  echo '```'
  diff -rq "$UPC" "$W/deb/main" | sed "s#$W/##g" | head -300
  echo '```'
  for cdir in "$W"/deb/*/; do
    comp="$(basename "$cdir")"; [ "$comp" = main ] && continue
    echo "## Component $comp ↔ upstream $PIGEONHOLE_TARBALL"
    echo '```'
    diff -rq "$UPP" "$W/deb/$comp" | sed "s#$W/##g" | head -300
    echo '```'
  done
} > "$OUT/orig-diff.md"

# Proefsgewijs toepassen op upstream in Debian-indeling.
T="$W/tree"; cp -a "$UPC" "$T"
for cdir in "$W"/deb/*/; do
  comp="$(basename "$cdir")"; [ "$comp" = main ] || cp -a "$UPP" "$T/$comp"
done
{
  echo "# Debian-patchreeks toegepast op upstream ${DOVECOT_VERSION}"
  echo
  echo '| # | patch | resultaat |'
  echo '|---|---|---|'
} > "$OUT/apply.md"
n=0; failed=0
while read -r p; do
  case "$p" in ''|'#'*) continue;; esac
  n=$((n+1))
  log="$OUT/apply-logs/$(echo "$p" | tr '/' '_').log"; mkdir -p "$OUT/apply-logs"
  if patch -d "$T" -p1 --batch --forward --no-backup-if-mismatch -F0 < "$DEB/debian/patches/$p" > "$log" 2>&1; then
    if grep -qE 'offset|fuzz' "$log"; then res="ok (offset)"; else res="ok"; fi
  else
    res="**MISLUKT**"; failed=$((failed+1))
    patch -d "$T" -p1 --batch --forward --no-backup-if-mismatch -R --dry-run < "$DEB/debian/patches/$p" >/dev/null 2>&1 && res="**MISLUKT** (lijkt al aanwezig)"
    # Herstel eventuele half toegepaste wijzigingen niet: we rapporteren alleen.
  fi
  echo "| $n | $p | $res |" >> "$OUT/apply.md"
done < "$DEB/debian/patches/series"
echo >> "$OUT/apply.md"; echo "Totaal: $n patches, $failed mislukt (zonder fuzz)." >> "$OUT/apply.md"

annotate_file notice "Orig-vergelijking" "$OUT/orig-diff.md" 40000
annotate_file notice "Patchreeks op upstream" "$OUT/apply.md" 40000
if [ "$failed" -gt 0 ]; then
  for f in "$OUT"/apply-logs/*.log; do
    grep -qE 'FAILED|malformed|can.t find file|Reversed' "$f" && echo "== $(basename "$f")" && grep -E 'FAILED|malformed|can.t find|Reversed|Hunk' "$f" | head -8
  done > "$OUT/apply-failures.txt"
  annotate_file warning "Mislukte patches (details)" "$OUT/apply-failures.txt" 40000
fi
summary < "$OUT/orig-diff.md"; summary < "$OUT/apply.md"
cat "$OUT/orig-diff.md" "$OUT/apply.md"; [ -f "$OUT/apply-failures.txt" ] && cat "$OUT/apply-failures.txt"
dump_bundle compare "$OUT" apply-logs
exit 0
