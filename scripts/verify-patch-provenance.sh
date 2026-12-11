#!/usr/bin/env bash
# Bewijst de herkomst van de patches in deze repository:
#  - patches/debian/* moeten byte-identiek zijn aan debian/patches/* uit het
#    zojuist via de Debian-vertrouwensketen geverifieerde bronpakket;
#  - patches/debian/series.debian moet identiek zijn aan Debians series;
#  - de vastgelegde SHA-256 van de DirectAdmin-patches (patches/SHA256SUMS)
#    wordt vergeleken met het actuele DirectAdmin-pakket (indien meegegeven).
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
# DirectAdmin-patches staan niet in de repository; alleen hun SHA-256 (in
# patches/SHA256SUMS) wordt vergeleken met het actuele DirectAdmin-pakket.
if [ -n "$DA" ] && [ -d "$DA/custombuild/patches" ]; then
  while read -r h b; do
    if [ -f "$DA/custombuild/patches/$b" ]; then
      [ "$(sha256sum "$DA/custombuild/patches/$b" | cut -d' ' -f1)" = "$h" ] \
        || { annotate warning "DirectAdmin-patch gewijzigd" "$b verschilt van de vastgelegde versie; beoordeel de wijziging"; }
    else
      annotate warning "DirectAdmin-patch verdwenen" "$b staat niet meer in het actuele DirectAdmin-pakket"
    fi
  done < <(sed -n 's#^\([0-9a-f]\{64\}\)  directadmin/#\1 #p' "$ROOT/patches/SHA256SUMS")
fi
# Upstream-fixes (patches/upstream/<repo>-<sha>-*.patch) moeten letterlijk de
# upstream-commit zijn: commit-id uit de kop en de volledige diff worden
# vergeleken met 'git format-patch' van github.com/dovecot/<repo>.
up_ok=0
for f in "$ROOT"/patches/upstream/*.patch; do
  [ -e "$f" ] || continue
  command -v git >/dev/null || { apt-get install -y -q --no-install-recommends git ca-certificates >/dev/null; }
  b="$(basename "$f")"; repo="${b%%-*}"
  sha="$(sed -n '1s/^From \([0-9a-f]\{40\}\) .*/\1/p' "$f")"
  case "$repo" in core|pigeonhole) ;; *) annotate error "Upstream-patch" "$b: onbekende repository '$repo'"; fail=1; continue;; esac
  [ -n "$sha" ] || { annotate error "Upstream-patch" "$b: geen commit-id in de kop"; fail=1; continue; }
  t="$(mktemp -d)"
  if git -C "$t" init -q && git -C "$t" fetch -q --depth 2 "https://github.com/dovecot/$repo.git" "$sha" \
     && git -C "$t" format-patch --full-index -1 --stdout "$sha" > "$t/up.patch"; then
    if cmp -s <(sed -n '/^diff --git/,$p' "$f" | sed '/^-- $/,$d') <(sed -n '/^diff --git/,$p' "$t/up.patch" | sed '/^-- $/,$d'); then
      up_ok=$((up_ok+1))
    else
      annotate error "Upstream-patch wijkt af" "$b is niet gelijk aan dovecot/$repo@$sha"; fail=1
    fi
  else
    annotate error "Upstream-patch" "commit $sha niet op te halen uit dovecot/$repo"; fail=1
  fi
  rm -rf "$t"
done
[ "$fail" -eq 0 ] || exit 1
msg="Alle $(find "$ROOT/patches/debian" -name '*.patch' | wc -l) Debian-patches en series.debian zijn byte-identiek aan de geverifieerde Debian-bron ($(sed -n 's/^DEBIAN_VERSION=//p' "$ROOT/sources/debian.env")); $up_ok upstream-fix(es) gelijk aan de upstream-commit."
echo "$msg" > "$DEB/patch-provenance.txt"
annotate notice "Patchherkomst" "$msg"
