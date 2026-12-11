#!/usr/bin/env bash
# Bouwt Dovecot 2.4.1-4 + Pigeonhole 2.4.1-4 op AlmaLinux 8.
#
# Modi:
#   patched  Debian-beveiligingsbackports + DirectAdmin-patches (productiekandidaat)
#   vanilla  alleen DirectAdmin-patches, zoals DA01 nu draait (referentie voor
#            de CVE-regressietests; wordt nooit als installatie-artifact gebruikt)
#
# Draait als niet-root-gebruiker. Faalt bij elke fout (set -e, strikte patches,
# 'make check' moet slagen). Gebruik: build.sh <repo-root> <patched|vanilla> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; MODE="$2"; OUT="$3"
case "$MODE" in patched|vanilla) ;; *) echo "onbekende modus $MODE" >&2; exit 2;; esac
. "$ROOT/build/build.env"
. "$ROOT/sources/upstream.env"
. "$ROOT/scripts/lib/annotate.sh"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
export SOURCE_DATE_EPOCH LC_ALL=C.UTF-8 TZ=UTC
JOBS="$(nproc)"

W="$BUILD_DIR/$MODE"
rm -rf "$W"; mkdir -p "$W"
LOG="$OUT/logs"; mkdir -p "$LOG"

step() { echo "::group::$*"; }
endstep() { echo "::endgroup::"; }

step "Bronnen ophalen en verifiëren"
"$ROOT/scripts/fetch-upstream.sh" "$ROOT" "$W/dl"
# DirectAdmin-patch (dovecot-log-pid.patch) uit het officiële, vastgezette
# DirectAdmin-pakket; staat niet in de repository.
"$ROOT/scripts/directadmin/fetch.sh" "$ROOT" "$W/da"
export DA_DIR="$W/da"
cp "$W/dl/verification.md" "$OUT/source-verification.md"
cp "$W/dl/sha256sums.txt" "$OUT/source-sha256sums.txt"
endstep

step "Bronboom opbouwen (Debian-indeling)"
tar -xzf "$W/dl/$DOVECOT_TARBALL" -C "$W"
mv "$W/dovecot-${DOVECOT_VERSION}" "$W/src"
tar -xzf "$W/dl/$PIGEONHOLE_TARBALL" -C "$W"
mv "$W/dovecot-pigeonhole-${PIGEONHOLE_VERSION}" "$W/src/pigeonhole"
cat "$W/src/version" "$W/src/pigeonhole/version" > "$OUT/upstream-version-files.txt"
cp "$W/src/dovecot-version.h" "$OUT/dovecot-version.h.orig"
cp "$W/src/pigeonhole/pigeonhole-version.h" "$OUT/pigeonhole-version.h.orig"
endstep

step "Patches toepassen ($MODE)"
if [ "$MODE" = patched ]; then
  "$ROOT/scripts/apply-patches.sh" "$ROOT" "$W/src" "$OUT/patch-logs"
else
  # Referentiebuild: alleen wat DirectAdmin zelf toepast.
  patch -d "$W/src" -p1 --batch --forward --fuzz=0 < "$DA_DIR/patches/dovecot-log-pid.patch"
fi
endstep

if [ "$MODE" = patched ]; then
  step "Eigen revisie-aanduiding ($BUILD_REVISION)"
  # Alleen de revisie in de versie-string wordt aangevuld; PACKAGE_VERSION
  # (2.4.1-4) en de ABI-versie blijven ongewijzigd. Precies één regel per
  # bestand moet wijzigen, anders faalt de build.
  sed -i -E "s/^(#define DOVECOT_REVISION \"[0-9a-f]+)\"$/\1+${BUILD_REVISION}\"/" "$W/src/dovecot-version.h"
  sed -i -E "s/^(#define PIGEONHOLE_VERSION_FULL PIGEONHOLE_VERSION\" \([0-9a-f]+)\)\"$/\1+${BUILD_REVISION})\"/" "$W/src/pigeonhole/pigeonhole-version.h"
  diff -u "$OUT/dovecot-version.h.orig" "$W/src/dovecot-version.h" > "$OUT/revision.diff" || true
  diff -u "$OUT/pigeonhole-version.h.orig" "$W/src/pigeonhole/pigeonhole-version.h" >> "$OUT/revision.diff" || true
  cat "$OUT/revision.diff"
  [ "$(grep -c "^+#define.*${BUILD_REVISION}" "$OUT/revision.diff")" -eq 2 ] \
    || { annotate error "Revisie-aanduiding" "dovecot-version.h/pigeonhole-version.h hebben niet het verwachte formaat"; exit 1; }
  endstep

  step "Autotools opnieuw genereren (patches wijzigen Makefile.am)"
  # Verschillende Debian-patches voegen bronbestanden toe (Makefile.am).
  # Debian genereert daarom ook opnieuw (dh_autoreconf); wij doen hetzelfde
  # met de autotools van AlmaLinux 8.
  # Releasetarballs bevatten geen autogen.sh; we doen wat autogen.sh doet.
  for d in "$W/src" "$W/src/pigeonhole"; do
    n="$(basename "$d")"
    [ -f "$d/build-aux/config.rpath" ] || cp /usr/share/gettext/config.rpath "$d/build-aux/"
    ( cd "$d" && autoreconf -vif ) > "$LOG/autoreconf-$n.log" 2>&1 || { tail -60 "$LOG/autoreconf-$n.log"; exit 1; }
  done
  endstep

  step "CustomBuild-bronpakket (gepatchte bron, zonder DirectAdmin-patch)"
  # Voor integratievariant B (docs/directadmin-integratie.md): CustomBuild past
  # dovecot-log-pid.patch zelf toe, dus die wordt hier teruggedraaid.
  CB="$W/cbsrc"; rm -rf "$CB"; mkdir -p "$CB"
  cp -a "$W/src" "$CB/dovecot-${DOVECOT_VERSION}"
  mv "$CB/dovecot-${DOVECOT_VERSION}/pigeonhole" "$CB/dovecot-pigeonhole-${PIGEONHOLE_VERSION}"
  patch -d "$CB/dovecot-${DOVECOT_VERSION}" -R -p1 --batch --fuzz=0 < "$DA_DIR/patches/dovecot-log-pid.patch" > /dev/null
  find "$CB" -name autom4te.cache -type d -prune -exec rm -rf {} +
  for t in "dovecot-${DOVECOT_VERSION}" "dovecot-pigeonhole-${PIGEONHOLE_VERSION}"; do
    tar -C "$CB" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" -cf - "$t" \
      | gzip -n -9 > "$OUT/custombuild-$t.tar.gz"
  done
  rm -rf "$CB"
  endstep
fi

step "Dovecot configureren"
# shellcheck disable=SC2086
( cd "$W/src" && ./configure $DA_CONFIGURE_ARGS ) > "$LOG/configure-core.log" 2>&1 \
  || { tail -80 "$LOG/configure-core.log"; cat "$W/src/config.log" > "$LOG/config-core.log" 2>/dev/null; exit 1; }
sed -n '/^Install prefix/,$p' "$LOG/configure-core.log" | tee "$OUT/configure-summary-core.txt"
endstep

step "Dovecot compileren"
make -C "$W/src" -j"$JOBS" > "$LOG/make-core.log" 2>&1 || { grep -nE 'error|Error' "$LOG/make-core.log" | tail -60; tail -60 "$LOG/make-core.log"; exit 1; }
grep -cE 'warning:' "$LOG/make-core.log" > "$OUT/compiler-warnings-core.count" || true
endstep

step "Dovecot upstream unit-tests (make check)"
if ! make -C "$W/src" -j"$JOBS" check > "$LOG/check-core.log" 2>&1; then
  grep -nE 'FAIL|failed|Error|error:' "$LOG/check-core.log" | tail -80
  tail -80 "$LOG/check-core.log"
  annotate error "make check (core) mislukt" "$(grep -E 'FAIL|failed' "$LOG/check-core.log" | tail -40)"
  exit 1
fi
grep -E '^[0-9]+ / [0-9]+ tests failed|tests failed|: [0-9]+ / [0-9]+' "$LOG/check-core.log" | tail -5 || true
endstep

step "Dovecot installeren in staging"
make -C "$W/src" install DESTDIR="$W/stage" > "$LOG/install-core.log" 2>&1 || { tail -60 "$LOG/install-core.log"; exit 1; }
endstep

step "Pigeonhole configureren en compileren"
# shellcheck disable=SC2086
( cd "$W/src/pigeonhole" && ./configure $PIGEONHOLE_CONFIGURE_ARGS --with-dovecot="$W/src" ) > "$LOG/configure-pigeonhole.log" 2>&1 \
  || { tail -80 "$LOG/configure-pigeonhole.log"; exit 1; }
make -C "$W/src/pigeonhole" -j"$JOBS" > "$LOG/make-pigeonhole.log" 2>&1 || { grep -nE 'error' "$LOG/make-pigeonhole.log" | tail -60; tail -60 "$LOG/make-pigeonhole.log"; exit 1; }
endstep

step "Pigeonhole upstream tests (make check + testsuite)"
if ! make -C "$W/src/pigeonhole" -j"$JOBS" check > "$LOG/check-pigeonhole.log" 2>&1; then
  tail -100 "$LOG/check-pigeonhole.log"
  annotate error "make check (pigeonhole) mislukt" "$(grep -E 'FAIL|failed|Error' "$LOG/check-pigeonhole.log" | tail -40)"
  exit 1
fi
# 'make check' van Pigeonhole draait ook de Sieve-testsuite (target 'test').
# Upstream-fixes voor de testsuite zelf (geen productcode, niet geïnstalleerd):
# de plugin-test van 2.4.1 gebruikt nog een oude instellingsnaam (upstream
# 83f35e9c). Zie patches/tests/.
( cd "$ROOT/patches" && grep -E '  tests/' SHA256SUMS | sha256sum --check --strict --quiet ) \
  || { annotate error "Testpatches" "SHA-256 van patches/tests klopt niet met patches/SHA256SUMS"; exit 1; }
: > "$OUT/test-patches.txt"
for tp in "$ROOT"/patches/tests/pigeonhole-*.patch; do
  patch -d "$W/src/pigeonhole" -p1 --batch --forward --fuzz=0 < "$tp" >> "$LOG/test-patches.log" 2>&1 \
    || { cat "$LOG/test-patches.log"; annotate error "Testpatches" "$(basename "$tp") past niet"; exit 1; }
  basename "$tp" >> "$OUT/test-patches.txt"
done
# -k: alle plugin-tests draaien, ook na een fout, zodat elke fout zichtbaar is.
# Een mislukte test wordt twee keer los herhaald (met duur) om tijdgevoelige,
# instabiele tests te onderscheiden van echte fouten. Slaagt een herhaling,
# dan volgt een waarschuwing en een vermelding in flaky-tests.txt; faalt elke
# poging, dan faalt de build.
: > "$OUT/flaky-tests.txt"; : > "$OUT/known-upstream-failures.txt"
if ! make -k -C "$W/src/pigeonhole" test-plugins > "$LOG/test-pigeonhole-plugins.log" 2>&1; then
  grep -E 'Test case:|FAILED|^FAIL:' "$LOG/test-pigeonhole-plugins.log" || true
  mapfile -t FAILED < <(grep -oE '\[Makefile:[0-9]+: tests/plugins/[^]]+\.svtest\]' "$LOG/test-pigeonhole-plugins.log" \
                          | sed -E 's/^\[Makefile:[0-9]+: //; s/\]$//' | sort -u)
  [ "${#FAILED[@]}" -gt 0 ] || { tail -100 "$LOG/test-pigeonhole-plugins.log"; annotate error "Pigeonhole plugin-tests mislukt" "onbekende fout"; exit 1; }
  still=()
  for c in "${FAILED[@]}"; do
    ok=0
    rlog="$LOG/retry-$(echo "$c" | tr '/.' '__').log"
    for attempt in 1 2; do
      t0="$(date +%s%N)"
      if make -C "$W/src/pigeonhole" "$c" > "$rlog" 2>&1; then ok=1; fi
      echo "herhaling $attempt van $c: $([ "$ok" = 1 ] && echo geslaagd || echo mislukt) na $(( ($(date +%s%N) - t0) / 1000000 )) ms"
      cat "$rlog" >> "$LOG/test-pigeonhole-plugins-retry.log"
      [ "$ok" = 1 ] && break
    done
    if [ "$ok" = 1 ]; then
      echo "$c" >> "$OUT/flaky-tests.txt"
      annotate warning "Instabiele Pigeonhole plugin-test" "$c faalde in de eerste run en slaagde bij herhaling"
      continue
    fi
    # Bekende upstream-fout? Alleen de vermelde subtest(s) mogen falen.
    allowed="$(awk -F'|' -v c="$c" '$1=="pigeonhole" && $2==c {print $3}' "$ROOT/tests/known-upstream-failures.txt")"
    failed_sub="$(sed -n "s/^ *[0-9]*: Test '\(.*\)' FAILED.*/\1/p" "$rlog" | sort -u)"
    if [ -n "$allowed" ] && [ -n "$failed_sub" ] && [ -z "$(comm -23 <(echo "$failed_sub") <(echo "$allowed" | sort -u))" ] \
       && ! grep -q 'Test CASE FAILED' "$rlog"; then
      echo "$c|$(echo "$failed_sub" | paste -sd,)" >> "$OUT/known-upstream-failures.txt"
      annotate warning "Bekende upstream-testfout" "$c: subtest '$(echo "$failed_sub" | paste -sd,)' faalt door een upstream-fout (zie tests/known-upstream-failures.txt)"
    else
      still+=("$c")
    fi
  done
  if [ "${#still[@]}" -gt 0 ]; then
    tail -60 "$LOG/test-pigeonhole-plugins-retry.log"
    annotate error "Pigeonhole plugin-tests mislukt" "Ook bij herhaling: ${still[*]}"
    exit 1
  fi
fi
grep -cE "PASS|OK" "$LOG/check-pigeonhole.log" || true
make -C "$W/src/pigeonhole" install DESTDIR="$W/stage" > "$LOG/install-pigeonhole.log" 2>&1 || { tail -60 "$LOG/install-pigeonhole.log"; exit 1; }
endstep

step "Staging-boom en manifest"
# Configuratievoorbeelden horen niet bij de installatie: DirectAdmin beheert
# /etc/dovecot. Alleen doc-voorbeelden blijven in /usr/share/doc.
rm -rf "$W/stage/etc"
( cd "$W/stage" && find . -type f -o -type l | LC_ALL=C sort ) > "$OUT/file-list.txt"
( cd "$W/stage" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum ) > "$OUT/file-sha256sums.txt"
# De binary in de staging-boom vindt libdovecot.so.0 niet via zijn RPATH
# (/usr/lib64/dovecot bestaat in de buildcontainer niet); geef de map mee.
libdir="$(dirname "$(find "$W/stage" -name 'libdovecot.so.0' -print -quit)")"
LD_LIBRARY_PATH="$libdir" "$W/stage/usr/sbin/dovecot" --version > "$OUT/dovecot-version.txt" 2>&1 \
  || { cat "$OUT/dovecot-version.txt"; annotate error "Build" "dovecot --version faalt in de staging-boom"; exit 1; }
cat "$OUT/dovecot-version.txt"
LD_LIBRARY_PATH="$libdir" "$W/stage/usr/sbin/dovecot" --build-options > "$OUT/build-options.txt" 2>&1 \
  || { cat "$OUT/build-options.txt"; annotate error "Build" "dovecot --build-options faalt in de staging-boom"; exit 1; }
if [ "$MODE" = patched ] && ! grep -q "+${BUILD_REVISION}" "$OUT/dovecot-version.txt"; then
  annotate error "Build" "versie-uitvoer mist de revisie ${BUILD_REVISION}"; exit 1
fi
tar -C "$W" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" \
    -cf - stage | gzip -n -9 > "$OUT/stage.tar.gz"
endstep
echo "Build $MODE gereed."
