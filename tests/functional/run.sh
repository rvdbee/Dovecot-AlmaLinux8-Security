#!/usr/bin/env bash
# Voert de functionele en CVE-regressietests uit in een verse AlmaLinux 8-container.
# Gebruik: run.sh <repo-root> <stage.tar.gz> <patched|vanilla> <uitvoermap>
set -uo pipefail
ROOT="$(cd "$1" && pwd)"; STAGE="$2"; MODE="$3"; OUT="$4"
. "$ROOT/build/build.env"
. "$ROOT/scripts/lib/annotate.sh"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
rc=0

"$ROOT/tests/functional/setup.sh" "$ROOT" "$STAGE" || { annotate error "Testomgeving" "setup.sh mislukt"; exit 1; }

dovecot --version > "$OUT/dovecot-version.txt" 2>&1 || true
dovecot --build-options > "$OUT/build-options.txt" 2>&1 || true
cat "$OUT/dovecot-version.txt" "$OUT/build-options.txt"

echo "::group::Runtime-afhankelijkheden (ldd)"
: > "$OUT/runtime-ldd.txt"
missing=0
while read -r f; do
  if file -b "/$f" | grep -q ELF; then
    out="$(ldd "/$f" 2>&1)"
    echo "== /$f" >> "$OUT/runtime-ldd.txt"; echo "$out" >> "$OUT/runtime-ldd.txt"
    if echo "$out" | grep -q 'not found'; then
      missing=$((missing+1)); echo "ONTBREKEND in /$f:"; echo "$out" | grep 'not found'
    fi
  fi
done < <(tar -tzf "$STAGE" | sed -n 's#^stage/##p' | grep -v '/$')
grep -oE '=> /[^ ]+' "$OUT/runtime-ldd.txt" | awk '{print $2}' | sort -u > "$OUT/runtime-libs.txt"
xargs -r rpm -qf < "$OUT/runtime-libs.txt" 2>/dev/null | grep -v 'not owned' | sort -u > "$OUT/runtime-packages.txt"
cat "$OUT/runtime-packages.txt"
echo "::endgroup::"
if [ "$missing" -gt 0 ]; then annotate error "Ontbrekende bibliotheken" "$missing binaries hebben ontbrekende afhankelijkheden"; rc=1; fi

echo "::group::Configuratievalidatie en start"
if ! doveconf -n > "$OUT/doveconf-n.txt" 2> "$OUT/doveconf-errors.txt"; then
  cat "$OUT/doveconf-errors.txt"
  annotate error "Configuratie ($MODE)" "doveconf -n faalt met de DirectAdmin-configuratie: $(cat "$OUT/doveconf-errors.txt")"
  exit 1
fi
dovecot || { tail -50 /var/log/dovecot.log; annotate error "Start ($MODE)" "dovecot start niet"; exit 1; }
for _ in $(seq 1 30); do [ -S /var/run/dovecot/lmtp ] && break; sleep 0.5; done
sleep 2
ss -ltnp > "$OUT/listening.txt"; cat "$OUT/listening.txt"
echo "::endgroup::"

if [ "$MODE" = patched ]; then
  echo "::group::Functionele tests"
  EXPECT_REVISION="$BUILD_REVISION" python3 -I "$ROOT/tests/functional/dovecot_tests.py" "$OUT" || rc=1
  echo "::endgroup::"
fi

echo "::group::CVE-regressietests ($MODE)"
python3 -I "$ROOT/tests/functional/cve_tests.py" "$OUT" "$MODE" || { [ "$MODE" = patched ] && rc=1; }
echo "::endgroup::"

echo "::group::Afsluiten"
doveadm stop || true
for _ in $(seq 1 30); do pgrep -x dovecot >/dev/null || break; sleep 0.5; done
pkill -9 -f /usr/libexec/dovecot/ 2>/dev/null || true
pgrep -x dovecot && { annotate warning "Shutdown" "dovecot-proces na stop nog actief"; }
mkdir -p "$OUT/logs"; cp /var/log/dovecot*.log "$OUT/logs/" 2>/dev/null || true
echo "::endgroup::"
[ -f "$OUT/functional-results.md" ] && cat "$OUT/functional-results.md"
exit "$rc"
