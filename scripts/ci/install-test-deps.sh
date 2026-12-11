#!/usr/bin/env bash
# Installeert alleen runtime- en testpakketten (geen -devel, geen compiler) in
# een verse AlmaLinux 8-container, zodat de tests aantonen dat de build op een
# standaardsysteem zonder bouwgereedschap draait.
# Gebruik: install-test-deps.sh <repo-root> [uitvoermap]
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; OUT="${2:-}"
. "$ROOT/scripts/lib/annotate.sh"
. "$ROOT/scripts/lib/dnf.sh"
dnf_check_gpg
mapfile -t RT < <(grep -vE '^\s*(#|$)' "$ROOT/build/packages-runtime.txt")
mapfile -t TP < <(grep -vE '^\s*(#|$)' "$ROOT/build/packages-test.txt")
dnf_install "${RT[@]}" "${TP[@]}" file
if rpm -qa | grep -E -- '-devel-|^gcc-'; then
  annotate error "Testomgeving" "bouwpakketten aanwezig in de testomgeving"; exit 1
fi
if [ -n "$OUT" ]; then
  mkdir -p "$OUT"
  rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n' | LC_ALL=C sort > "$OUT/test-packages.tsv"
fi
