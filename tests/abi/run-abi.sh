#!/usr/bin/env bash
# ABI-controle op een GitHub-hosted runner (geen verbinding met DA01):
#  1. abidiff per gedeelde bibliotheek en plugin (referentie tegen gepatcht);
#  2. de gepatchte build met alle plugins uit de referentiebuild in een
#     wegwerpcontainer, met de functionele tests (tests/abi/mixed.sh).
# Gebruik: run-abi.sh <repo-root> <build-vanilla> <build-patched> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; BV="$(cd "$2" && pwd)"; BP="$(cd "$3" && pwd)"; OUT="$4"
mkdir -p "$OUT/gemengd"; OUT="$(cd "$OUT" && pwd)"
. "$ROOT/scripts/lib/annotate.sh"
IMG="almalinux@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342"
T="${RUNNER_TEMP:-/tmp}/da8abi"; rm -rf "$T"; mkdir -p "$T/v" "$T/p"

echo "::group::libabigail (Ubuntu-archief) en de twee builds"
sudo apt-get -qq update
sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends abigail-tools > /dev/null
abidiff --version
tar -xzf "$BV/stage.tar.gz" -C "$T/v"
tar -xzf "$BP/stage.tar.gz" -C "$T/p"
echo "::endgroup::"

echo "::group::abidiff per bibliotheek en plugin"
python3 -I "$ROOT/tests/abi/abi.py" diff "$T/v/stage" "$T/p/stage" "$OUT"
echo "::endgroup::"

echo "::group::Oude plugins met de gepatchte bibliotheken (container)"
"$ROOT/scripts/directadmin/fetch.sh" "$ROOT" "$T/da"
rc=0
docker run --rm --init --hostname mail.example.test -v "$ROOT:/repo:ro" -v "$T/da:/da:ro" \
  -v "$BV:/in-v:ro" -v "$BP:/in-p:ro" -v "$OUT/gemengd:/out" "$IMG" /repo/tests/abi/mixed.sh || rc=1
echo "::endgroup::"

python3 -I "$ROOT/tests/abi/abi.py" rapport "$OUT" > /dev/null || rc=1
summary < "$OUT/resultaat.md"
cat "$OUT/resultaat.md"
[ "$rc" = 0 ] || annotate error "ABI" "niet alle ABI-controles geslaagd; zie resultaat.md"
exit "$rc"
