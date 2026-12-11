#!/usr/bin/env bash
# Belasting- en stabiliteitstest op een GitHub-hosted runner: twee
# wegwerpcontainers (AlmaLinux 8, zonder netwerk) met de referentiebuild en
# de gepatchte build, elk ingericht met de DirectAdmin-configuratie
# (tests/functional/setup.sh) en dezelfde synthetische accounts en mailboxen.
# Rondes wisselen af (referentie, gepatcht, referentie, gepatcht), zodat beide
# builds onder dezelfde omstandigheden draaien; daarna soak (lekken),
# herstarts en valgrind per build, en tests/load/compare.py.
#
# Gebruik: run-load.sh <repo-root> <build-vanilla> <build-patched> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; BV="$(cd "$2" && pwd)"; BP="$(cd "$3" && pwd)"; OUT="$4"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
. "$ROOT/scripts/lib/annotate.sh"
IMG="almalinux@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342"
SECONDS_PER_ROUND="${LOAD_SECONDS:-150}"
SOAK="${LOAD_SOAK:-6000}"
T="${RUNNER_TEMP:-/tmp}/da8load"; mkdir -p "$T"
PY=(/usr/libexec/platform-python -I -B /repo/tests/load/load.py)

cleanup() { docker rm -f da8-load-vanilla da8-load-patched da8-load-prep > /dev/null 2>&1 || true; }
trap cleanup EXIT

echo "::group::DirectAdmin-bestanden en basisimage"
"$ROOT/scripts/directadmin/fetch.sh" "$ROOT" "$T/da"
cleanup
docker run --name da8-load-prep -v "$ROOT:/repo:ro" "$IMG" bash -c '
  set -euo pipefail
  . /repo/scripts/lib/annotate.sh; . /repo/scripts/lib/dnf.sh
  dnf_check_gpg
  mapfile -t RT < <(grep -vE "^\s*(#|$)" /repo/build/packages-runtime.txt)
  mapfile -t TP < <(grep -vE "^\s*(#|$)" /repo/build/packages-test.txt)
  dnf_install "${RT[@]}" "${TP[@]}" valgrind file
  dnf clean all > /dev/null
  rpm -q valgrind'
docker commit -q da8-load-prep da8-load-base > /dev/null
docker rm da8-load-prep > /dev/null
echo "::endgroup::"

for m in vanilla patched; do
  src="$BV"; [ "$m" = patched ] && src="$BP"
  mkdir -p "$OUT/$m"
  echo "::group::Container $m inrichten"
  # --init: tini ruimt beëindigde (gedaemoniseerde) processen op.
  docker run -d --init --name "da8-load-$m" --network none --hostname mail.example.test \
    -v "$ROOT:/repo:ro" -v "$T/da:/da:ro" -v "$src:/in:ro" -v "$OUT/$m:/out" \
    da8-load-base sleep infinity > /dev/null
  docker exec -e DA_DIR=/da "da8-load-$m" /repo/tests/functional/setup.sh /repo /in/stage.tar.gz
  docker exec "da8-load-$m" dovecot --version
  docker exec "da8-load-$m" "${PY[@]}" prepare
  echo "::endgroup::"
done

rc=0
for r in 1 2; do
  for m in vanilla patched; do
    echo "::group::Ronde $r: $m (${SECONDS_PER_ROUND} s)"
    docker exec "da8-load-$m" "${PY[@]}" run "$m-$r" "$SECONDS_PER_ROUND" /out || rc=1
    echo "::endgroup::"
  done
done
for m in vanilla patched; do
  echo "::group::Soak (herhaald inloggen, $SOAK sessies): $m"
  docker exec "da8-load-$m" "${PY[@]}" soak "$m" "$SOAK" /out || rc=1
  echo "::endgroup::"
done
for m in vanilla patched; do
  echo "::group::Herhaalde reloads en herstarts: $m"
  docker exec "da8-load-$m" "${PY[@]}" restarts "$m" /out || rc=1
  echo "::endgroup::"
done
for m in vanilla patched; do
  echo "::group::valgrind: $m"
  docker exec "da8-load-$m" "${PY[@]}" valgrind "$m" /out || rc=1
  echo "::endgroup::"
done
for m in vanilla patched; do
  docker exec "da8-load-$m" sh -c 'mkdir -p /out/logs && cp /var/log/dovecot*.log /out/logs/ 2>/dev/null; chmod -R a+rX /out' || true
done

python3 -I "$ROOT/tests/load/compare.py" "$OUT" > /dev/null || rc=1
summary < "$OUT/resultaat.md"
cat "$OUT/resultaat.md"
[ "$rc" = 0 ] || annotate error "Belastingtest" "niet alle onderdelen geslaagd; zie resultaat.md"
exit "$rc"
