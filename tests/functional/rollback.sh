#!/usr/bin/env bash
# Installatie- en rollbacktest volgens docs/installatie-concept.md en
# docs/rollback.md, in een wegwerpcontainer:
#   1. referentiebuild (zoals DA01 nu) installeren en gebruiken
#   2. back-up + installatie van de gepatchte build, gebruiken
#   3. rollback uit de back-up, controleren dat alle mail en Sieve werken
# Gebruik: rollback.sh <repo-root> <vanilla-stage.tar.gz> <patched-stage.tar.gz> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; VAN="$2"; PAT="$3"; OUT="$4"
. "$ROOT/scripts/lib/annotate.sh"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
CHK=(python3 -I "$ROOT/tests/functional/rollback_checks.py")
for t in diff cmp tar ldconfig; do
  command -v "$t" >/dev/null || { annotate error "Rollback" "hulpmiddel $t ontbreekt"; exit 1; }
done
start() { dovecot; for _ in $(seq 1 30); do [ -S /var/run/dovecot/lmtp ] && break; sleep 0.5; done; sleep 2; }
# pgrep kan in procps-ng 3.3.15 niet op processtatus filteren.
# shellcheck disable=SC2009
running() { ps -C dovecot -o stat= 2>/dev/null | grep -qv '^Z'; }
stop() { doveadm stop || true; for _ in $(seq 1 30); do running || break; sleep 0.5; done
         if running; then annotate error "Rollback" "dovecot stopt niet"; exit 1; fi; }

echo "== Fase 1: referentiebuild"
"$ROOT/tests/functional/setup.sh" "$ROOT" "$VAN"
start
# Actief Sieve-script plaatsen zoals een gebruiker via ManageSieve zou doen
python3 -I - "$ROOT" <<'PY'
import importlib.util, sys, os
spec = importlib.util.spec_from_file_location("dt", os.path.join(sys.argv[1], "tests/functional/dovecot_tests.py"))
dt = importlib.util.module_from_spec(spec); spec.loader.exec_module(dt)
dt.t_managesieve()
PY
"${CHK[@]}" seed v1
dovecot --version | tee "$OUT/version-before.txt"
# doveconf -n van de DirectAdmin-testconfiguratie blijft buiten $OUT
# (licentie); alleen de vergelijking en vingerafdrukken gaan mee.
DC="$(mktemp -d)"
doveconf -n > "$DC/before.txt"

echo "== Fase 2: back-up en installatie gepatchte build (zoals docs/installatie-concept.md)"
B="$OUT/backup"; mkdir -p "$B"
tar -tzf "$PAT" | sed -n 's#^stage/#/#p' | grep -v '/$' > "$B/artifact-files.txt"
while read -r f; do if [ -e "$f" ] || [ -L "$f" ]; then echo "$f"; fi; done < "$B/artifact-files.txt" > "$B/existing-files.txt"
grep -vxF -f "$B/existing-files.txt" "$B/artifact-files.txt" > "$B/new-files.txt" || true
tar -czpf "$B/dovecot-files.tar.gz" -T "$B/existing-files.txt" 2>/dev/null
stop
# Uitpakken zoals in de procedure: bestaande bestanden worden eerst verwijderd
# (veilig voor in gebruik zijnde bibliotheken), metadata van bestaande mappen
# zoals /usr blijft ongemoeid.
tar -xzf "$PAT" -C / --strip-components=1 --no-overwrite-dir stage
ldconfig
doveconf -n > "$DC/patched.txt"
{ echo "referentie -> gepatcht:"
  python3 -I "$ROOT/scripts/lib/conf_digest.py" compare "$DC/before.txt" "$DC/patched.txt" || true
} > "$OUT/doveconf-vergelijking.txt"
start
dovecot --version | tee "$OUT/version-patched.txt"
grep -q 'da8-security' "$OUT/version-patched.txt"
"${CHK[@]}" verify v1
"${CHK[@]}" seed v2

echo "== Fase 3: rollback (zoals docs/rollback.md)"
stop
xargs -r -d '\n' rm -f < "$B/new-files.txt"
tar -xzpf "$B/dovecot-files.tar.gz" -C /
ldconfig
dovecot --version | tee "$OUT/version-after.txt"
cmp -s "$OUT/version-before.txt" "$OUT/version-after.txt" || { annotate error "Rollback" "versie na rollback wijkt af"; exit 1; }
doveconf -n > "$DC/after.txt"
{ echo "referentie -> na rollback:"
  python3 -I "$ROOT/scripts/lib/conf_digest.py" compare "$DC/before.txt" "$DC/after.txt"
} >> "$OUT/doveconf-vergelijking.txt" || { cat "$OUT/doveconf-vergelijking.txt"; annotate error "Rollback" "doveconf -n wijkt af na rollback"; exit 1; }
cat "$OUT/doveconf-vergelijking.txt"
rm -rf "$DC"
start
"${CHK[@]}" verify v1,v2
"${CHK[@]}" seed v3
"${CHK[@]}" verify v1,v2,v3
stop
grep -hE 'Panic|Fatal|killed with signal' /var/log/dovecot*.log > "$OUT/errors.txt" || true
grep -hiE 'corrupt|version' /var/log/dovecot*.log > "$OUT/index-warnings.txt" || true
cat "$OUT/index-warnings.txt"
if [ -s "$OUT/errors.txt" ]; then cat "$OUT/errors.txt"; annotate error "Rollback" "Panic/Fatal in logs"; exit 1; fi
annotate notice "Installatie- en rollbacktest" "Referentie → gepatcht → rollback: alle mail en Sieve-afleveringen bleven werken; versie en doveconf -n na rollback identiek."
