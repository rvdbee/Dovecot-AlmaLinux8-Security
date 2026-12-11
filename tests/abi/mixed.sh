#!/usr/bin/env bash
# Draait als root in een wegwerpcontainer (AlmaLinux 8): de gepatchte build,
# maar met ALLE plugins uit de referentiebuild (gebouwd tegen de ongepatchte
# 2.4.1-4-headers). Daarmee wordt getest of modules die na een installatie op
# de server blijven staan (bijvoorbeeld een door CustomBuild gebouwde
# FTS-plugin) met de gepatchte bibliotheken werken. De bibliotheken
# libdovecot*.so en alle programma's blijven gepatcht.
#
# Invoer: /repo (repository), /da (DirectAdmin-bestanden, gecontroleerd),
#         /in-v/stage.tar.gz (referentie), /in-p/stage.tar.gz (gepatcht).
# Uitvoer: /out
set -euo pipefail
ROOT=/repo
. "$ROOT/scripts/lib/annotate.sh"
. "$ROOT/scripts/lib/dnf.sh"
. "$ROOT/build/build.env"
dnf_check_gpg
mapfile -t RT < <(grep -vE '^\s*(#|$)' "$ROOT/build/packages-runtime.txt")
mapfile -t TP < <(grep -vE '^\s*(#|$)' "$ROOT/build/packages-test.txt")
dnf_install "${RT[@]}" "${TP[@]}" file
DA_DIR=/da "$ROOT/tests/functional/setup.sh" "$ROOT" /in-p/stage.tar.gz

mkdir -p /tmp/ref && tar -xzf /in-v/stage.tar.gz -C /tmp/ref
LIB="$(cd /tmp/ref/stage && find usr -name 'libdovecot.so.0' -printf '%h\n' | head -1)"
( cd /tmp/ref/stage && find "$LIB" -type f -name '*.so' ! -name 'libdovecot*' | sort ) > /out/vervangen.txt
n=0
while read -r f; do
  [ -f "/$f" ] || { echo "niet in de gepatchte build: $f"; continue; }
  cmp -s "/tmp/ref/stage/$f" "/$f" || n=$((n+1))
  cp -a "/tmp/ref/stage/$f" "/$f"
done < /out/vervangen.txt
ldconfig
echo "$(wc -l < /out/vervangen.txt) plugins/modules uit de referentiebuild geplaatst ($n verschilden van de gepatchte)."
dovecot --version | tee /out/dovecot-version.txt
doveconf -n > /tmp/doveconf-n.txt 2> /out/doveconf-errors.txt || { cat /out/doveconf-errors.txt; exit 1; }  # DirectAdmin-configuratie: niet in /out
dovecot
for _ in $(seq 1 30); do [ -S /var/run/dovecot/lmtp ] && break; sleep 0.5; done
sleep 2
rc=0
EXPECT_REVISION="$BUILD_REVISION" timeout 1200 python3 -I "$ROOT/tests/functional/dovecot_tests.py" /out || rc=1
grep -hE 'ABI version|Module is for different|Panic|Fatal|killed with signal' /var/log/dovecot*.log > /out/abi-logmeldingen.txt || true
doveadm stop || true
mkdir -p /out/logs && cp /var/log/dovecot*.log /out/logs/ 2>/dev/null || true
chmod -R a+rX /out
exit "$rc"
