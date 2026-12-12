#!/usr/bin/env bash
# Draait op de GitHub-hosted runner: start een tijdelijke AlmaLinux 8-VM,
# richt die in als DirectAdmin-achtige server met de referentiebuild en voert
# daar de herstelprocedure "Herstel via CustomBuild" uit docs/rollback.md uit
# (tests/vm/custombuild.py): de gepatchte build installeren, de back-up
# onbruikbaar maken, en de originele Dovecot en Pigeonhole opnieuw compileren
# uit de bronarchieven in de CustomBuild-cache, met de patch en de configure-
# opties van DirectAdmin.
#
# 'da build dovecot' zelf wordt NIET uitgevoerd: de buildlogica van
# CustomBuild zit in het programma van DirectAdmin (licentie; niet
# uitgevoerd, niet ingezien). Getest wordt de handmatige variant met dezelfde
# invoer; docs/rollback.md noemt wat daardoor ongetest blijft.
#
# Gebruik: run-custombuild-tests.sh <repo-root> <map met artifact> <build-vanilla> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; ADIR="$(cd "$2" && pwd)"; BV="$(cd "$3" && pwd)"; OUT="$4"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
. "$ROOT/scripts/lib/annotate.sh"
. "$ROOT/sources/upstream.env"
. "$ROOT/tests/vm/lib.sh"
T="${RUNNER_TEMP:-/tmp}/da8vm-cb"; mkdir -p "$T"
ART="$(cd "$ADIR" && ls -1 ./*.tar.gz | head -1)"; ART="${ART#./}"
[ -f "$ADIR/$ART.sha256" ] || { annotate error "VM-test" "geen artifact met .sha256 in $ADIR"; exit 1; }
( cd "$ADIR" && sha256sum -c --quiet "$ART.sha256" )

echo "::group::DirectAdmin-bestanden ophalen (officieel pakket, vastgezette hashes)"
"$ROOT/scripts/directadmin/fetch.sh" "$ROOT" "$T/da"
echo "::endgroup::"
echo "::group::Originele bronarchieven ophalen (handtekening van Dovecot, onafhankelijke hashes)"
# Dezelfde bestanden en controles als de build: dit zijn de archieven die op
# DA01 in de CustomBuild-cache staan (de eigenaar vergelijkt de SHA-256).
"$ROOT/scripts/fetch-upstream.sh" "$ROOT" "$T/bron" > "$T/bron.log" 2>&1 || { cat "$T/bron.log"; annotate error "VM-test" "bronarchieven niet op te halen of niet te verifiëren"; exit 1; }
( cd "$T/bron" && sha256sum "$DOVECOT_TARBALL" "$PIGEONHOLE_TARBALL" )
echo "::endgroup::"
echo "::group::KVM en het AlmaLinux 8-image"
vm_host_setup
vm_image "$T/img"
echo "::endgroup::"
trap 'vm_stop' EXIT
echo "::group::VM starten en invoer kopiëren"
CPUS="$(nproc)"
vm_start "$T/vm" "$T/img/base.qcow2" 6144 "$CPUS"
vm_push_repo
tar -C "$T" -czf "$T/da.tgz" da
vm_put "$T/da.tgz" /tmp/da.tgz
vm_put "$BV/stage.tar.gz" /tmp/stage-vanilla.tar.gz
vm_put "$ADIR/$ART" "/tmp/$ART"
vm_put "$ADIR/$ART.sha256" "/tmp/$ART.sha256"
vm_put "$T/bron/$DOVECOT_TARBALL" "/tmp/$DOVECOT_TARBALL"
vm_put "$T/bron/$PIGEONHOLE_TARBALL" "/tmp/$PIGEONHOLE_TARBALL"
vm_ssh "sudo tar -xzf /tmp/da.tgz -C /opt/da8/in && sudo mkdir -p /opt/da8/in/bron && sudo mv /tmp/$DOVECOT_TARBALL /tmp/$PIGEONHOLE_TARBALL /opt/da8/in/bron/ && sudo mv /tmp/stage-vanilla.tar.gz /tmp/$ART /tmp/$ART.sha256 /opt/da8/in/ && rm -f /tmp/da.tgz"
rm -f "$T/da.tgz"
vm_ssh 'cat /etc/almalinux-release; uname -r; getenforce; nproc'
echo "::endgroup::"

vm_ssh 'sudo bash /opt/da8/repo/tests/vm/provision.sh' || { annotate error "VM-test" "inrichten van de VM mislukt"; exit 1; }
echo "::group::VM: compiler en ontwikkelpakketten (zoals op een server waar CustomBuild Dovecot heeft gebouwd)"
vm_ssh 'sudo bash /opt/da8/repo/scripts/ci/install-build-deps.sh /opt/da8/repo /opt/da8/out/toolchain' \
  || { annotate error "VM-test" "bouwpakketten niet te installeren in de VM"; exit 1; }
echo "::endgroup::"

rc=0
vm_ssh "sudo /usr/libexec/platform-python -I -B /opt/da8/repo/tests/vm/custombuild.py /opt/da8/in/$ART /opt/da8/out" || rc=1
vm_ssh 'sudo journalctl -u dovecot --no-pager -n 300 > /tmp/journal.txt 2>&1; sudo cp /tmp/journal.txt /opt/da8/out/journal-dovecot.txt;
        sudo tar -C /opt/da8 -czf /tmp/out.tgz out && sudo chown ci /tmp/out.tgz' || true
vm_get /tmp/out.tgz "$T/out.tgz" && tar -xzf "$T/out.tgz" -C "$T" && cp -a "$T/out/." "$OUT/" || true
if [ -f "$OUT/resultaat.md" ]; then
  cat "$OUT/resultaat.md"
  summary < "$OUT/resultaat.md"
fi
[ "$rc" = 0 ] || annotate error "VM-test" "herstel via CustomBuild niet geslaagd; zie resultaat.md en custombuild-log.txt"
exit "$rc"
