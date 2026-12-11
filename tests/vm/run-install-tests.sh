#!/usr/bin/env bash
# Draait op de GitHub-hosted runner: start een tijdelijke AlmaLinux 8-VM,
# richt die in als DirectAdmin-achtige server met de referentiebuild en voert
# de installatie-, rollback- en foutscenario's uit met het echte
# installatie-artifact en de echte scripts.
#
# Gebruik: run-install-tests.sh <repo-root> <map met artifact> <build-vanilla> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; ADIR="$(cd "$2" && pwd)"; BV="$(cd "$3" && pwd)"; OUT="$4"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
. "$ROOT/scripts/lib/annotate.sh"
. "$ROOT/tests/vm/lib.sh"
T="${RUNNER_TEMP:-/tmp}/da8vm"; mkdir -p "$T"
ART="$(cd "$ADIR" && ls -1 ./*.tar.gz | head -1)"; ART="${ART#./}"
[ -f "$ADIR/$ART.sha256" ] || { annotate error "VM-test" "geen artifact met .sha256 in $ADIR"; exit 1; }
( cd "$ADIR" && sha256sum -c --quiet "$ART.sha256" )

echo "::group::DirectAdmin-bestanden ophalen (officieel pakket, vastgezette hashes)"
"$ROOT/scripts/directadmin/fetch.sh" "$ROOT" "$T/da"
echo "::endgroup::"
echo "::group::KVM en het AlmaLinux 8-image"
vm_host_setup
vm_image "$T/img"
echo "::endgroup::"
trap 'vm_stop' EXIT
echo "::group::VM starten en invoer kopiëren"
vm_start "$T/vm" "$T/img/base.qcow2" 6144 2
vm_push_repo
tar -C "$T" -czf "$T/da.tgz" da
vm_put "$T/da.tgz" /tmp/da.tgz
vm_put "$BV/stage.tar.gz" /tmp/stage-vanilla.tar.gz
vm_put "$ADIR/$ART" "/tmp/$ART"
vm_put "$ADIR/$ART.sha256" "/tmp/$ART.sha256"
vm_ssh "sudo tar -xzf /tmp/da.tgz -C /opt/da8/in && sudo mv /tmp/stage-vanilla.tar.gz /tmp/$ART /tmp/$ART.sha256 /opt/da8/in/ && rm -f /tmp/da.tgz"
rm -f "$T/da.tgz"
vm_ssh 'cat /etc/almalinux-release; uname -r; getenforce; systemctl --version | head -1'
echo "::endgroup::"

vm_ssh 'sudo bash /opt/da8/repo/tests/vm/provision.sh' || { annotate error "VM-test" "inrichten van de VM mislukt"; exit 1; }
rc=0
SC="sudo /usr/libexec/platform-python -I -B /opt/da8/repo/tests/vm/scenarios.py /opt/da8/in/$ART /opt/da8/out"
vm_ssh "$SC" || rc=1

# Stroomuitval in vier fasen. De VM herstart zichzelf zonder sync (sysrq b);
# daarom start elke fase los van de SSH-sessie (systemd-run) en wacht de
# runner tot de VM met een ander boot-id terug is.
boot_id() { vm_ssh_t 60 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || true; }
for c in voorbereiden omschakelen na-installatie terugzetten; do
  echo "::group::Stroomuitval: $c"
  old="$(boot_id)"
  vm_ssh "sudo systemd-run --quiet --collect --setenv=LC_ALL=C.UTF-8 --unit da8-stroom-$c /usr/libexec/platform-python -I -B /opt/da8/repo/tests/vm/scenarios.py /opt/da8/in/$ART /opt/da8/out stroom-voor $c" || true
  new=""; t0=$SECONDS
  while [ $((SECONDS - t0)) -lt 600 ]; do
    sleep 5
    new="$(boot_id)"
    if [ -n "$new" ] && [ "$new" != "$old" ]; then break; fi
    # Zelfde boot-id en de eenheid is klaar: de stroomuitval is niet opgewekt.
    # Geen antwoord telt niet: dan is de VM waarschijnlijk net aan het herstarten.
    case "$(vm_ssh_t 60 "systemctl is-active da8-stroom-$c" 2>/dev/null || true)" in
      inactive|failed) [ "$(boot_id)" = "$old" ] && break ;;
    esac
  done
  if [ -n "$new" ] && [ "$new" != "$old" ]; then
    echo "VM herstart na $((SECONDS - t0)) s"
  else
    annotate warning "VM-test" "stroomuitval '$c' is niet opgewekt of de VM kwam niet terug"
  fi
  vm_ssh "$SC stroom-na $c" || rc=1
  echo "::endgroup::"
done
vm_ssh "$SC afronden" || rc=1
vm_ssh 'sudo journalctl -u dovecot --no-pager -n 300 > /tmp/journal.txt 2>&1; sudo cp /tmp/journal.txt /opt/da8/out/journal-dovecot.txt;
        sudo tar -C /opt/da8 -czf /tmp/out.tgz out && sudo chown ci /tmp/out.tgz' || true
vm_get /tmp/out.tgz "$T/out.tgz" && tar -xzf "$T/out.tgz" -C "$T" && cp -a "$T/out/." "$OUT/" || true
if [ -f "$OUT/resultaat.md" ]; then
  cat "$OUT/resultaat.md"
  summary < "$OUT/resultaat.md"
fi
[ "$rc" = 0 ] || annotate error "VM-test" "niet alle scenario's geslaagd; zie resultaat.md en uitvoer-*.txt"
exit "$rc"
