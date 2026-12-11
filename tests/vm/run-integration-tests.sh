#!/usr/bin/env bash
# Draait op de GitHub-hosted runner: start een tijdelijke AlmaLinux 8-VM en
# richt die in als DirectAdmin-achtige mailserver met echte onderdelen
# (Dovecot-referentiebuild, Exim 4.100.3, Roundcube 1.7.7, PHP-FPM, MariaDB;
# tests/vm/provision.sh en tests/vm/mailstack.sh). Daarna de mailstromen voor
# en na installatie, rollback en herinstallatie (tests/vm/integration.py).
# Alleen synthetische gegevens; de VM verdwijnt met de runner.
#
# Gebruik: run-integration-tests.sh <repo-root> <map met artifact> <build-vanilla> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; ADIR="$(cd "$2" && pwd)"; BV="$(cd "$3" && pwd)"; OUT="$4"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
. "$ROOT/scripts/lib/annotate.sh"
. "$ROOT/tests/vm/lib.sh"
T="${RUNNER_TEMP:-/tmp}/da8int"; mkdir -p "$T"
ART="$(cd "$ADIR" && ls -1 ./*.tar.gz | head -1)"; ART="${ART#./}"
[ -f "$ADIR/$ART.sha256" ] || { annotate error "Integratietest" "geen artifact met .sha256 in $ADIR"; exit 1; }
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
VM_HOSTNAME=mail.example.test vm_start "$T/vm" "$T/img/base.qcow2" 6144 3
vm_push_repo
tar -C "$T" -czf "$T/da.tgz" da
vm_put "$T/da.tgz" /tmp/da.tgz
vm_put "$BV/stage.tar.gz" /tmp/stage-vanilla.tar.gz
vm_put "$ADIR/$ART" "/tmp/$ART"
vm_put "$ADIR/$ART.sha256" "/tmp/$ART.sha256"
vm_ssh "sudo tar -xzf /tmp/da.tgz -C /opt/da8/in && sudo mv /tmp/stage-vanilla.tar.gz /tmp/$ART /tmp/$ART.sha256 /opt/da8/in/ && rm -f /tmp/da.tgz"
rm -f "$T/da.tgz"
vm_ssh 'cat /etc/almalinux-release; uname -r; hostname -f; getenforce; systemctl --version | head -1'
echo "::endgroup::"

collect() {
  vm_ssh 'sudo bash -c "
    mkdir -p /opt/da8/out/logs
    for u in dovecot exim httpd php-fpm mariadb; do journalctl -u \$u --no-pager -n 400 > /opt/da8/out/logs/journal-\$u.txt 2>&1; done
    for f in /var/log/exim/mainlog /var/log/exim/rejectlog /var/log/exim/paniclog /var/log/roundcube/errors.log \
             /var/log/dovecot.log /var/log/dovecot-lmtp-errors.log /var/log/dovecot-lmtp.log /var/log/maillog; do
      [ -f \$f ] && tail -n 400 \$f | sed -E \"s/\\\"[^\\\"]*[$][^\\\"]*\\\"/<expansie uit exim.conf weggelaten>/g\" > /opt/da8/out/logs/\$(echo \$f | tr / _ | sed s/^_//).txt
    done
    [ -d /opt/da8/out-mailstack ] && cp -a /opt/da8/out-mailstack /opt/da8/out/mailstack
    tar -C /opt/da8 -czf /tmp/out.tgz out && chown ci /tmp/out.tgz"' || true
  vm_get /tmp/out.tgz "$T/out.tgz" && tar -xzf "$T/out.tgz" -C "$T" && cp -a "$T/out/." "$OUT/" || true
}

rc=0
if ! vm_ssh 'sudo bash /opt/da8/repo/tests/vm/provision.sh'; then
  annotate error "Integratietest" "inrichten van de VM (Dovecot) mislukt"; rc=1
elif ! vm_ssh 'sudo bash /opt/da8/repo/tests/vm/mailstack.sh'; then
  annotate error "Integratietest" "inrichten van Exim/Roundcube/PHP/MariaDB mislukt; zie mailstack/"; rc=1
elif ! vm_ssh "sudo /usr/libexec/platform-python -I -B /opt/da8/repo/tests/vm/integration.py /opt/da8/in/$ART /opt/da8/out"; then
  rc=1
fi
collect
if [ -f "$OUT/resultaat.md" ]; then
  cat "$OUT/resultaat.md"
  summary < "$OUT/resultaat.md"
else
  printf '# Integratietest\n\nResultaat: **MISLUKT** (geen resultaat; inrichting mislukt)\n' > "$OUT/resultaat.md"
  printf '{"ok": false, "reden": "inrichting van de test-VM mislukt"}\n' > "$OUT/resultaat.json"
  summary < "$OUT/resultaat.md"
fi
[ "$rc" = 0 ] || annotate error "Integratietest" "niet alle stappen geslaagd; zie resultaat.md en logs/"
exit "$rc"
