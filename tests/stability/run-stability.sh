#!/usr/bin/env bash
# Langdurige stabiliteitstest voor één build (referentie of gepatcht) in een
# tijdelijke AlmaLinux 8-VM op een GitHub-hosted runner.
#
# De VM wordt ingericht zoals bij de integratietest (Dovecot-referentiebuild
# onder systemd met de DirectAdmin-configuratie, Exim 4.100.3, Roundcube,
# PHP-FPM, MariaDB 10.6; tests/vm/provision.sh en tests/vm/mailstack.sh).
# Voor 'gepatcht' wordt daarna het echte artifact met het echte
# installatiescript geïnstalleerd. Vervolgens draait tests/stability/soak.py
# het opgegeven aantal uren gecombineerde mailbelasting.
#
# Alleen synthetische gegevens; de VM is alleen via 127.0.0.1 bereikbaar en
# verdwijnt met de runner. Geen verbinding met DA01.
#
# Gebruik: run-stability.sh <repo-root> <referentie|gepatcht> <uren> <map met artifact> <build-vanilla> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; LABEL="$2"; HOURS="$3"; ADIR="$(cd "$4" && pwd)"; BV="$(cd "$5" && pwd)"; OUT="$6"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
. "$ROOT/scripts/lib/annotate.sh"
. "$ROOT/tests/vm/lib.sh"
case "$LABEL" in referentie|gepatcht) ;; *) echo "::error::onbekende build: $LABEL"; exit 2 ;; esac
printf '%s' "$HOURS" | grep -Eq '^[0-9]+(\.[0-9]+)?$' || { echo "::error::ongeldige duur: $HOURS"; exit 2; }
SECS="$(awk -v h="$HOURS" 'BEGIN { printf "%d", h * 3600 }')"
T="${RUNNER_TEMP:-/tmp}/da8soak"; mkdir -p "$T"
ART="$(cd "$ADIR" && ls -1 ./*.tar.gz | head -1)"; ART="${ART#./}"
[ -f "$ADIR/$ART.sha256" ] || { annotate error "Stabiliteitstest" "geen artifact met .sha256 in $ADIR"; exit 1; }
( cd "$ADIR" && sha256sum -c --quiet "$ART.sha256" )
ART_SHA="$(cut -d' ' -f1 "$ADIR/$ART.sha256")"
REF_SHA="$(sha256sum "$BV/stage.tar.gz" | cut -d' ' -f1)"

echo "::group::DirectAdmin-bestanden ophalen (officieel pakket, vastgezette hashes)"
"$ROOT/scripts/directadmin/fetch.sh" "$ROOT" "$T/da"
echo "::endgroup::"
echo "::group::KVM en het AlmaLinux 8-image"
vm_host_setup
vm_image "$T/img"
echo "::endgroup::"
trap 'vm_stop' EXIT
echo "::group::VM starten en invoer kopiëren"
VM_HOSTNAME=mail.example.test vm_start "$T/vm" "$T/img/base.qcow2" "${SOAK_VM_MEM:-8192}" "${SOAK_VM_CPUS:-3}"
vm_push_repo
tar -C "$T" -czf "$T/da.tgz" da
vm_put "$T/da.tgz" /tmp/da.tgz
vm_put "$BV/stage.tar.gz" /tmp/stage-vanilla.tar.gz
vm_put "$ADIR/$ART" "/tmp/$ART"
vm_put "$ADIR/$ART.sha256" "/tmp/$ART.sha256"
vm_ssh "sudo tar -xzf /tmp/da.tgz -C /opt/da8/in && sudo mv /tmp/stage-vanilla.tar.gz /tmp/$ART /tmp/$ART.sha256 /opt/da8/in/ && rm -f /tmp/da.tgz"
rm -f "$T/da.tgz"
vm_ssh 'cat /etc/almalinux-release; uname -r; getenforce; nproc; free -m | sed -n 2p; df -h / | tail -1'
echo "::endgroup::"

collect() {
  vm_ssh 'sudo bash -c "
    mkdir -p /opt/da8/out/logs
    for u in dovecot exim httpd php-fpm mariadb; do journalctl -u \$u --no-pager -n 600 > /opt/da8/out/logs/journal-\$u.txt 2>&1; done
    for f in /var/log/exim/mainlog /var/log/exim/rejectlog /var/log/exim/paniclog /var/log/roundcube/errors.log \
             /var/log/dovecot.log /var/log/dovecot-lmtp-errors.log /var/log/dovecot-lmtp.log /var/log/maillog; do
      [ -f \$f ] && tail -n 600 \$f | sed -E \"s/\\\"[^\\\"]*[$][^\\\"]*\\\"/<expansie uit exim.conf weggelaten>/g\" > /opt/da8/out/logs/\$(echo \$f | tr / _ | sed s/^_//).txt
    done
    tar -C /opt/da8 -czf /tmp/out.tgz out && chown ci /tmp/out.tgz"' || true
  vm_get /tmp/out.tgz "$T/out.tgz" && tar -xzf "$T/out.tgz" -C "$T" && cp -a "$T/out/." "$OUT/" || true
}

# Toestand van de test in de VM, in het joblog (de artifacts zijn niet overal
# te downloaden). Alleen synthetische gegevens; aangehaalde teksten met een
# $ (expansies uit exim.conf in foutmeldingen van Exim) worden weggelaten.
diagnose() {
  echo "::group::Toestand van de test in de VM"
  vm_ssh_t 120 'sudo sh -c "systemctl status da8-soak --no-pager 2>&1 | head -n 12; echo; cat /opt/da8/out/exitcode 2>/dev/null; echo; tail -n 5 /opt/da8/out/voortgang.txt 2>/dev/null; echo; tail -n 80 /opt/da8/out/soak.log 2>/dev/null"' 2>/dev/null \
    | sed -E 's/"[^"]*[$][^"]*"/<expansie uit exim.conf weggelaten>/g' | cut -c1-400 || true
  echo "::endgroup::"
}

fail() {  # fail <tekst>: resultaat zonder meting
  echo "::endgroup::"
  annotate error "Stabiliteitstest ($LABEL)" "$1"
  diagnose
  collect
  [ -f "$OUT/resultaat.json" ] || printf '{"label": "%s", "oordeel": {"ok": false, "controles": [{"wat": "%s", "ok": false}]}}\n' "$LABEL" "$1" > "$OUT/resultaat.json"
  printf '# Stabiliteitstest (%s)\n\nResultaat: **MISLUKT**: %s\n' "$LABEL" "$1" | tee "$OUT/resultaat.md" | summary
  exit 1
}

echo "::group::Inrichten: Dovecot (referentiebuild), Exim, Roundcube, PHP en MariaDB"
vm_ssh 'sudo bash /opt/da8/repo/tests/vm/provision.sh' || fail "inrichten van de VM (Dovecot) mislukt"
vm_ssh 'sudo bash /opt/da8/repo/tests/vm/mailstack.sh' || fail "inrichten van Exim, Roundcube, PHP en MariaDB mislukt"
echo "::endgroup::"

if [ "$LABEL" = gepatcht ]; then
  echo "::group::Gepatchte build installeren met het echte installatiescript"
  vm_ssh "sudo /opt/da8/repo/deploy/install-da8-security.sh --artifact /opt/da8/in/$ART --sha256 $ART_SHA --apply --yes --allow-warnings --test-account da8test@example.test --test-password-file /root/da8test.pass" \
    || fail "installatie van het artifact in de VM mislukt"
  echo "::endgroup::"
fi
VERSION="$(vm_ssh 'sudo /usr/sbin/dovecot --version')"
echo "Dovecot in de VM: $VERSION"
case "$LABEL:$VERSION" in
  gepatcht:*da8-security*) ;;
  referentie:*da8-security*) fail "de referentie-VM draait de gepatchte build ($VERSION)" ;;
  referentie:*) ;;
  *) fail "de VM draait niet de gepatchte build ($VERSION)" ;;
esac

# Wat er precies wordt getest, komt in het resultaat te staan.
printf '{"artifact": "%s", "artifact_sha256": "%s", "referentie_stage_sha256": "%s", "commit_tests": "%s", "bron_run": "%s", "bron_commit": "%s", "workflow_run": "%s"}\n' \
  "$ART" "$ART_SHA" "$REF_SHA" "${GITHUB_SHA:-onbekend}" "${BRON_RUN:-onbekend}" "${BRON_SHA:-onbekend}" "${GITHUB_RUN_ID:-onbekend}" > "$T/soak-meta.json"
vm_put "$T/soak-meta.json" /tmp/soak-meta.json
vm_ssh 'sudo mv /tmp/soak-meta.json /opt/da8/in/soak-meta.json'

echo "::group::Belasting voorbereiden (accounts, Sieve-regels, grote mailbox)"
ENVS="LOAD_BIG_COUNT=${SOAK_BIG_COUNT:-10000} LOAD_PREFILL=${SOAK_PREFILL:-150}"
vm_ssh "sudo mkdir -p /opt/da8/out && sudo env $ENVS /usr/libexec/platform-python -I -B /opt/da8/repo/tests/stability/soak.py prepare" \
  || fail "voorbereiden van de belasting mislukt"
echo "::endgroup::"

# De belasting draait als eigen systemd-eenheid in de VM: een verbroken
# SSH-verbinding van de runner stopt de test dan niet.
vm_ssh "sudo systemd-run --quiet --unit da8-soak --setenv=LOAD_BIG_COUNT=${SOAK_BIG_COUNT:-10000} --setenv=LOAD_PREFILL=${SOAK_PREFILL:-150} /bin/sh -c '/usr/libexec/platform-python -I -B /opt/da8/repo/tests/stability/soak.py run $LABEL $HOURS /opt/da8/out > /opt/da8/out/soak.log 2>&1; echo \$? > /opt/da8/out/exitcode'" \
  || fail "starten van de belasting mislukt"
echo "Belasting gestart: $LABEL, $HOURS uur ($SECS s). Voortgang elke 5 minuten."

# Wachten: de duur zelf, plus leeglopen van de wachtrij, terugzoeken van
# alle berichten en de indexcontrole.
LIMIT=$(( SECS + ${SOAK_AFTER_LIMIT:-1800} ))
t0=$SECONDS; tp=$SECONDS; misses=0; rc=""
while :; do
  sleep 30
  # De opdracht in de VM slaagt altijd; alleen een mislukte SSH-verbinding
  # geeft hier een lege uitkomst.
  st="$(vm_ssh_t 60 'sudo sh -c "cat /opt/da8/out/exitcode 2>/dev/null || echo loopt; tail -n 1 /opt/da8/out/voortgang.txt 2>/dev/null; true"' 2>/dev/null)" || st=""
  if [ -z "$st" ]; then
    misses=$((misses + 1))
    [ "$misses" -lt 20 ] || { tail -n 40 "$T/vm/console.log" 2>/dev/null | cut -c1-200 || true; fail "de VM reageert niet meer (10 minuten geen SSH)"; }
    continue
  fi
  misses=0
  code="$(printf '%s\n' "$st" | sed -n 1p)"
  line="$(printf '%s\n' "$st" | sed -n 2p)"
  if [ "$code" != loopt ]; then rc="$code"; break; fi
  if [ -n "$line" ] && [ $((SECONDS - tp)) -ge 300 ]; then echo "  $line"; tp=$SECONDS; fi
  if [ $((SECONDS - t0)) -gt "$LIMIT" ]; then
    vm_ssh_t 60 'sudo systemctl kill --signal=SIGKILL da8-soak' || true
    fail "de test was na $LIMIT s nog niet klaar"
  fi
done
echo "Test in de VM klaar na $((SECONDS - t0)) s (exitcode $rc)"
diagnose

collect
[ -f "$OUT/resultaat.json" ] || fail "de test heeft geen resultaat opgeleverd (exitcode $rc); zie soak.log"
python3 "$ROOT/tests/stability/compare.py" een "$OUT/resultaat.json" "$OUT/resultaat.md"
cat "$OUT/resultaat.md"
summary < "$OUT/resultaat.md"
[ "$rc" = 0 ] || annotate error "Stabiliteitstest ($LABEL)" "niet alle harde controles geslaagd; zie resultaat.md"
exit "$rc"
