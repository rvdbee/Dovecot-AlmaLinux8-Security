#!/usr/bin/env bash
# Draait als root IN de tijdelijke test-VM. Richt een DirectAdmin-achtige
# mailserver in met de REFERENTIEBUILD (ongepatcht 2.4.1-4, zoals DA01 nu),
# de DirectAdmin 2.4-configuratie uit het officiële pakket, de DirectAdmin-
# systemd-unit, syslog en synthetische accounts. Geen productiegegevens.
#
# Invoer in /opt/da8/in: stage-vanilla.tar.gz, da/ (uitvoer van
# scripts/directadmin/fetch.sh op de runner).
set -euo pipefail
R=/opt/da8/repo; IN=/opt/da8/in
. "$R/scripts/lib/annotate.sh"
. "$R/scripts/lib/dnf.sh"
export LC_ALL=C

echo "::group::VM: pakketten"
# SELinux: DirectAdmin-servers draaien doorgaans zonder afdwinging. Permissive
# houdt de labels actief (back-up, restorecon en herstel worden dus echt
# getest) zonder dat het beleid de DirectAdmin-maillayout blokkeert. Ook
# vastgelegd in de configuratie: de stroomuitvaltests herstarten de VM.
setenforce 0 || true
sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
getenforce
dnf_check_gpg
mapfile -t RT < <(grep -vE '^\s*(#|$)' "$R/build/packages-runtime.txt")
mapfile -t TP < <(grep -vE '^\s*(#|$)' "$R/build/packages-test.txt")
# strace: de tests wekken er fouten mee op van buitenaf (één systeemaanroep
# op één pad laten mislukken, ophouden of het script daar hard beëindigen).
dnf_install "${RT[@]}" "${TP[@]}" file rsyslog acl attr policycoreutils libselinux-utils lsof psmisc logrotate tar \
  gzip strace e2fsprogs gcc make
systemctl enable --now rsyslog >/dev/null 2>&1 || true
echo "::endgroup::"

echo "::group::VM: referentiebuild en DirectAdmin-configuratie"
DA_DIR="$IN/da" "$R/tests/functional/setup.sh" "$R" "$IN/stage-vanilla.tar.gz"
# Labels volgens het beleid, zoals na een nette installatie.
restorecon -RF /usr/sbin/dovecot /usr/bin/doveadm /usr/bin/doveconf /usr/bin/dsync /usr/bin/dovecot-sysreport /usr/bin/sieve* \
  /usr/lib64/dovecot /usr/libexec/dovecot /etc/dovecot /etc/pam.d/dovecot 2>/dev/null || true
install -m 644 "$IN/da/configure/systemd/dovecot.service" /etc/systemd/system/dovecot.service
[ -f "$IN/da/configure/logrotate/dovecot" ] && install -m 644 "$IN/da/configure/logrotate/dovecot" /etc/logrotate.d/dovecot
systemctl daemon-reload
systemctl enable --now dovecot
for _ in $(seq 1 60); do [ -S /var/run/dovecot/lmtp ] && break; sleep 0.5; done
[ -S /var/run/dovecot/lmtp ] || { journalctl -u dovecot --no-pager | tail -50; exit 1; }
systemctl --no-pager status dovecot | head -5
dovecot --version
echo "::endgroup::"

echo "::group::VM: maildirlock uit de DirectAdmin-bron, gebouwd tegen de referentiebuild"
# Zoals CustomBuild op de server: custombuild/configure/maildirlock/maildirlock.c
# (gecontroleerd tegen directadmin/SHA256SUMS) tegen de geïnstalleerde
# 2.4.1-4-headers en -bibliotheken, met RPATH /usr/lib64/dovecot zoals op de
# productieserver (geen linkerconfiguratie voor Dovecot). Het programma wordt pas in het scenario
# da-maildirlock op zijn plaats gezet; het binaire bestand verlaat de VM niet.
gcc -std=gnu11 -O2 -g -fPIE -pie -fstack-protector-strong -I/usr/include/dovecot \
  -o "$IN/maildirlock-da" "$IN/da/configure/maildirlock/maildirlock.c" \
  -L/usr/lib64/dovecot -Wl,-rpath,/usr/lib64/dovecot -Wl,--disable-new-dtags \
  -ldovecot-storage -ldovecot -lm -ldl
ldd "$IN/maildirlock-da" | grep -E 'dovecot' || true
echo "::endgroup::"

echo "::group::VM: DirectAdmin-omgeving (synthetisch) en testaccounts"
# Minimale DirectAdmin-voetafdruk, zodat de preflight en de bewaking hun
# DirectAdmin-controles uitvoeren. Gesimuleerd: DirectAdmin zelf (licentie)
# draait niet; versions.txt komt uit het echte DirectAdmin-pakket.
CB=/usr/local/directadmin/custombuild
mkdir -p "$CB" /usr/local/directadmin/data/users/da-owner /usr/local/directadmin/conf
cp "$IN/da/versions.txt" "$CB/versions.txt"
cat > "$CB/options.conf" <<'EOF'
dovecot=yes
dovecot_conf=yes
pigeonhole=yes
dovecot_fts=no
exim=yes
eximconf=yes
roundcube=yes
cron=yes
cron_frequency=daily
updates=no
webapps_updates=yes
EOF
# Zoals op DA01: Dovecot vastgezet op 2.4.1 (nieuwere versies bouwen niet op
# AlmaLinux 8); de preflight waarschuwt daarvoor.
printf 'dovecot:2.4.1:\n' > "$CB/custom_versions.txt"
printf 'brute_force_log_scanner=1\n' > /usr/local/directadmin/conf/directadmin.conf
# Synthetische klantdomeinen en -gebruiker (controle op anonimisering)
printf 'example.test\nklant-a.test\n' > /etc/virtual/domains
printf 'example.test: da-owner\nklant-a.test: da-owner\n' > /etc/virtual/domainowners
printf 'example.test\nklant-a.test\n' > /usr/local/directadmin/data/users/da-owner/domains.list
mkdir -p /etc/virtual/klant-a.test
: > /etc/virtual/klant-a.test/passwd

OWNER_UID="$(id -u da-owner)"; MAIL_GID="$(getent group mail | cut -d: -f3)"
hash() { python3 -c 'import crypt,sys; print(crypt.crypt(sys.argv[1], crypt.mksalt(crypt.METHOD_SHA512)))' "$1"; }
for u in carol da8test; do
  home="/home/da-owner/imap/example.test/$u"
  mkdir -p "$home"
  echo "$u:$(hash "VirtTest-Only-$u"):${OWNER_UID}:${MAIL_GID}::${home}:/bin/false" >> /etc/virtual/example.test/passwd
done
chown -R da-owner:mail /home/da-owner/imap
install -m 600 /dev/null /root/da8test.pass
echo "VirtTest-Only-da8test" > /root/da8test.pass
# Bestaande mail van een 'klant' die geen enkele test aanraakt: na installatie
# en rollback moet deze mailbox bit voor bit gelijk zijn.
/usr/libexec/platform-python -I - <<'PY'
import socket
def lmtp(rcpt, n):
    s = socket.socket(socket.AF_UNIX); s.connect("/var/run/dovecot/lmtp"); f = s.makefile("rwb")
    def cmd(c):
        if c: f.write(c.encode() + b"\r\n"); f.flush()
        while True:
            l = f.readline().decode()
            if l[3:4] != "-": return l
    cmd(None); cmd("LHLO provision")
    for i in range(n):
        cmd("MAIL FROM:<archief@example.test>"); assert cmd("RCPT TO:<%s>" % rcpt).startswith("250")
        cmd("DATA")
        body = "Subject: Archiefbericht %d\r\nFrom: archief@example.test\r\nTo: %s\r\n\r\n" % (i, rcpt)
        body += ("Regel %d met synthetische inhoud.\r\n" % i) * (20 + i * 50)
        f.write(body.encode() + b".\r\n"); f.flush()
        l = f.readline().decode(); assert l.startswith("250"), l
    cmd("QUIT")
lmtp("carol@example.test", 25)
print("25 archiefberichten afgeleverd bij carol")
PY
strace -V | head -1
echo "::endgroup::"
echo "VM ingericht (referentiebuild draait onder systemd)."
