#!/usr/bin/env bash
# Richt een geïsoleerde DirectAdmin-achtige Dovecot-omgeving in binnen een
# wegwerp-container. Alleen synthetische accounts, certificaten en mailboxen.
# Gebruik: setup.sh <repo-root> <stage.tar.gz>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; STAGE="$2"
. "$ROOT/scripts/lib/annotate.sh"
# DirectAdmin-configuratie uit het officiële pakket (niet in de repository).
DA_DIR="${DA_DIR:-/tmp/directadmin-files}"
"$ROOT/scripts/directadmin/fetch.sh" "$ROOT" "$DA_DIR"
DA="$DA_DIR/configure"

# 1. Artifact installeren over / (zoals docs/installatie-concept.md stap 4)
tar -xzf "$STAGE" -C / --strip-components=1 --no-overwrite-dir stage
ldconfig

# 2. Systeemgebruikers zoals op een DirectAdmin-server
getent group mail >/dev/null || groupadd -g 12 mail
getent passwd mail >/dev/null || useradd -r -u 8 -g mail -d /var/spool/mail -s /sbin/nologin mail
getent passwd dovecot >/dev/null || useradd -r -s /sbin/nologin -d /usr/libexec/dovecot dovecot
getent passwd dovenull >/dev/null || useradd -r -s /sbin/nologin -d /nonexistent dovenull

# 3. Configuratie: standaard DirectAdmin 2.4-configuratie
rm -rf /etc/dovecot; mkdir -p /etc/dovecot/conf /etc/dovecot/conf.d
cp "$DA/dovecot/2.4/dovecot.conf" /etc/dovecot/dovecot.conf
# Alleen voor de test: logbestanden in plaats van syslog (er draait geen
# syslog in de container). Direct na de versieregels en vóór de
# DirectAdmin-includes, zodat de protocolfilters van DirectAdmin (lmtp,
# sieve) hun eigen logbestanden houden en doveconf niet waarschuwt.
grep -q '^dovecot_storage_version' /etc/dovecot/dovecot.conf
sed -i "/^dovecot_storage_version/r $ROOT/tests/config/test-logging.conf" /etc/dovecot/dovecot.conf
cp "$DA"/dovecot/2.4/conf/*.conf /etc/dovecot/conf/
cp "$DA"/dovecot/2.4/conf.d/*.conf /etc/dovecot/conf.d/
# ip.conf / ssl.conf worden door DirectAdmin gekozen uit de varianten
if ip -6 addr show dev lo 2>/dev/null | grep -q '::1'; then
  cp /etc/dovecot/conf/ip-default.conf /etc/dovecot/conf/ip.conf
else
  cp /etc/dovecot/conf/ip-ipv4.conf /etc/dovecot/conf/ip.conf
  annotate warning "IPv6" "Geen IPv6-loopback in de testcontainer; IPv4-luisteradres gebruikt"
fi
cp /etc/dovecot/conf/ssl-default.conf /etc/dovecot/conf/ssl.conf
# FTS (flatcurve/Xapian) wordt niet gebouwd: DirectAdmin bouwt Xapian
# afzonderlijk en DA01 gebruikt het niet (zie docs). Daarom uitgeschakeld.
rm -f /etc/dovecot/conf.d/90-fts-xapian.conf
cp "$ROOT/tests/config/99-da01-security.conf" /etc/dovecot/conf.d/
cp "$DA/dovecot/pam.d/dovecot" /etc/pam.d/dovecot
# De DirectAdmin-PAM-configuratie gebruikt 'include password-auth'. Op een
# volledige AlmaLinux 8-installatie maakt authselect dat bestand aan; in een
# kale container kan het ontbreken. Alleen dan: authselect-profiel 'minimal',
# of als dat niet kan een gelijkwaardige pam_unix-configuratie.
if [ ! -e /etc/pam.d/password-auth ]; then
  if command -v authselect >/dev/null 2>&1; then
    authselect select minimal --force >/dev/null 2>&1 || true
  fi
  if [ ! -e /etc/pam.d/password-auth ]; then
    cat > /etc/pam.d/password-auth <<'PAM'
auth        required      pam_env.so
auth        sufficient    pam_unix.so try_first_pass
auth        required      pam_deny.so
account     required      pam_unix.so
password    sufficient    pam_unix.so sha512 shadow use_authtok
password    required      pam_deny.so
session     optional      pam_keyinit.so revoke
session     required      pam_limits.so
session     required      pam_unix.so
PAM
  fi
  annotate notice "PAM" "password-auth ontbrak in de testcontainer en is aangemaakt (minimal/pam_unix)"
fi

# 4. Synthetische TLS-certificaten (test-CA)
mkdir -p /etc/dovecot/test-ca
( cd /etc/dovecot/test-ca
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Test CA (synthetisch)" \
      -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=mail.example.test" \
      -keyout server.key -out server.csr 2>/dev/null
  printf 'subjectAltName=DNS:mail.example.test,DNS:localhost,IP:127.0.0.1\n' > ext.cnf
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
      -extfile ext.cnf -out server.crt 2>/dev/null )
cat /etc/dovecot/test-ca/server.crt /etc/dovecot/test-ca/ca.crt > /etc/exim.cert
cp /etc/dovecot/test-ca/server.key /etc/exim.key
chmod 600 /etc/exim.key
openssl dhparam -dsaparam -out /etc/dovecot/dh.pem 2048 2>/dev/null

# 5. Testaccounts
# 5a. Systeemgebruiker (PAM)
useradd -m -s /bin/bash da-pamuser
echo 'da-pamuser:PamTest-Only-123' | chpasswd
# 5b. DirectAdmin-gebruiker die eigenaar is van de virtuele mailboxen
useradd -m -s /bin/bash da-owner
OWNER_UID="$(id -u da-owner)"; MAIL_GID="$(getent group mail | cut -d: -f3)"
mkdir -p /etc/virtual/example.test
hash() { python3 -c 'import crypt,sys; print(crypt.crypt(sys.argv[1], crypt.mksalt(crypt.METHOD_SHA512)))' "$1"; }
# Regelformaat zoals DirectAdmin het schrijft (zeven dubbele punten vóór de
# extra velden), bijvoorbeeld:
#   user:$6$...:503:12::/home/<owner>/imap/<domein>/user:/bin/false:userdb_quota_rule=*:bytes=50M
for u in alice bob quotauser; do
  home="/home/da-owner/imap/example.test/$u"
  mkdir -p "$home"
  line="$u:$(hash "VirtTest-Only-$u"):${OWNER_UID}:${MAIL_GID}::${home}:/bin/false"
  [ "$u" = quotauser ] && line="$line:userdb_quota_rule=*:bytes=65536"
  echo "$line" >> /etc/virtual/example.test/passwd
done
chown -R da-owner:mail /home/da-owner/imap
chmod 640 /etc/virtual/example.test/passwd
chown root:mail /etc/virtual/example.test/passwd
: > /etc/virtual/example.test/passwd_alt

touch /var/log/dovecot.log /var/log/dovecot-info.log /var/log/dovecot-debug.log
echo "Omgeving ingericht."
