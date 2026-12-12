#!/usr/bin/env bash
# Draait als root IN de test-VM, na provision.sh. Installeert de rest van een
# DirectAdmin-mailserver met echte onderdelen:
#   - Exim 4.100.3 uit de officiële, ondertekende bron, gebouwd met de
#     Makefile van DirectAdmin en met DirectAdmins exim.conf, exim.pl,
#     system_filter en strings (uit het officiële DirectAdmin-pakket);
#   - MariaDB 10.6 Community uit de officiële repository van MariaDB, en PHP
#     (php-fpm) met Apache uit de officiële AlmaLinux 8-repo's;
#   - Roundcube 1.7.7 (officiële, ondertekende release) met de
#     DirectAdmin-configuratie en de plugins password, archive, zipdownload
#     en managesieve.
# Afwijkingen van een echte DirectAdmin-server worden in
# /opt/da8/out-mailstack/afwijkingen.txt vastgelegd.
set -euo pipefail
R=/opt/da8/repo; IN=/opt/da8/in; DA="$IN/da/configure"
. "$R/scripts/lib/annotate.sh"
. "$R/scripts/lib/dnf.sh"
. "$R/tests/vm/versions.env"
O=/opt/da8/out-mailstack; mkdir -p "$O"
DEV="$O/afwijkingen.txt"; : > "$DEV"
dev() { echo "- $*" >> "$DEV"; echo "AFWIJKING: $*"; }
CURL=(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --retry-delay 5 --max-time 600)
export LC_ALL=C
W=/opt/da8/build; mkdir -p "$W"

verify_sig() {  # verify_sig <bestand> <handtekening> <sleutelbestand> <verwachte sleutel-ID (lang)>
  local k; k="$(mktemp -d)"
  gpg --homedir "$k" --batch --quiet --import "$3" 2>/dev/null
  gpg --homedir "$k" --batch --status-fd 1 --verify "$2" "$1" 2>/dev/null > "$k/status" || true
  if ! grep -q "^\[GNUPG:\] VALIDSIG .*$4" "$k/status" && ! grep -q "^\[GNUPG:\] GOODSIG $4" "$k/status"; then
    cat "$k/status"; echo "::error::handtekening van $(basename "$1") ongeldig of niet van $4"; return 1
  fi
  echo "handtekening OK: $(grep '^\[GNUPG:\] VALIDSIG' "$k/status" | awk '{print $3}') ($(basename "$1"))"
}

echo "::group::Exim ${EXIM_VERSION}: bron ophalen en controleren"
dnf_check_gpg
# perl-experimental: nodig voor het hulpprogramma exim_msgdate (Exim 4.98+)
dnf_install gcc make patch perl-devel perl-ExtUtils-Embed perl-experimental pcre2-devel openssl-devel libdb-devel gnupg2 xz bzip2 \
  pam-devel libidn2-devel sqlite-devel openldap-devel cyrus-sasl-devel
T="exim-${EXIM_VERSION}.tar.xz"
got=0
for u in $EXIM_URLS; do
  if "${CURL[@]}" -o "$W/$T" "$u/$T" && "${CURL[@]}" -o "$W/$T.asc" "$u/$T.asc"; then got=1; break; fi
done
[ "$got" = 1 ] || { echo "::error::Exim-bron niet gevonden"; exit 1; }
echo "$EXIM_SHA256  $W/$T" | sha256sum -c --quiet - || { echo "::error::SHA-256 van $T wijkt af"; exit 1; }
"${CURL[@]}" -o "$W/exim-keyring.asc" "$EXIM_KEYRING_URL"
verify_sig "$W/$T" "$W/$T.asc" "$W/exim-keyring.asc" "$EXIM_SIGNER"
rm -rf "$W/exim-${EXIM_VERSION}"; tar -xJf "$W/$T" -C "$W"
echo "::endgroup::"

echo "::group::Exim bouwen met de Makefile van DirectAdmin"
echo "Bestanden in het DirectAdmin-pakket voor Exim (alleen namen):"
( cd "$DA/exim" && find . -type f | sort | sed 's#^\./#  #' )
cd "$W/exim-${EXIM_VERSION}"
# Exim-patches uit het DirectAdmin-pakket: toepassen als ze zonder fuzz op
# deze versie passen (zoals CustomBuild patches voor de actuele versie
# meelevert); andere worden alleen vermeld.
for pf in "$IN"/da/patches/exim*.patch; do
  [ -f "$pf" ] || continue
  applied=""
  for lvl in 1 0; do
    if patch -p"$lvl" --dry-run --fuzz=0 -s < "$pf" > /dev/null 2>&1; then
      patch -p"$lvl" --fuzz=0 -s < "$pf"; applied=1; break
    fi
  done
  reverse=""
  if [ -z "$applied" ]; then
    for lvl in 1 0; do
      if patch -p"$lvl" -R --dry-run --fuzz=0 -s < "$pf" > /dev/null 2>&1; then reverse=1; break; fi
    done
  fi
  if [ -n "$applied" ]; then
    echo "DirectAdmin-patch toegepast: $(basename "$pf")"
    dev "DirectAdmin-patch $(basename "$pf") toegepast op Exim ${EXIM_VERSION}"
  elif [ -n "$reverse" ]; then
    echo "DirectAdmin-patch zit al in Exim ${EXIM_VERSION} (omgekeerd toepasbaar): $(basename "$pf")"
  else
    echo "DirectAdmin-patch past niet op ${EXIM_VERSION} (niet toegepast): $(basename "$pf")"
    dev "DirectAdmin-patch $(basename "$pf") past niet zonder fuzz op Exim ${EXIM_VERSION} en is niet toegepast"
  fi
done
if [ -f "$DA/exim/Makefile" ]; then
  cp "$DA/exim/Makefile" Local/Makefile
else
  # Het DirectAdmin-pakket bevat geen Exim-Makefile: CustomBuild stelt die
  # tijdens de build samen. Hier: src/EDITME met de paden van DirectAdmin
  # (/usr/sbin/exim, /etc/exim.conf, gebruiker mail, /var/spool/exim,
  # /var/log/exim) en de onderdelen die de DirectAdmin-configuratie gebruikt.
  pidf="$(sed -n 's/^PIDFile=//p' "$DA/systemd/exim.service" | head -1)"
  sed -e 's#^BIN_DIRECTORY=.*#BIN_DIRECTORY=/usr/sbin#' \
      -e 's#^CONFIGURE_FILE=.*#CONFIGURE_FILE=/etc/exim.conf#' \
      -e 's#^EXIM_USER=.*#EXIM_USER=ref:mail#' \
      -e 's#^SPOOL_DIRECTORY=.*#SPOOL_DIRECTORY=/var/spool/exim#' src/EDITME > Local/Makefile
  {
    echo "EXIM_GROUP=ref:mail"
    echo "LOG_FILE_PATH=/var/log/exim/%slog"
    [ -n "$pidf" ] && echo "PID_FILE_PATH=$pidf"
    printf '%s\n' USE_OPENSSL=yes "TLS_LIBS=-lssl -lcrypto" USE_DB=yes DBMLIB=-ldb \
      LOOKUP_DBM=yes LOOKUP_LSEARCH=yes LOOKUP_DNSDB=yes LOOKUP_CDB=yes LOOKUP_DSEARCH=yes LOOKUP_PASSWD=yes \
      ROUTER_ACCEPT=yes ROUTER_DNSLOOKUP=yes ROUTER_IPLITERAL=yes ROUTER_MANUALROUTE=yes ROUTER_REDIRECT=yes \
      TRANSPORT_APPENDFILE=yes TRANSPORT_AUTOREPLY=yes TRANSPORT_PIPE=yes TRANSPORT_SMTP=yes TRANSPORT_LMTP=yes \
      SUPPORT_MAILDIR=yes AUTH_PLAINTEXT=yes AUTH_CRAM_MD5=yes AUTH_DOVECOT=yes HAVE_ICONV=yes \
      WITH_CONTENT_SCAN=yes SUPPORT_PROXY=yes SUPPORT_SRS=yes EXIM_PERL=perl.o
  } >> Local/Makefile
  dev "Geen Exim-Makefile in het DirectAdmin-pakket (CustomBuild stelt die zelf samen): Local/Makefile door de test samengesteld uit src/EDITME met de DirectAdmin-paden${pidf:+ en PID-bestand $pidf}; zonder SPF, DMARC en I18N (bibliotheken niet in de officiële AlmaLinux 8-repo's)"
fi
echo "Ingeschakelde onderdelen volgens de DirectAdmin-Makefile (alleen namen):"
grep -oE '^(SUPPORT|LOOKUP|AUTH|EXPERIMENTAL|ROUTER|TRANSPORT|EXIM_PERL|USE_[A-Z]+|DISABLE)[A-Z0-9_]*' Local/Makefile \
  | sort -u | tr '\n' ' '; echo
# DirectAdmin bouwt een eigen OpenSSL in /usr/local/openssl als die er is;
# in de test-VM de OpenSSL van AlmaLinux (zoals CustomBuild zonder eigen OpenSSL).
if [ ! -d /usr/local/openssl/lib ]; then
  sed -i 's#^TLS_LIBS=.*#TLS_LIBS=-lssl -lcrypto#; s#^TLS_INCLUDE=.*#TLS_INCLUDE=#' Local/Makefile
  dev "Exim gelinkt tegen de OpenSSL van AlmaLinux 8 (geen /usr/local/openssl)"
fi
if grep -qE '^SUPPORT_SPF=yes' Local/Makefile && ! rpm -q libspf2-devel >/dev/null 2>&1; then
  sed -i 's/^SUPPORT_SPF=yes/# SUPPORT_SPF=yes (test-VM: libspf2 niet in de officiële repo'"'"'s)/' Local/Makefile
  sed -i -E 's/[[:space:]]*-lspf2\b//g' Local/Makefile
  dev "Exim zonder SPF-ondersteuning (libspf2 staat niet in de officiële AlmaLinux 8-repo's)"
fi
grep -qE '^EXIM_PERL=' Local/Makefile || { echo "EXIM_PERL=perl.o" >> Local/Makefile; dev "EXIM_PERL toegevoegd (nodig voor exim.pl)"; }
# De Perl-linkopties van AlmaLinux 8 (ExtUtils::Embed ldopts met
# redhat-hardened-ld) linken exim als PIE; dan moeten alle objecten
# positie-onafhankelijk zijn.
ldo="$(perl -MExtUtils::Embed -e ldopts 2>/dev/null || true)"
case "$ldo" in *redhat-hardened-ld*)
  # OS/Makefile-Linux zet 'CFLAGS ?= ...'; Local/Makefile komt later in de
  # samengestelde makefile, dus '+=' vult de geldende waarde aan.
  if ! grep -E '^CFLAGS[[:space:]]*[+?:]?=' Local/Makefile | grep -qE -- '-f(PIC|PIE)'; then
    echo "CFLAGS += -fPIE" >> Local/Makefile
    dev "CFLAGS aangevuld met -fPIE (de Perl-linkopties van AlmaLinux 8 maken van exim een PIE)"
  fi;;
esac
if ! make -j"$(nproc)" > "$O/exim-build.log" 2>&1; then
  tail -60 "$O/exim-build.log"; echo "::error::Exim-build mislukt"; exit 1
fi
make install > "$O/exim-install.log" 2>&1 || { tail -40 "$O/exim-install.log"; exit 1; }
# exim_install zet de binary als exim-<versie>-<n> neer en maakt alleen een
# koppeling 'exim' als EXIM_INSTALL_ARG geen -no_symlink bevat. De
# DirectAdmin-unit start /usr/sbin/exim; CustomBuild legt die koppeling zelf.
BIN="$(sed -nE 's/^BIN_DIRECTORY[[:space:]]*=[[:space:]]*//p' Local/Makefile | tail -1)"; BIN="${BIN:-/usr/exim/bin}"
if [ ! -x /usr/sbin/exim ]; then
  if [ ! -x "$BIN/exim" ]; then
    vbin="$(ls -1t "$BIN"/exim-4* 2>/dev/null | head -1 || true)"
    if [ -z "$vbin" ]; then
      tail -40 "$O/exim-install.log"; echo "::error::geen Exim-binary gevonden na make install"; exit 1
    fi
    ln -sf "$(basename "$vbin")" "$BIN/exim"
    dev "Exim-binary geïnstalleerd als $(basename "$vbin") zonder koppeling 'exim'; de test legt die koppeling (zoals CustomBuild)"
  fi
  [ "$BIN/exim" -ef /usr/sbin/exim ] || ln -sf "$BIN/exim" /usr/sbin/exim
fi
cd /
ln -sf /usr/sbin/exim /usr/sbin/sendmail
/usr/sbin/exim -bV -C /dev/null 2>&1 | head -20 | tee "$O/exim-bV.txt" || true
echo "::endgroup::"

echo "::group::Exim-configuratie van DirectAdmin"
for f in exim.conf exim.pl exim.strings.conf system_filter.exim exim.dkim.conf; do
  [ -f "$DA/exim/$f" ] && install -m 644 "$DA/exim/$f" "/etc/$f"
done
chmod 755 /etc/exim.pl
# exim.variables.conf maakt CustomBuild aan uit de standaardwaarden in het
# pakket. Staat zo'n standaardbestand in het pakket, dan dat; anders alleen
# de opties die exim.conf zelf niet zet, met de gangbare DirectAdmin-waarden.
if grep -q 'exim.variables.conf' /etc/exim.conf; then
  vdef="$(find "$DA/exim" -maxdepth 1 -type f -name 'exim.variables.conf*' | sort | head -1)"
  if [ -n "$vdef" ]; then
    install -m 644 "$vdef" /etc/exim.variables.conf
    echo "exim.variables.conf uit het pakket: $(basename "$vdef")"
  else
    : > /etc/exim.variables.conf
    for kv in "daemon_smtp_ports=25 : 465 : 587" "tls_on_connect_ports=465" "message_size_limit=50M" \
              "tls_certificate=/etc/exim.cert" "tls_privatekey=/etc/exim.key"; do
      k="${kv%%=*}"
      grep -qE "^\s*$k\s*=" /etc/exim.conf || echo "$k = ${kv#*=}" >> /etc/exim.variables.conf
    done
    dev "exim.variables.conf door de test aangemaakt (niet in het pakket): $(tr '\n' ';' < /etc/exim.variables.conf)"
  fi
fi
# Alle bestanden onder /etc/virtual waar exim.conf naar verwijst: aanmaken
# (leeg) als ze ontbreken, ook per domein, zoals DirectAdmin dat doet.
/usr/libexec/platform-python -I - <<'PY'
import os, re
conf = open("/etc/exim.conf", encoding="utf-8", errors="replace").read()
for inc in re.findall(r'(?m)^\s*\.include(?:_if_exists)?\s+(\S+)', conf):
    if os.path.exists(inc):
        conf += open(inc, encoding="utf-8", errors="replace").read()
import pwd
domains = [l.strip() for l in open("/etc/virtual/domains") if l.strip()]
mail = pwd.getpwnam("mail")
made = []
DOMVAR = re.compile(r'\$\{lc:\$\{?domain(?:_data)?\}?\}|\$\{domain(?:_data)?\}|\$domain(?:_data)?(?![A-Za-z0-9_])')
# Wat DirectAdmin bij een nieuw domein aanmaakt (leeg als er niets in staat).
paths = set(re.findall(r'/etc/virtual/[A-Za-z0-9_.${}:/-]+', conf))
# exim.pl (SMTP-authenticatie, verzendlimieten) verwijst ook naar paden onder
# /etc/virtual, bijvoorbeeld mappen per gebruiker.
if os.path.exists("/etc/exim.pl"):
    paths |= set(re.findall(r'/etc/virtual/[A-Za-z0-9_.${}:/-]+',
                            open("/etc/exim.pl", encoding="utf-8", errors="replace").read()))
paths |= set("/etc/virtual/${domain}/" + n for n in ("aliases", "autoresponder.conf", "vacation.conf", "filter",
                                                    "filter.conf", "passwd", "quota"))
cands_all = set()
for raw in paths:
    # alleen het pad zelf: het domein behouden, afkappen bij de eerste
    # overige expansie ({, }, $)
    p = DOMVAR.sub("\0", raw)
    p = re.split(r'[{}$]', p)[0].replace("\0", "${domain}")
    cands_all.update([p.replace("${domain}", d) for d in domains] if "${domain}" in p else [p])
# Mappen: paden met een slash aan het eind, en paden waar een ander pad onder
# valt (exim.pl plakt bijvoorbeeld een bestandsnaam achter een map).
dirs = set(c.rstrip("/") for c in cands_all if c.endswith("/"))
files = set(c for c in cands_all if not c.endswith("/"))
for f in list(files):
    if any(o != f and o.startswith(f + "/") for o in cands_all):
        files.discard(f)
        dirs.add(f)
for d in sorted(dirs):
    # /etc/virtual/<map> of /etc/virtual/<domein>/<map>
    if d.count("/") in (3, 4) and not os.path.lexists(d):
        os.makedirs(d)
        os.chown(d, mail.pw_uid, mail.pw_gid)
        os.chmod(d, 0o750)
        made.append(d + "/")
for c in sorted(files):
    if os.path.lexists(c) or not os.path.isdir(os.path.dirname(os.path.dirname(c)) or "/"):
        continue
    os.makedirs(os.path.dirname(c), exist_ok=True)
    open(c, "a").close()
    os.chown(c, mail.pw_uid, mail.pw_gid)
    os.chmod(c, 0o644)
    made.append(c)
print("aangemaakt (leeg): %d bestanden en mappen onder /etc/virtual" % len(made))
PY
# Benoemde lijsten (+naam) die exim.conf gebruikt maar niet zelf definieert,
# maakt DirectAdmin aan in exim.variables.conf. Exim merkt een ontbrekende
# lijst pas bij gebruik (451 bij RCPT). Alleen de namen worden gelogd; de
# test definieert ze: lijsten met 'relay' in de naam alleen localhost, de
# rest leeg.
if [ -f /etc/exim.variables.conf ]; then
  nl="$(/usr/libexec/platform-python -I - <<'PY'
import os, re
conf = open("/etc/exim.conf", encoding="utf-8", errors="replace").read()
for inc in re.findall(r'(?m)^\s*\.include(?:_if_exists)?\s+(\S+)', conf):
    if os.path.exists(inc):
        conf += "\n" + open(inc, encoding="utf-8", errors="replace").read()
KW = r'(?:hostlist|domainlist|addresslist|localpartlist)(?:_cache)?'
defined = set(re.findall(r'(?m)^\s*' + KW + r'\s+([A-Za-z0-9_]+)\s*=', conf))
SPECIAL = {"include_unknown", "ignore_unknown", "include_defer", "ignore_defer"}
REF = re.compile(r'(?:^|[\s:!])\+([A-Za-z0-9_]+)')
def kind(opt):
    o = opt.lower()
    if "host" in o:
        return "hostlist"
    if "domain" in o:
        return "domainlist"
    if "local_part" in o:
        return "localpartlist"
    if "sender" in o or "recipient" in o or "address" in o:
        return "addresslist"
    return None
refs = {}
ACL = r'(?:(?:accept|defer|deny|discard|drop|require|warn)\s+)?'
for m in re.finditer(r'(?m)^\s*' + ACL + r'!?\s*([a-z_]+)\s*=\s*(.*)$', conf):
    k = kind(m.group(1))
    if k:
        for n in REF.findall(m.group(2)):
            refs.setdefault(n, k)
FN = {"domain": "domainlist", "ip": "hostlist", "address": "addresslist", "local_part": "localpartlist"}
for fn, arg in re.findall(r'match_(domain|ip|address|local_part)\{[^{}]*\}\{([^{}]*)\}', conf):
    for n in REF.findall(arg):
        refs.setdefault(n, FN[fn])
for n, k in sorted(refs.items()):
    if n not in defined and n not in SPECIAL:
        print("%s %s" % (k, n))
PY
)"
  if [ -n "$nl" ]; then
    { echo; echo "# Door de test-VM gedefinieerd (in DirectAdmin maakt CustomBuild deze aan)"
      while read -r k n; do
        case "$k:$n" in hostlist:*relay*) echo "$k $n = 127.0.0.1 : ::1";; *) echo "$k $n =";; esac
      done <<< "$nl"; } >> /etc/exim.variables.conf
    dev "benoemde Exim-lijsten die exim.conf gebruikt maar niet definieert, door de test gedefinieerd (lijsten met 'relay' in de naam: alleen localhost; overige leeg): $(echo "$nl" | awk '{print $2}' | tr '\n' ' ')"
  fi
fi
# Doorsturen (DirectAdmin-forwarder) en een systeemgebruiker als afzender.
echo "doorstuur: bob@example.test" >> /etc/virtual/example.test/aliases
mkdir -p /var/spool/exim /var/log/exim; chown mail:mail /var/spool/exim /var/log/exim
[ -f /etc/exim.cert ] && chown mail:mail /etc/exim.cert /etc/exim.key
# Systeemgebruikers en -groepen die DirectAdmin bij zijn eigen installatie
# aanmaakt en waar exim.conf naar verwijst (bijvoorbeeld majordomo): Exim
# controleert ze bij het inlezen. Alleen namen uit 'user =' / 'group =' en
# uit de foutmelding; aangemaakt als systeemaccount zonder login.
made_ids=""
mk_user() { id -u "$1" >/dev/null 2>&1 || { useradd -r -M -d /nonexistent -s /sbin/nologin "$1"; made_ids="$made_ids gebruiker:$1"; }; }
mk_group() { getent group "$1" >/dev/null 2>&1 || { groupadd -r "$1"; made_ids="$made_ids groep:$1"; }; }
for u in $(cat /etc/exim.conf /etc/exim.*.conf 2>/dev/null | sed -nE 's/^[[:space:]]*user[[:space:]]*=[[:space:]]*([a-z_][a-z0-9_-]*)[[:space:]]*$/\1/p' | sort -u); do mk_user "$u"; done
for g in $(cat /etc/exim.conf /etc/exim.*.conf 2>/dev/null | sed -nE 's/^[[:space:]]*group[[:space:]]*=[[:space:]]*([a-z_][a-z0-9_-]*)[[:space:]]*$/\1/p' | sort -u); do mk_group "$g"; done
ok=0
for _ in 1 2 3 4 5 6; do
  if /usr/sbin/exim -bV > "$O/exim-config-check.txt" 2>&1; then ok=1; break; fi
  miss="$(sed -nE 's/^[[:space:]]*(user|group) ([a-z_][a-z0-9_-]*) was not found.*/\1 \2/p' "$O/exim-config-check.txt" | head -1)"
  case "$miss" in
    user\ *) mk_user "${miss#user }";;
    group\ *) mk_group "${miss#group }";;
    *) break;;
  esac
done
[ -n "$made_ids" ] && dev "Systeemaccounts die DirectAdmin zelf aanmaakt, door de test aangemaakt:$made_ids"
if [ "$ok" != 1 ]; then
  cat "$O/exim-config-check.txt"; echo "::error::Exim weigert de DirectAdmin-configuratie"; exit 1
fi
head -12 "$O/exim-config-check.txt"
# DNS voor de testdomeinen. Een echte server heeft DNS waarin de MX van zijn
# domeinen naar hemzelf wijst. Exim met de DirectAdmin-configuratie zoekt bij
# mail van een ingelogde afzender eerst de MX van het ontvangende domein op
# (router lookuphost); zonder DNS is elk adres dan onbereikbaar. In de VM:
# dnsmasq op 127.0.0.1 met per domein uit /etc/virtual/domains een MX naar het
# eigen adres (niet loopback); andere namen via de oorspronkelijke resolvers.
dnf_install dnsmasq bind-utils
ip4="$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)"
[ -n "$ip4" ] || { echo "::error::geen IPv4-adres buiten loopback voor de test-DNS"; exit 1; }
[ -f /etc/resolv.conf.da8-upstream ] || cp /etc/resolv.conf /etc/resolv.conf.da8-upstream
{
  echo "listen-address=127.0.0.1"
  echo "bind-interfaces"
  echo "resolv-file=/etc/resolv.conf.da8-upstream"
  echo "host-record=mail.example.test,$ip4"
  while read -r d; do
    [ -n "$d" ] || continue
    echo "mx-host=$d,mail.example.test,10"
    [ "$d" = mail.example.test ] || echo "host-record=$d,$ip4"
  done < /etc/virtual/domains
} > /etc/dnsmasq.d/da8-test.conf
mkdir -p /etc/NetworkManager/conf.d
printf '[main]\ndns=none\n' > /etc/NetworkManager/conf.d/90-da8-test-dns.conf
systemctl reload NetworkManager > /dev/null 2>&1 || true
systemctl enable --now dnsmasq > /dev/null
printf 'nameserver 127.0.0.1\noptions timeout:2 attempts:2\n' > /etc/resolv.conf
mx="$(dig +short +time=2 +tries=2 MX example.test 2>/dev/null | tr '\n' ' ')"
echo "test-DNS: MX example.test -> ${mx:-geen antwoord}; mail.example.test -> $(dig +short A mail.example.test | head -1)"
[ -n "$mx" ] || { journalctl -u dnsmasq --no-pager | tail -20; echo "::error::test-DNS geeft geen MX voor example.test"; exit 1; }
getent hosts almalinux.org > /dev/null || echo "::warning::test-DNS: externe namen worden niet opgelost"
dev "DNS voor de testdomeinen via dnsmasq in de VM: MX van elk domein uit /etc/virtual/domains naar de VM zelf ($ip4); andere namen via de resolvers van de runner"
install -m 644 "$DA/systemd/exim.service" /etc/systemd/system/exim.service
systemctl daemon-reload
systemctl enable --now exim
sleep 2
systemctl --no-pager status exim | head -5
ss -ltnp | grep -E ':(25|465|587)\b' || { journalctl -u exim --no-pager | tail -30; echo "::error::Exim luistert niet"; exit 1; }
echo "::endgroup::"

echo "::group::MariaDB ${MARIADB_SERIES} Community (officiële MariaDB-repository), PHP en Apache (AlmaLinux 8)"
# DA01 gebruikt MariaDB 10.6 Enterprise. De test gebruikt MariaDB 10.6
# Community uit de officiële repository van MariaDB (pakketten ondertekend
# met de vastgezette sleutel). Community en Enterprise zijn niet identiek
# (Enterprise heeft eigen releases, backports en extra plugins); AlmaLinux 8
# zelf levert geen 10.6 (AppStream: 10.3, 10.5 en 10.11).
dnf -y -q module reset php mariadb > /dev/null 2>&1 || true
mariadb_repo() {  # mariadb_repo <baseurl>: repository met vastgezette sleutel
  cat > /etc/yum.repos.d/mariadb-test.repo <<EOR
[mariadb-test]
name=MariaDB ${MARIADB_SERIES} Community (test-VM)
baseurl=$1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-MariaDB-test
gpgcheck=1
repo_gpgcheck=0
module_hotfixes=1
enabled=1
EOR
}
MDB=""
if "${CURL[@]}" -o "$W/mariadb-key.asc" "$MARIADB_KEY_URL"; then
  k="$(mktemp -d)"
  fprs="$(gpg --homedir "$k" --batch --with-colons --show-keys "$W/mariadb-key.asc" 2>/dev/null | awk -F: '$1=="fpr"{print $10}')"
  if printf '%s\n' "$fprs" | grep -qx "$MARIADB_SIGNER"; then
    # Alleen de vastgezette sleutel wordt vertrouwd, ook als het bestand er meer bevat.
    gpg --homedir "$k" --batch --quiet --import "$W/mariadb-key.asc" 2>/dev/null
    gpg --homedir "$k" --batch --armor --export "$MARIADB_SIGNER" > /etc/pki/rpm-gpg/RPM-GPG-KEY-MariaDB-test
    for base in $MARIADB_REPOS; do
      mariadb_repo "$base"
      dnf clean metadata > /dev/null 2>&1 || true
      if timeout 900 dnf -y -q --setopt=install_weak_deps=False install MariaDB-server MariaDB-client; then
        MDB="$base"; break
      fi
      echo "MariaDB ${MARIADB_SERIES} niet te installeren vanaf $base"
    done
  else
    echo "::warning::sleutelbestand van MariaDB bevat de vastgezette sleutel $MARIADB_SIGNER niet"
  fi
else
  echo "::warning::sleutel van MariaDB niet op te halen"
fi
if [ -n "$MDB" ]; then
  # De handtekening staat afhankelijk van het pakket in een van deze vier velden.
  sig="$(rpm -q --qf '%|RSAHEADER?{%{RSAHEADER:pgpsig}}:{%|DSAHEADER?{%{DSAHEADER:pgpsig}}:{%|SIGPGP?{%{SIGPGP:pgpsig}}:{%|SIGGPG?{%{SIGGPG:pgpsig}}:{geen}|}|}|}|' MariaDB-server)"
  echo "MariaDB-server $(rpm -q --qf '%{VERSION}-%{RELEASE}' MariaDB-server), ondertekend: $sig"
  want="$(printf '%s' "$MARIADB_SIGNER" | tail -c 16 | tr 'A-F' 'a-f')"
  printf '%s' "$sig" | tr 'A-F' 'a-f' | grep -q "key id $want" \
    || { echo "::error::MariaDB-server is niet ondertekend met de vastgezette sleutel"; exit 1; }
  rpm -q MariaDB-server --qf '%{VERSION}\n' | grep -q "^${MARIADB_SERIES}\." \
    || { echo "::error::geïnstalleerde MariaDB is niet ${MARIADB_SERIES}"; exit 1; }
  dev "MariaDB $(rpm -q --qf '%{VERSION}' MariaDB-server) Community uit de repository van MariaDB ($MDB); DA01 gebruikt MariaDB 10.6 Enterprise, dat niet identiek is aan Community (eigen releases, backports en plugins)"
else
  rm -f /etc/yum.repos.d/mariadb-test.repo
  annotate warning "MariaDB" "MariaDB ${MARIADB_SERIES} Community was niet te installeren; de test gebruikt MariaDB uit AlmaLinux 8 (AppStream)"
  if dnf -y -q module enable mariadb:10.11 > /dev/null 2>&1; then
    dev "MariaDB ${MARIADB_SERIES} Community niet beschikbaar; MariaDB 10.11 uit AppStream gebruikt (DA01: 10.6 Enterprise)"
  else
    dev "MariaDB ${MARIADB_SERIES} Community niet beschikbaar; standaardversie van AlmaLinux 8 gebruikt (DA01: 10.6 Enterprise)"
  fi
  dnf_install mariadb-server
fi
dnf -y -q module enable php:8.2 > /dev/null
dev "PHP 8.2 uit AppStream in plaats van de door CustomBuild gebouwde PHP 8.4 (Roundcube 1.7 ondersteunt beide)"
dev "Apache met php-fpm uit AppStream in plaats van de door CustomBuild gebouwde webserver"
dnf_install httpd php-fpm php-cli php-mbstring php-intl php-xml php-mysqlnd php-pdo php-gd php-process \
  php-opcache php-ldap
dnf -y -q install php-pecl-zip > /dev/null 2>&1 || dev "php-pecl-zip niet beschikbaar; zipdownload-plugin zonder ZIP"
systemctl enable --now mariadb php-fpm > /dev/null
mysql -N -e 'SELECT VERSION()' | sed 's/^/MariaDB actief: /'
echo "::endgroup::"

echo "::group::Roundcube ${ROUNDCUBE_VERSION}"
"${CURL[@]}" -o "$W/rc.tar.gz" "$ROUNDCUBE_URL"
"${CURL[@]}" -o "$W/rc.tar.gz.asc" "$ROUNDCUBE_URL.asc"
"${CURL[@]}" -o "$W/rc-key.asc" "$ROUNDCUBE_KEY_URL"
echo "$ROUNDCUBE_SHA256  $W/rc.tar.gz" | sha256sum -c --quiet - || { echo "::error::SHA-256 van Roundcube wijkt af"; exit 1; }
verify_sig "$W/rc.tar.gz" "$W/rc.tar.gz.asc" "$W/rc-key.asc" "$ROUNDCUBE_SIGNER"
rm -rf /var/www/html/roundcube; mkdir -p /var/www/html/roundcube
tar -xzf "$W/rc.tar.gz" -C /var/www/html/roundcube --strip-components=1
RCPW="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
mysql -e "CREATE DATABASE roundcube CHARACTER SET utf8mb4; CREATE USER 'roundcube'@'localhost' IDENTIFIED BY '$RCPW';
          GRANT ALL ON roundcube.* TO 'roundcube'@'localhost';"
mysql roundcube < /var/www/html/roundcube/SQL/mysql.initial.sql
C=/var/www/html/roundcube/config/config.inc.php
cp "$DA/roundcube/config.inc.php" "$C"
DES="$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
cat >> "$C" <<EOF

// --- Alleen de geïsoleerde test-VM (synthetisch) ---
\$config['db_dsnw'] = 'mysql://roundcube:${RCPW}@localhost/roundcube';
\$config['des_key'] = '${DES}';
\$config['plugins'] = array_values(array_unique(array_merge((array) (\$config['plugins'] ?? []), ['managesieve'])));
\$config['managesieve_host'] = 'localhost';
\$config['managesieve_raw_editor'] = true;
\$config['imap_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];
\$config['smtp_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];
\$config['managesieve_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];
\$config['log_driver'] = 'file';
\$config['log_dir'] = '/var/log/roundcube/';
\$config['log_logins'] = true;
\$config['temp_dir'] = '/var/www/tmp/roundcube/';
\$config['enable_installer'] = false;
EOF
dev "Roundcube-configuratie: DirectAdmin-config.inc.php plus testwaarden (database, des_key, managesieve, geen certificaatcontrole voor de test-CA, loginlog)"
# Roundcube controleert met email_dns_check (aan in de DirectAdmin-
# configuratie) of het domein van een adres in DNS staat. Met de test-DNS
# hierboven kan dat zoals op een echte server; alleen als PHP de MX niet
# vindt, gaat de controle uit (en wordt dat gelogd).
if ! php -r 'exit(checkdnsrr("example.test", "MX") ? 0 : 1);'; then
  echo "\$config['email_dns_check'] = false;" >> /var/www/html/roundcube/config/config.inc.php
  dev "Roundcube: DNS-controle van e-mailadressen (email_dns_check) uit, want PHP vindt de MX van de testdomeinen niet"
fi
mkdir -p /var/log/roundcube /var/www/tmp/roundcube
chown -R apache:apache /var/log/roundcube /var/www/tmp/roundcube /var/www/html/roundcube/temp /var/www/html/roundcube/logs
for p in password archive zipdownload managesieve; do
  if [ -f "/var/www/html/roundcube/plugins/$p/config.inc.php.dist" ] && [ ! -f "/var/www/html/roundcube/plugins/$p/config.inc.php" ]; then
    cp "/var/www/html/roundcube/plugins/$p/config.inc.php.dist" "/var/www/html/roundcube/plugins/$p/config.inc.php"
  fi
done
php -l "$C" > /dev/null
# Webroot: klassiek staat index.php in de hoofdmap; sinds de public_html-
# indeling is public_html/ de map die de webserver hoort te tonen. Apache
# toont anders een maplijst (HTTP 200 zonder Roundcube).
echo "Roundcube-hoofdmap: $(ls -1A /var/www/html/roundcube | tr '\n' ' ')"
RCWEB=/var/www/html/roundcube
if [ -f /var/www/html/roundcube/public_html/index.php ]; then
  RCWEB=/var/www/html/roundcube/public_html
  dev "Roundcube via public_html/ als webroot (Apache-alias /roundcube; DirectAdmin legt zijn eigen webserverconfiguratie aan)"
elif [ ! -f /var/www/html/roundcube/index.php ]; then
  echo "::error::geen index.php in Roundcube"; exit 1
fi
cat > /etc/httpd/conf.d/roundcube-test.conf <<EOF
Alias /roundcube $RCWEB
<Directory $RCWEB>
    Options -Indexes +FollowSymLinks
    AllowOverride All
    Require all granted
    DirectoryIndex index.php
</Directory>
EOF
systemctl enable --now httpd > /dev/null
sleep 1
curl -fsS -o "$W/rc-login.html" -w 'Roundcube HTTP %{http_code}\n' http://127.0.0.1/roundcube/
# Niet fataal: de Exim- en Dovecot-stromen moeten ook dan getest worden;
# de Roundcube-stromen falen in dat geval met een diagnose.
if grep -q 'rcmloginuser' "$W/rc-login.html"; then
  echo "Roundcube-loginpagina bereikbaar"
else
  echo "::error::http://127.0.0.1/roundcube/ toont geen Roundcube-loginpagina"
  sed -n 's/.*<title>\([^<]*\)<.*/titel: \1/p' "$W/rc-login.html" | head -1
fi
grep -o "RCMAIL_VERSION', '[^']*'" /var/www/html/roundcube/program/include/iniset.php
echo "::endgroup::"

{ echo "exim: $(/usr/sbin/exim -bV 2>/dev/null | head -1)"
  echo "php: $(php -r 'echo PHP_VERSION;')"
  echo "mariadb: $(mysql -V)"
  echo "httpd: $(httpd -v | head -1)"
  echo "roundcube: $(grep -o "RCMAIL_VERSION', '[^']*'" /var/www/html/roundcube/program/include/iniset.php)"
} > "$O/versies.txt"
cat "$O/versies.txt"
echo "Afwijkingen van een DirectAdmin-server:"; cat "$DEV"
