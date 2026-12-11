# Installatievereisten

Voor de build `2.4.1-4 (7d8c0e5759+da8-security.1)`. Dit beschrijft wat een
server nodig heeft. De installatie gaat met de scripts in `deploy/` (zie
`deploy/LEESMIJ.md`) en mag alleen met expliciete toestemming worden
uitgevoerd. Het bewijs en de GO/NO-GO-criteria staan in
`docs/productie-gereedheid.md`.

## Systeem

| Vereiste | Waarde | Toelichting |
|---|---|---|
| Besturingssysteem | AlmaLinux 8 x86_64 (8.10) | Gebouwd en getest in de officiële `almalinux:8`-container. Geen onderdelen van AlmaLinux 9/10. |
| DirectAdmin | Met CustomBuild, Dovecot 2.4.1-4 als uitgangssituatie | Zelfde configure-opties als CustomBuild (`configure.dovecot` uit DirectAdmin 1.717). |
| Bestaande Dovecot | `2.4.1-4 (7d8c0e5759)` + Pigeonhole 2.4.1-4 | Dezelfde upstream-versie; alleen beveiligingspatches en de revisie-aanduiding verschillen. ABI-versie (`2.4.ABIv1`) en sonames blijven gelijk, maar de struct-indeling niet: plugins van buiten het artifact moeten opnieuw gebouwd of verwijderd worden (`docs/productie-gereedheid.md` §7). |
| Rechten | root, in een onderhoudsvenster | Onderbreking IMAP/POP3/ManageSieve < 1 minuut; Exim houdt mail vast zolang LMTP weg is. |
| Schijfruimte | ± 750 MB | Uitgepakt artifact (± 160 MB, binaries met debug-informatie) in `/var/lib/da8-security` en back-up van de huidige installatie. De preflight rekent het exact uit en blokkeert bij te weinig ruimte. |
| Netwerk | geen | De installatie haalt niets op. |

## Runtime-afhankelijkheden

Alleen standaardpakketten uit AlmaLinux 8 BaseOS/AppStream; er wordt geen
systeembibliotheek vervangen of toegevoegd. Dit zijn dezelfde bibliotheken
die de huidige CustomBuild-build van DA01 gebruikt:

`glibc`, `libxcrypt`, `openssl-libs` (1.1.1k), `pam`, `openldap`, `libicu`,
`zlib`, `bzip2-libs`, `lz4-libs`, `libzstd`, `libcap`.

De exacte lijst per build (uit `ldd` van alle binaries en modules, opgezocht
met `rpm -qf`) staat in het artifact: `reports/tests/runtime-packages.txt` en
`reports/tests/runtime-ldd.txt`. De testjob draait in een container zonder
compiler en zonder `-devel`-pakketten en faalt als er een bibliotheek
ontbreekt.

Controle vooraf op de server (alleen lezen):

```sh
rpm -q glibc libxcrypt openssl-libs pam openldap libicu zlib bzip2-libs lz4-libs libzstd libcap
rpm -q glibc-gconv-extra   # aanbevolen, zie hieronder
```

**Aanbevolen: `glibc-gconv-extra`.** Op AlmaLinux 8 zitten tekensets zoals
EUC-JP en ISO-2022-JP in dit aparte glibc-subpakket. Zonder dit pakket kan
Dovecot berichten in die tekensets niet omzetten (bijvoorbeeld bij `SEARCH`).
Dit geldt net zo voor de huidige officiële build; deze build verandert daar
niets aan. De upstream-unittest voor tekensetconversie vereist het pakket wel,
daarom staat het in de bouwomgeving.

PCRE2 (10.32) wordt door Dovecot 2.4.1 niet gebruikt; de PCRE2-problemen van
CustomBuild met 2.4.5 spelen hier niet.

## Wat gebouwd is (en wat niet)

| Onderdeel | Status |
|---|---|
| IMAP, POP3, LMTP, ManageSieve, Sieve (Pigeonhole) | gebouwd en getest |
| Authenticatie PAM, passwd-file | gebouwd en getest |
| LDAP | gebouwd (zoals CustomBuild), niet getest; niet in gebruik op DA01 |
| SQL (MySQL/PostgreSQL/SQLite) | niet gebouwd (zoals CustomBuild) |
| Lua | uit (zoals CustomBuild) |
| Mailcompressie zstd/gz/bz2/lz4, IMAP COMPRESS=DEFLATE | gebouwd en getest |
| FTS (flatcurve/Xapian, Solr) | **niet gebouwd**. Als DA01 FTS gebruikt, niet installeren zonder aanpassing. |
| systemd-integratie | gebouwd zoals CustomBuild; de DirectAdmin-unit in `/etc/systemd/system/dovecot.service` blijft leidend |

## Configuratie

- De bestaande DirectAdmin-configuratie in `/etc/dovecot` blijft ongewijzigd;
  het artifact bevat geen `/etc`.
- Getest met de standaardconfiguratie van DirectAdmin 1.717 plus de op DA01
  actieve maatregelen (`auth_cache_size = 0`, `auth_mechanisms = plain`,
  `restart_request_count = 1` voor `imap-login`, `client_limit = 1` voor
  `imap`). Vergelijk vóór installatie de uitvoer van `doveconf -n` op de
  server met de vingerafdruk in het artifact:
  `doveconf -n | /usr/libexec/platform-python -I reports/tools/conf_digest.py compare reports/tests/doveconf-n.vingerafdruk.txt -`.
- `dovecot_storage_version = 2.4.0` (DirectAdmin-standaard) activeert het
  nieuwe indexformaat van de THREAD-fix (CVE-2026-40017). Na een rollback
  bouwt de oude versie dat bestand gewoon opnieuw op (zie `docs/rollback.md`).
- Gedragsverandering: IMAP `COMPRESS` adverteert alleen nog `DEFLATE`
  (CVE-2026-52687). Roundcube gebruikt geen COMPRESS.

## Testserver

Er is geen DirectAdmin-testserver. In plaats daarvan draaien de installatie,
rollback, foutscenario's en de integratie met Exim, Roundcube, PHP en MariaDB
in een tijdelijke AlmaLinux 8-VM in CI (zie `docs/productie-gereedheid.md`
§4 en §5). Dat dekt niet alles: DirectAdmin zelf, CustomBuild en de echte
configuratie van DA01 zijn niet getest. Een testserver blijft daarom de
betere route. Als die er komt, moet hij DA01 zo dicht mogelijk benaderen:

- AlmaLinux 8 x86_64 met dezelfde updates, DirectAdmin met CustomBuild,
  Dovecot 2.4.1-4 via CustomBuild geïnstalleerd zoals op DA01;
- dezelfde `options.conf`-keuzes voor mail (Exim, Roundcube, Pigeonhole);
- de DA01-maatregelen uit de tabel hierboven;
- alleen testaccounts en testmailboxen, geen kopie van productiedata;
- doorlopen: `docs/installatie-concept.md` (volledig), daarna
  `docs/rollback.md`, daarna opnieuw installeren; tussendoor mail ontvangen via
  Exim, Roundcube-login en een Sieve-filter via Roundcube.
