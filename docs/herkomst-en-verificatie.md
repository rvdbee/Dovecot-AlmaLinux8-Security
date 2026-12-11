# Herkomst en verificatie van bronnen en patches

Alle controles hieronder draaien automatisch in GitHub Actions
(workflows *Broninventarisatie* en *Build en test*) en laten de run falen bij
elke afwijking. Er wordt nooit een binary van Debian of een ander systeem
gebruikt; alleen broncode.

## 1. Dovecot en Pigeonhole 2.4.1-4 (upstream)

| Bestand | SHA-256 |
|---|---|
| `dovecot-2.4.1-4.tar.gz` | `fb188603f419ed7aaa07794a8692098c3ec2660bb9c67d0efe24948cbb32ae00` |
| `dovecot-pigeonhole-2.4.1-4.tar.gz` | `b016b79503543f1d6047e7bc93ef6d2fb5bfc3d697cab1418c5dc488b1974e0e` |

Vertrouwensketen (`scripts/fetch-upstream.sh`, waarden in `sources/upstream.env`):

1. **Ondertekeningssleutel** `EF08 8207 9FD4 ED32 BF8B 23B2 A1B0 9EF8 4EDC 5219`
   ("Dovecot Community Edition"), opgehaald van
   `https://repo.dovecot.org/DOVECOT-REPO-GPG-2.4`. De SHA-512 van dat bestand
   moet gelijk zijn aan de waarde die Gentoo onafhankelijk vastlegt
   (`sec-keys/openpgp-keys-dovecot-20260122`), en de vingerafdruk moet erin
   staan. Dezelfde sleutel heeft ook git-tag `2.4.1` in `github.com/dovecot/core`
   ondertekend.
2. **OpenPGP-handtekening** (`.sig`) op beide tarballs, gecontroleerd met
   `gpgv` en uitsluitend die sleutel.
3. **Onafhankelijke checksum**: SHA-512 van beide tarballs moet gelijk zijn aan
   die in Alpine Linux `aports` 3.22-stable (`main/dovecot/APKBUILD`).
4. **Overeenstemming met DA01**: git-tag `2.4.1` wijst naar commit
   `7d8c0e57599636cff365373ca1ce34e92aac0e25`, wat overeenkomt met
   `2.4.1-4 (7d8c0e5759)` op DA01. De Debian-orig-tarball van de core is
   inhoudelijk identiek aan de upstream-tarball; bij Pigeonhole verwijdert
   Debian alleen `doc/rfc` (DFSG).

**DirectAdmin**: de actuele DirectAdmin (1.717) biedt Dovecot 2.4.5 aan;
`dovecot-2.4.1-4.tar.gz` en de Pigeonhole-tarball staan niet (meer) op
`files.directadmin.com/services/custombuild/`. Omdat de upstream-tarball
cryptografisch ondertekend is en overeenkomt met de versie/commit op DA01,
gebruiken we die. Zie onder voor de optionele controle tegen de cache op DA01.

## 2. Debian-beveiligingsbackports

| Bestand | SHA-256 |
|---|---|
| `dovecot_2.4.1+dfsg1-6+deb13u7.dsc` | `c69943573c24825eee761e23deaf0de4fbc7cc251e6c7564916dbe586cbeaa4d` |
| `dovecot_2.4.1+dfsg1-6+deb13u7.debian.tar.xz` | `e8831e6dbcbd17fb8485af9bc5c81b48cdb16fd89a8084561f672475236f556d` |

Vertrouwensketen (`scripts/inventory/debian-source.sh`, in een op digest
vastgezette `debian:trixie`-container):

1. `apt-get update` controleert de `InRelease`-bestanden van `trixie`,
   `trixie-updates` en `trixie-security` met de Debian-archiefsleutels
   (o.a. *Debian Security Archive Automatic Signing Key (13/trixie)*,
   `89C8 7ACE A5DD 6B8E 6A70 6880 8E9F 8312 05B4 BA95`).
2. `apt-get source --download-only dovecot=1:2.4.1+dfsg1-6+deb13u7` controleert
   de SHA-256 van `.dsc` en tarballs tegen de ondertekende `Sources`-index.
3. De `.dsc` draagt een geldige handtekening van de uploader (Noah Meyerhans,
   Debian-ontwikkelaar, sleutel `E46F 84D3 110A 849B 99ED 1277 E3E7 3522 9B21 7535`),
   gecontroleerd met `debian-keyring`; `dpkg-source --require-valid-signature`.
4. `scripts/verify-patch-provenance.sh` vergelijkt elk bestand in
   `patches/debian/` **byte-voor-byte** met `debian/patches/` uit dat pakket,
   en `patches/debian/series.debian` met Debians `series`.

Daarnaast koppelt `security/patch-upstream-match.json` 157 van de 164
toegepaste Debian-patches aan een publieke upstream-commit in
`github.com/dovecot/core` of `github.com/dovecot/pigeonhole` (zelfde
onderwerp; percentage letterlijk gelijke wijzigingsregels). De overige zeven
zijn Debian-eigen backports of hulppatches (zie `docs/patches.md`).
Opvallend en gedocumenteerd: de reparatie voor CVE-2026-33607
(`imap-match`) is een door Debian aangepaste backport van upstream-commit
`2684624b`; de upstream unit-test ervoor zit erbij en draait in `make check`.

## 3. DirectAdmin CustomBuild

Opgehaald zoals het officiële `setup.sh` dat doet: commit uit het DNS-TXT-
record `current-version.directadmin.com`, pakket van
`https://download.directadmin.com/`. DirectAdmin publiceert **geen
handtekeningen**; integriteit berust op TLS. De gebruikte bestanden staan niet
in de repository (licentie DirectAdmin); de vastgezette versie en de
checksums staan in `directadmin/pin.env` en `directadmin/SHA256SUMS`, en
`scripts/directadmin/fetch.sh` controleert ze bij elke build en test (zie
`directadmin/HERKOMST.md`).

## 4. Upstream-commits buiten Debian

`patches/upstream/` bevat officiële commits uit github.com/dovecot/core die
Debian niet heeft overgenomen (zie `docs/resterende-risicos.md` §2). Ze zijn
met `git format-patch --full-index` letterlijk overgenomen. De job *Herkomst
van de patches bewijzen* haalt elke commit opnieuw op bij upstream en eist dat
de diff, inclusief de volledige blob-id's, identiek is. De blob-id's vóór de
wijziging zijn gelijk aan die van de bestanden in 2.4.1
(`git hash-object`), dus de fix is geschreven voor exact dezelfde code.

| Patch | Upstream-commit | Goedkeuring voor opname |
|---|---|---|
| `core-58b051c84-istream-binary-converter-heap-use-after-free.patch` | [`58b051c840a2863a729b96ea772f29ac1198eedf`](https://github.com/dovecot/core/commit/58b051c840a2863a729b96ea772f29ac1198eedf) | Eigenaar, 11 december 2026 |

Een nieuwe patch in deze map komt pas in een productierelease nadat de
eigenaar de opname heeft goedgekeurd; die goedkeuring staat in de laatste kolom.

`patches/tests/` bevat upstream-fixes die alleen de testsuite raken (geen
productcode, niet geïnstalleerd), zoals Pigeonhole-commit
[`83f35e9c`](https://github.com/dovecot/pigeonhole/commit/83f35e9c196f9ea1622802a5c6a7be053801cf69):
de plugin-test van 2.4.1 gebruikte nog een oude instellingsnaam.

## 5. Optionele controle tegen DA01 (door u uit te voeren, alleen-lezen)

Er is geen verbinding met DA01. Wilt u bevestigen dat de bronnen op DA01
gelijk zijn aan wat hier gebruikt wordt, voer dan zelf (alleen-lezen) uit en
vergelijk de uitkomst met de tabellen hierboven:

```sh
sha256sum /usr/local/directadmin/custombuild/cache/dovecot-2.4.1-4.tar.gz \
          /usr/local/directadmin/custombuild/cache/dovecot-pigeonhole-2.4.1-4.tar.gz \
          /usr/local/directadmin/custombuild/configure/dovecot/configure.dovecot \
          /usr/local/directadmin/custombuild/patches/dovecot-*.patch
/usr/sbin/dovecot --build-options
```

Verwachte SHA-256 van de DirectAdmin-bestanden (DirectAdmin 1.717):
zie `directadmin/SHA256SUMS` (paden relatief aan `custombuild/`) en
`patches/SHA256SUMS`.
