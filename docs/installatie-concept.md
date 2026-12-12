# Concept-installatieprocedure (NIET UITVOEREN zonder toestemming)

> **Status: concept.** Deze procedure is niet uitgevoerd op DA01 en mag pas
> worden uitgevoerd nadat (1) de volledige integratie op een geschikte
> testserver (AlmaLinux 8 + DirectAdmin, zelfde versies) is gevalideerd en
> (2) de eigenaar van DA01 expliciet toestemming heeft gegeven. Er is geen
> automatische deployment; dit is handwerk met controlepunten.

Zie ook: `docs/rollback.md`, `docs/installatievereisten.md`,
`docs/directadmin-integratie.md`.

> **Vervangen door de scripts in `deploy/`** (fase 2). Gebruik
> `deploy/install-da8-security.sh` en `deploy/rollback-da8-security.sh`
> volgens `docs/installatiehandleiding.md`. Die doen hetzelfde met meer controles:
> attestatie-SHA-256, validatie in een privé mount-namespace, back-up met
> controle, atomair vervangen, gezondheidscontrole en automatische rollback.
> Ze zijn in een AlmaLinux 8-VM getest (`docs/productie-gereedheid.md` §5).
> De handmatige procedure hieronder blijft alleen ter referentie. Let op: de
> bibliotheken staan op AlmaLinux in `/usr/lib64/dovecot`, niet in
> `/usr/lib/dovecot`.

## 0. Voorwaarden

- [ ] Workflow *Build en test* is groen voor de commit waarvan het artifact komt
      (provenance, build, functionele tests, CVE-regressietests, rollbacktest).
- [ ] Artifact is via een release-PR met menselijke review goedgekeurd.
- [ ] Testserver-validatie afgerond (zelfde stappen als hieronder).
- [ ] Recente, gecontroleerde back-up van de maildata (DirectAdmin-back-up of
      eigen back-up). Deze procedure raakt maildata niet aan, maar dit is de
      vangrail.
- [ ] Onderhoudsvenster gepland; verwachte onderbreking IMAP/POP3/ManageSieve:
      < 1 minuut. Exim zet berichten in de wachtrij zolang LMTP niet bereikbaar
      is (tijdelijke fout) en levert ze daarna af; er gaat geen mail verloren.

## 1. Artifact verifiëren (op een beheerwerkstation of op DA01)

```sh
ART=dovecot-2.4.1-4-da8-security.1-el8.x86_64
sha256sum -c SHA256SUMS                       # moet OK geven voor alle bestanden
# indien attestaties zijn ingeschakeld (zie docs/supply-chain.md):
# gh attestation verify "$ART.tar.gz" --repo rvdbee/Dovecot-AlmaLinux8-Security
tar -tzf "$ART.tar.gz" | head
```

## 2. Uitgangssituatie vastleggen en back-up maken (DA01, alleen-lezen + back-up)

```sh
B=/root/dovecot-backup-$(date +%Y%m%d-%H%M%S); mkdir -p "$B"; chmod 700 "$B"
/usr/sbin/dovecot --version        > "$B/version.txt"        # verwacht: 2.4.1-4 (7d8c0e5759)
/usr/sbin/dovecot --build-options  > "$B/build-options.txt"
doveconf -n                        > "$B/doveconf-n.txt"
systemctl status dovecot --no-pager > "$B/systemctl-status.txt" || true

# Alle bestanden die het artifact zal overschrijven, plus de volledige
# Dovecot-installatie en configuratie (binaries, bibliotheken, modules, headers).
tar -xzf "$ART.tar.gz" -O "$ART/file-list.txt" | sed 's#^\./#/#' > "$B/artifact-files.txt"
while read -r f; do [ -e "$f" ] || [ -L "$f" ] && echo "$f"; done < "$B/artifact-files.txt" > "$B/existing-files.txt"
grep -vxF -f "$B/existing-files.txt" "$B/artifact-files.txt" > "$B/new-files.txt" || true
tar --acls --xattrs -czpf "$B/dovecot-files.tar.gz" -T "$B/existing-files.txt"
tar --acls --xattrs -czpf "$B/dovecot-tree.tar.gz" \
    /usr/lib/dovecot /usr/libexec/dovecot /usr/include/dovecot \
    /usr/sbin/dovecot /usr/bin/doveadm /usr/bin/doveconf /usr/bin/dsync \
    /usr/bin/sieve* /usr/bin/dovecot-sysreport /usr/share/doc/dovecot* \
    /etc/dovecot /etc/pam.d/dovecot /etc/systemd/system/dovecot.service \
    /usr/lib/systemd/system/dovecot.* \
    /usr/local/directadmin/custombuild/options.conf \
    /usr/local/directadmin/custombuild/custom 2>/dev/null
[ -f /usr/local/directadmin/custombuild/custom_versions.txt ] && cp -p /usr/local/directadmin/custombuild/custom_versions.txt "$B/"
sha256sum "$B"/*.tar.gz > "$B/SHA256SUMS"
```

Controleer dat beide tar-bestanden zonder fouten zijn gemaakt en dat
`existing-files.txt` + `new-files.txt` samen `artifact-files.txt` vormen.

## 3. Voorbereiden zonder iets te wijzigen

```sh
S=/root/dovecot-da8-staging; rm -rf "$S"; mkdir -p "$S"
tar -xzf "$ART.tar.gz" -C "$S"
ldd "$S/$ART/stage/usr/sbin/dovecot" | grep 'not found' && echo STOP   # mag niets tonen
```

## 4. Installeren (onderbreking begint)

`tar` verwijdert elk bestaand bestand voordat het nieuwe wordt geschreven (dus
geen overschrijving van een bibliotheek die nog in gebruik is) en laat met
`--no-overwrite-dir` de eigenaar, rechten en tijden van bestaande mappen zoals
`/usr/lib` ongemoeid.

```sh
systemctl stop dovecot
tar -xzf "$ART.tar.gz" -C / --strip-components=2 --no-overwrite-dir "$ART/stage"
ldconfig
# Alleen als SELinux actief is (DirectAdmin adviseert het uit te zetten):
[ "$(getenforce 2>/dev/null || echo Disabled)" != Disabled ] && \
  restorecon -RF /usr/lib/dovecot /usr/libexec/dovecot /usr/sbin/dovecot /usr/bin/doveadm /usr/bin/doveconf
doveconf -n > /root/doveconf-n-new.txt          # configuratievalidatie met de nieuwe build
diff -u "$B/doveconf-n.txt" /root/doveconf-n-new.txt   # verwacht: geen verschillen
systemctl start dovecot                          # onderbreking eindigt
```

**Als `doveconf -n` faalt of de start mislukt: direct `docs/rollback.md` volgen.**

## 5. Controles na installatie

```sh
dovecot --version                    # 2.4.1-4 (7d8c0e5759+da8-security.1)
systemctl is-active dovecot
ss -ltnp | grep -E ':(110|143|993|995|4190) '
ls -l /var/run/dovecot/lmtp          # srw-rw---- mail mail
openssl s_client -connect 127.0.0.1:993 -quiet </dev/null 2>&1 | head -3
openssl s_client -connect 127.0.0.1:143 -starttls imap -quiet </dev/null 2>&1 | head -3
openssl s_client -connect 127.0.0.1:995 -quiet </dev/null 2>&1 | head -3
openssl s_client -connect 127.0.0.1:4190 -starttls sieve -quiet </dev/null 2>&1 | head -3
doveadm auth test <testmailbox> '<wachtwoord>'      # bestaande testmailbox, geen klantaccount
exim -bp | wc -l                     # wachtrij loopt leeg
tail -n 50 /var/log/maillog /var/log/dovecot-lmtp-errors.log /var/log/dovecot-sieve-errors.log
```

Functioneel (met een testmailbox): inloggen via Roundcube, map openen, mail
versturen naar de testmailbox en ontvangen, Sieve-filter in Roundcube aanmaken
en laten werken, POP3 in een mailclient.

Gedurende 24 uur extra letten op: `Panic`, `Fatal`, `killed with signal` in de
logs, CPU/geheugen van `imap`, `imap-login`, `lmtp`, `managesieve-login`.

## 6. Afronding

- `/root/dovecot-da8-staging` verwijderen na 7 dagen stabiel draaien; de
  back-upmap `B` bewaren tot de volgende release.
- Dagelijkse versiecontrole uit `docs/directadmin-integratie.md` activeren.
- Installatie vastleggen (datum, artifact-SHA-256, uitvoerder).
