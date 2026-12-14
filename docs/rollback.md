# Herstel en rollback

Dit document beschrijft hoe je terugkeert naar de oorspronkelijke Dovecot en
Pigeonhole 2.4.1-4 (`2.4.1-4 (7d8c0e5759)`) als de gepatchte build problemen
geeft. Niets hiervan is op DA01 uitgevoerd. Alle opdrachten zijn bedoeld om
zelf als root op de server uit te voeren, in een onderhoudsvenster.

Maildata, certificaten en klantinstellingen worden door geen enkele stap
aangeraakt. `/etc/dovecot` alleen waar dat er uitdrukkelijk bij staat.

## Herstelvolgorde

Er zijn vijf mogelijkheden: 1, 2, 3a, 3b en 4. De tijden komen uit de
AlmaLinux 8-VM van de CI.

| Stap | Middel | Wanneer | Mail onbereikbaar | Getest in de VM |
|---|---|---|---|---|
| 1 | Automatische rollback door het installatiescript | Vanzelf, bij elke fout nadat de omschakeling is begonnen | Seconden | Ja, met opgewekte fouten in elke fase, ook signalen, `kill -9` en stroomuitval |
| 2 | Handmatige lokale rollback: het rollback-script (2a), zo nodig met de hand uit de back-up (2b) | Stap 1 is mislukt (exitcode 4), of je wilt later terug | 2a: IMAP 4,3 s onbereikbaar, 19 s in totaal | 2a ja, ook met een rollback die zelf mislukt; 2b niet apart |
| 3a | De originele Dovecot opnieuw laten bouwen door CustomBuild (`da build dovecot`, vastgezet op 2.4.1-4) | De back-up is onbruikbaar of stap 2 lukt niet | Onbekend. Een benadering (rechtstreekse `make install` met Dovecot gestopt) gaf 10 tot 15 s zonder IMAP | Nee, alleen de onderdelen zonder DirectAdmin (zie de tabel bij stap 3) |
| 3b | De originele Dovecot met de hand compileren uit dezelfde bronarchieven, apart installeren en in één keer omschakelen | 3a faalt, wil downloaden of bouwt een andere versie | Omschakelen 7 tot 8 s, waarvan 2 tot 2,5 s zonder IMAP. Compileren (2,5 tot ruim 4 minuten) kan vooraf, terwijl Dovecot draait | Ja, volledig, met de opdrachten uit dit document |
| 4 | Volledige VM-restore bij de hostingprovider | Laatste redmiddel | Lang; mail van na de snapshot kan verloren gaan | Nee |

Ga pas naar een volgende stap als de vorige niet kan of mislukt is. Elke stap
laat de server achter in een toestand waarin de volgende stap nog mogelijk is.
De installatiehandleiding ([installatiehandleiding.md](installatiehandleiding.md),
deel C) zet de opdrachten voor stap 1 en 2 los op een rij en verwijst voor
stap 3 naar dit document.

Zolang een installatie of rollback niet is afgerond, staat `/usr/sbin/dovecot`
bewust niet op schijf. Niets kan Dovecot dan starten met een half vervangen
set bestanden. Zet dat programma nooit met de hand terug om "even te starten".

## Wanneer terugdraaien

- `doveconf -n` of de start van Dovecot faalt na de installatie;
- inloggen (IMAP, POP3, ManageSieve) of aflevering via LMTP werkt niet;
- herhaalde `Panic`, `Fatal` of `killed with signal` in de logs;
- onverklaarbaar hoog CPU- of geheugengebruik.

## Stap 1. Automatische rollback

Het installatiescript doet dit zelf. Vanaf het moment dat Dovecot wordt
gestopt, eindigt de opdracht in precies één van drie toestanden:

| Exitcode | Toestand | Wat je doet |
|---|---|---|
| 0 | Geïnstalleerd en gecontroleerd | Niets |
| 3 | Mislukt, automatisch teruggezet en gecontroleerd: de oude build draait weer | Oorzaak uitzoeken in `/var/lib/da8-security/backup-<id>/installatie.log` |
| 4 | Terugzetten mislukt | Stap 2. Het script toont de werkelijke toestand en deze herstelvolgorde |

Elke fout, elke onverwachte fout in het script zelf, Ctrl-C en `kill` leiden
na het begin van de omschakeling tot terugzetten. Een verbroken SSH-verbinding
breekt de omschakeling niet af. Na een stroomuitval of `kill -9` halverwege
start Dovecot niet (het masterprogramma ontbreekt); ga dan naar stap 2.

## Stap 2. Handmatige lokale rollback

### 2a. Met het rollback-script

```sh
/var/lib/da8-security/deploy/rollback-da8-security.sh
/var/lib/da8-security/deploy/rollback-da8-security.sh --apply
```

De eerste opdracht is een dry-run en wijzigt niets. De tweede controleert de
back-up, stopt Dovecot, zet elk bestand terug, verwijdert wat de installatie
had toegevoegd, start Dovecot en controleert de dienst. Exitcode 0 betekent
dat elk bestand gelijk is aan de back-up en dat Dovecot met de vorige versie
draait. Het script mag herhaald worden: een onderbroken rollback maakt het af.

Weigert het script met de melding dat de back-up beschadigd is, dan is er
niets gewijzigd. Ga naar stap 3.

### 2b. Met de hand uit de back-up

Alleen als het script zelf niet bruikbaar is. Vul bij `<id>` de map van de
laatste installatie in (`ls -d /var/lib/da8-security/backup-*`).

```sh
cd /var/lib/da8-security/backup-<id> && sha256sum -c SHA256SUMS
systemctl stop dovecot
tar --acls --xattrs --xattrs-include='*' --selinux --numeric-owner -xpzf /var/lib/da8-security/backup-<id>/files.tar.gz -C / && ldconfig
/usr/libexec/platform-python -c "import json,sys; print('\n'.join('/'+p for p in json.load(open(sys.argv[1]))['toegevoegd']))" /var/lib/da8-security/backup-<id>/plan.json | xargs -r -d '\n' rm -v --
/usr/sbin/dovecot --version
systemctl reset-failed dovecot; systemctl start dovecot; systemctl is-active dovecot
```

Ga alleen door na `sha256sum -c` zonder fouten; anders stap 3. De vierde
opdracht verwijdert de bestanden die de installatie had toegevoegd (bij
`da8-security.1` vier headerbestanden onder `/usr/include/dovecot`, geen
uitvoerbare code). De versie moet daarna exact `2.4.1-4 (7d8c0e5759)` zijn.
Voer hierna stap 2a nog eens uit: het script controleert dan elk bestand
tegen de back-up en sluit de installatie af.

### 2c. Na een handmatige installatie zonder de scripts

De handmatige installatie uit `docs/installatie-concept.md` is vervangen door
de scripts en staat er alleen nog ter referentie. Wie haar toch heeft
gebruikt, zet terug uit de back-up van stap 2 van dat document:

```sh
B=/root/dovecot-backup-<datum>
cd "$B" && sha256sum -c SHA256SUMS
systemctl stop dovecot
xargs -r -d '\n' rm -f < "$B/new-files.txt"
tar --acls --xattrs -xzpf "$B/dovecot-files.tar.gz" -C / && ldconfig
/usr/sbin/dovecot --version
systemctl start dovecot; systemctl is-active dovecot
```

## Stap 3. Herstel via CustomBuild

De originele bronarchieven `dovecot-2.4.1-4.tar.gz` en
`dovecot-pigeonhole-2.4.1-4.tar.gz` staan op DA01 in de cache van CustomBuild
(`/usr/local/directadmin/custombuild/cache/`). Daarmee kan de oorspronkelijke,
ongepatchte Dovecot opnieuw worden gecompileerd en over de gepatchte
installatie heen worden geïnstalleerd, ook als de back-up onbruikbaar is.

Het resultaat is de build die er vóór de installatie stond: dezelfde versie,
dezelfde opties, dezelfde bestanden. De bekende kwetsbaarheden zijn dan weer
aanwezig; de beperkende maatregelen in de configuratie blijven nodig
(`docs/resterende-risicos.md`).

Er zijn twee varianten. Beide gebruiken dezelfde archieven, dezelfde patch en
dezelfde configure-opties van DirectAdmin.

- **3a, `da build dovecot`**: DirectAdmin bouwt zelf. Dit is de gewone weg op
  een DirectAdmin-server, maar de buildlogica zit in het programma van
  DirectAdmin en is hier niet te testen (zie de tabel verderop).
- **3b, met de hand**: dezelfde stappen als losse opdrachten. Deze variant is
  in de test-VM volledig uitgevoerd, precies met de opdrachten hieronder.
  Gebruik haar als 3a faalt, iets wil downloaden of een andere versie bouwt.

Start de opdrachten in `tmux` of `screen`. Start ze niet vanuit een shell die
in `/usr/local/directadmin/custombuild` staat: de preflight ziet zo'n shell
als een lopende CustomBuild-build.

### 3.1 Bronarchieven controleren (alleen lezen)

<!-- test: cb-bronarchieven -->
```sh
printf '%s  %s\n' fb188603f419ed7aaa07794a8692098c3ec2660bb9c67d0efe24948cbb32ae00 /usr/local/directadmin/custombuild/cache/dovecot-2.4.1-4.tar.gz b016b79503543f1d6047e7bc93ef6d2fb5bfc3d697cab1418c5dc488b1974e0e /usr/local/directadmin/custombuild/cache/dovecot-pigeonhole-2.4.1-4.tar.gz | sha256sum -c -
```

Beide regels moeten op `OK` eindigen. De waarden zijn de SHA-256 van de door
Dovecot ondertekende releases; alle builds en tests in deze repository
gebruiken precies die bestanden (`docs/herkomst-en-verificatie.md`). De
preflight doet dezelfde controle (punt "Bronarchieven voor herstel via
CustomBuild") en waarschuwt als een archief ontbreekt of afwijkt.

DirectAdmin biedt deze versie niet meer aan op zijn eigen servers (inventaris
van 10 december 2026). De kopie in de cache is dus de enige op de server.

Wijkt een archief af, dan is het niet per se beschadigd: DirectAdmin kan het
ook zelf hebben samengesteld. Gebruik het dan niet voor deze procedure, maar
meld de SHA-256 uit de preflight. Voor variant 3b zijn de ondertekende
releases een volwaardige vervanging: download ze op een andere computer van
`https://dovecot.org/releases/2.4/dovecot-2.4.1-4.tar.gz` en
`https://pigeonhole.dovecot.org/releases/2.4/dovecot-pigeonhole-2.4.1-4.tar.gz`,
zet ze in `/root/da8-herstel/` en controleer ze met de tweede opdracht van
3.2. Of `da build dovecot` (3a) een vervangen archief in de cache accepteert,
is niet getest.

### 3.2 Bronarchieven veiligstellen (aanbevolen vóór de installatie)

<!-- test: cb-veiligstellen -->
```sh
mkdir -p /root/da8-herstel && chmod 700 /root/da8-herstel && install -p -m 600 -v /usr/local/directadmin/custombuild/cache/dovecot-2.4.1-4.tar.gz /usr/local/directadmin/custombuild/cache/dovecot-pigeonhole-2.4.1-4.tar.gz /root/da8-herstel/
printf '%s  %s\n' fb188603f419ed7aaa07794a8692098c3ec2660bb9c67d0efe24948cbb32ae00 /root/da8-herstel/dovecot-2.4.1-4.tar.gz b016b79503543f1d6047e7bc93ef6d2fb5bfc3d697cab1418c5dc488b1974e0e /root/da8-herstel/dovecot-pigeonhole-2.4.1-4.tar.gz | sha256sum -c -
```

Dit maakt alleen de map `/root/da8-herstel` met twee kopieën aan. De kopieën
beschermen tegen een opgeschoonde cache en zijn de invoer voor variant 3b.

### 3.3 Toestand vastleggen (begin van het herstel)

<!-- test: cb-toestand -->
```sh
mkdir -p /root/da8-herstel && chmod 700 /root/da8-herstel && touch /root/da8-herstel/begin
[ -e /root/da8-herstel/etc-dovecot.voor ] || cp -a /etc/dovecot /root/da8-herstel/etc-dovecot.voor
/usr/sbin/dovecot --version > /root/da8-herstel/versie.voor 2>&1; /usr/sbin/dovecot --build-options > /root/da8-herstel/build-options.voor 2>&1; cat /root/da8-herstel/versie.voor
```

Het bestand `begin` markeert het begin van het herstel: de controles in 3.6
zoeken bestanden die daarna niet opnieuw zijn geschreven. Voer deze opdrachten
dus uit vlak voordat je bouwt, en herhaal de eerste niet meer nadat de herbouw
is geïnstalleerd. De kopie van `/etc/dovecot` wordt maar één keer gemaakt. De
derde opdracht mag een fout tonen als het masterprogramma ontbreekt; dat is
geen probleem.

### 3.4 Dovecot vastzetten op 2.4.1-4 (alleen voor 3a)

`custom_versions.txt` overschrijft per onderdeel de versie uit `versions.txt`.
Het formaat is `naam:versie:` ([documentatie van
DirectAdmin](https://docs.directadmin.com/custombuild/upgrading-services.html)).
De eerste opdracht bewaart het bestand zoals het was. De tweede vervangt
alleen een eventuele regel voor `dovecot`; alle andere regels blijven staan,
in dezelfde volgorde.

<!-- test: cb-vastzetten -->
```sh
mkdir -p /root/da8-herstel && if [ -e /root/da8-herstel/custom_versions.txt.oorspronkelijk ] || [ -e /root/da8-herstel/custom_versions.txt.bestond-niet ]; then echo "al bewaard"; elif [ -f /usr/local/directadmin/custombuild/custom_versions.txt ]; then cp -pv /usr/local/directadmin/custombuild/custom_versions.txt /root/da8-herstel/custom_versions.txt.oorspronkelijk; else touch /root/da8-herstel/custom_versions.txt.bestond-niet && echo "custom_versions.txt bestond niet"; fi
{ grep -v '^dovecot:' /root/da8-herstel/custom_versions.txt.oorspronkelijk 2>/dev/null; echo 'dovecot:2.4.1-4:'; } > /root/da8-herstel/custom_versions.txt.herstel && cat /root/da8-herstel/custom_versions.txt.herstel > /usr/local/directadmin/custombuild/custom_versions.txt && cat /usr/local/directadmin/custombuild/custom_versions.txt
```

Dezelfde twee opdrachten zetten Dovecot ook vast direct na de installatie,
zodat een automatische CustomBuild-update de gepatchte build niet vervangt
(installatiehandleiding, stap 9). Is dat gebeurd, sla deze stap dan over;
`grep '^dovecot:' /usr/local/directadmin/custombuild/custom_versions.txt`
toont dan `dovecot:2.4.1-4:`. De bewaarde oorspronkelijke versie in
`/root/da8-herstel` is dan die van vóór de installatie, en 3.7 zet die terug.

`versions.txt` van DirectAdmin 1.717 heeft geen aparte regel voor Pigeonhole.
De naam van het archief in de cache (`dovecot-pigeonhole-2.4.1-4.tar.gz`)
wijst erop dat CustomBuild de versie van Pigeonhole van die van Dovecot
afleidt. Of dat zo is, blijkt uit de controle in 3.6.

### 3.5 Bouwen

#### 3a. Met CustomBuild

<!-- test: cb-da-build -->
```sh
da build dovecot
```

Niet getest (zie de tabel). Let in de uitvoer op:

- een regel als `download_with_cache: using cached '/usr/local/directadmin/custombuild/cache/dovecot-2.4.1-4.tar.gz' file`.
  Zo meldt CustomBuild dat het een bestand uit de cache gebruikt (bekend uit
  forumberichten over andere onderdelen:
  [1](https://forum.directadmin.com/threads/error-updating-exim-from-4-96-1-7-g79877b70e-to-4-97.69471/),
  [2](https://forum.directadmin.com/threads/mariadb-10-3-packages.69578/)).
  Probeert CustomBuild het archief te downloaden en lukt dat niet, dan stopt
  de build: ga naar 3b;
- de versie die wordt gebouwd. Is dat niet 2.4.1-4, breek dan af (Ctrl-C
  vóór het installeren) en ga naar 3b;
- een patch die niet past. Zie "Patches van DirectAdmin" hieronder.

CustomBuild kan bij een build ook de configuratiebestanden die DirectAdmin
beheert (zoals `/etc/dovecot/conf/*.conf`) opnieuw uit zijn sjablonen
schrijven; eigen instellingen horen daarom in `custombuild/custom/dovecot/`
([forum](https://forum.directadmin.com/goto/post?id=401924)). Controle 5 in
3.6 laat zien of dat is gebeurd.

Controleer na afloop altijd met 3.6, ook als CustomBuild succes meldt.

#### 3b. Met de hand

Nodig: de compiler en de ontwikkelpakketten waarmee CustomBuild Dovecot eerder
op deze server heeft gebouwd. Ontbreekt er iets, dan stopt `configure` met een
melding, of valt het op bij de controle vóór de omschakeling.

De eerste drie blokken wijzigen niets aan de installatie; Dovecot draait
door. Je kunt ze daarom ook al vooraf uitvoeren, bijvoorbeeld in het
onderhoudsvenster vóór de installatie van de gepatchte build: dan ligt het
resultaat klaar en kost deze herstelstap alleen nog de omschakeling. Het
compileren belast de server wel enkele minuten.

**Compileren.** Pakt de veiliggestelde archieven uit, past de patch van
DirectAdmin toe, en compileert Dovecot en Pigeonhole met de configure-opties
van DirectAdmin (een eigen `custom/dovecot/configure.dovecot` heeft voorrang,
zoals bij CustomBuild).

<!-- test: cb-hand-bouwen -->
```sh
rm -rf /root/da8-herstel/bouw && mkdir -p /root/da8-herstel/bouw && tar -xzf /root/da8-herstel/dovecot-2.4.1-4.tar.gz -C /root/da8-herstel/bouw && tar -xzf /root/da8-herstel/dovecot-pigeonhole-2.4.1-4.tar.gz -C /root/da8-herstel/bouw && ls /root/da8-herstel/bouw
patch -d /root/da8-herstel/bouw/dovecot-2.4.1-4 -p1 --forward --fuzz=0 < /usr/local/directadmin/custombuild/patches/dovecot-log-pid.patch
cd /root/da8-herstel/bouw/dovecot-2.4.1-4 && for d in custom configure; do c=/usr/local/directadmin/custombuild/$d/dovecot/configure.dovecot; [ -f "$c" ] && break; done && sh "$c" > /root/da8-herstel/configure-dovecot.log 2>&1 && make -j"$(nproc)" > /root/da8-herstel/make-dovecot.log 2>&1 && echo "Dovecot gecompileerd met $c"
cd /root/da8-herstel/bouw/dovecot-pigeonhole-2.4.1-4 && ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --with-dovecot=/root/da8-herstel/bouw/dovecot-2.4.1-4 > /root/da8-herstel/configure-pigeonhole.log 2>&1 && make -j"$(nproc)" > /root/da8-herstel/make-pigeonhole.log 2>&1 && echo "Pigeonhole gecompileerd"
```

Ga alleen door als de laatste twee opdrachten eindigen met `Dovecot
gecompileerd ...` en `Pigeonhole gecompileerd`.

**In een aparte map installeren en inpakken.** Installeert beide in
`/root/da8-herstel/stage` in plaats van over het systeem, en pakt de map
`usr` daaruit in als `/root/da8-herstel/origineel.tar.gz`. Zo is de
referentiebuild in deze repository ook gemaakt. De opdracht eindigt met het
aantal bestanden: 989.

<!-- test: cb-hand-stage -->
```sh
rm -rf /root/da8-herstel/stage && make -C /root/da8-herstel/bouw/dovecot-2.4.1-4 install DESTDIR=/root/da8-herstel/stage > /root/da8-herstel/install-dovecot.log 2>&1 && make -C /root/da8-herstel/bouw/dovecot-pigeonhole-2.4.1-4 install DESTDIR=/root/da8-herstel/stage > /root/da8-herstel/install-pigeonhole.log 2>&1 && tar -C /root/da8-herstel/stage -czf /root/da8-herstel/origineel.tar.gz usr && tar -tzf /root/da8-herstel/origineel.tar.gz | grep -c -v '/$'
```

**Controleren vóór de omschakeling.**

<!-- test: cb-hand-vooraf -->
```sh
LD_LIBRARY_PATH=/root/da8-herstel/stage/usr/lib64/dovecot /root/da8-herstel/stage/usr/sbin/dovecot --version
LD_LIBRARY_PATH=/root/da8-herstel/stage/usr/lib64/dovecot /root/da8-herstel/stage/usr/sbin/dovecot --build-options | diff /root/da8-herstel/build-options.voor - && echo "build-opties gelijk"
tar -tzf /root/da8-herstel/origineel.tar.gz | grep -v '/$' | while read -r f; do [ -e "/$f" ] || [ -L "/$f" ] || echo "/$f"; done
ldd /root/da8-herstel/stage/usr/lib64/dovecot/libdovecot-compression.so | grep -c -E 'libz\.so|libbz2\.so|liblz4\.so|libzstd\.so'
grep -a -o '2\.4\.1-4 ([0-9a-f]*[^)]*)' /root/da8-herstel/stage/usr/lib64/dovecot/libdovecot-sieve.so | sort -u
```

| Opdracht | Verwacht | Anders |
|---|---|---|
| 1 | exact `2.4.1-4 (7d8c0e5759)` | Niet omschakelen: er is iets anders gebouwd |
| 2 | `build-opties gelijk` | De getoonde regels verschillen van de build die er nu staat, bijvoorbeeld door een ontbrekend ontwikkelpakket. Installeer dat pakket en compileer opnieuw. Had 3.3 geen werkend masterprogramma, beoordeel de uitvoer dan zelf |
| 3 | geen uitvoer | Elk genoemd bestand komt uit de herbouw maar staat nu niet op de server: de herbouw heeft een andere indeling (bijvoorbeeld `/usr/lib/dovecot` in plaats van `/usr/lib64/dovecot`). Niet omschakelen. Alleen `/usr/sbin/dovecot` mag genoemd worden als een installatie of rollback was afgebroken |
| 4 | `4` | Een compressiebibliotheek ontbreekt in de herbouw; gecomprimeerde mail is dan mogelijk onleesbaar. Installeer het ontwikkelpakket en compileer opnieuw |
| 5 | exact `2.4.1-4 (0a86619f)` | Niet omschakelen: Pigeonhole is niet de originele versie |

**Omschakelen.** Stopt Dovecot en controleert dat er geen Dovecot-proces meer
draait; zo nodig wacht de opdracht daar een halve minuut op, en anders
wijzigt ze niets. Daarna haalt ze eerst het masterprogramma weg zodat niets
een half vervangen set kan starten, pakt de herbouw uit over het systeem met
het masterprogramma als laatste, en start Dovecot alleen als dat volledig is
gelukt. `/etc/dovecot` wordt niet aangeraakt.

<!-- test: cb-hand-installeren -->
```sh
touch /root/da8-herstel/begin; systemctl stop dovecot; for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -x dovecot > /dev/null || pgrep -f '^dovecot/' > /dev/null || break; sleep 3; done; if pgrep -x dovecot > /dev/null || pgrep -f '^dovecot/' > /dev/null; then echo "NIET OMGESCHAKELD: er draaien nog Dovecot-processen. Er is geen bestand gewijzigd. Bekijk ze met: ps -ef | grep dovecot. Herhaal daarna deze opdracht."; else rm -f /usr/sbin/dovecot; if tar -C / --no-overwrite-dir --exclude=usr/sbin/dovecot -xpmzf /root/da8-herstel/origineel.tar.gz && ldconfig && tar -C / --no-overwrite-dir -xpmzf /root/da8-herstel/origineel.tar.gz usr/sbin/dovecot; then restorecon -RF /usr/sbin/dovecot /usr/bin/doveadm /usr/bin/doveconf /usr/bin/dovecot-sysreport /usr/bin/sieve* /usr/lib64/dovecot /usr/libexec/dovecot > /dev/null 2>&1; systemctl daemon-reload; systemctl reset-failed dovecot > /dev/null 2>&1; systemctl restart dovecot; sleep 5; systemctl is-active dovecot; /usr/sbin/dovecot --version; else echo "INSTALLEREN MISLUKT: /usr/sbin/dovecot staat nu bewust niet op schijf. Herhaal deze opdracht of ga naar stap 4."; fi; fi
```

De uitvoer moet eindigen met `active` en `2.4.1-4 (7d8c0e5759)`. Bij `NIET
OMGESCHAKELD` is Dovecot gestopt maar is er verder niets veranderd: de
opdracht herhalen is veilig.

### 3.6 Controleren

<!-- test: cb-controle -->
```sh
/usr/sbin/dovecot --version
grep -a -o '2\.4\.1-4 ([0-9a-f]*[^)]*)' /usr/lib64/dovecot/libdovecot-sieve.so | sort -u
find /usr/sbin/dovecot /usr/bin/doveadm /usr/bin/doveconf /usr/bin/dovecot-sysreport /usr/bin/sieve* /usr/lib64/dovecot /usr/libexec/dovecot ! -type d ! -newer /root/da8-herstel/begin
ldd /usr/lib64/dovecot/libdovecot-compression.so | grep -c -E 'libz\.so|libbz2\.so|liblz4\.so|libzstd\.so'
diff -r /root/da8-herstel/etc-dovecot.voor /etc/dovecot && echo "configuratie ongewijzigd"
(cd /root/da8-herstel/etc-dovecot.voor && find . -printf '%m %u:%g %p\n' | sort) | diff - <(cd /etc/dovecot && find . -printf '%m %u:%g %p\n' | sort) && echo "rechten ongewijzigd"
doveconf -n > /dev/null && echo "configuratie leesbaar"
systemctl is-active dovecot
```

| Opdracht | Verwacht | Anders |
|---|---|---|
| 1 | exact `2.4.1-4 (7d8c0e5759)` | Een andere versie of `+da8-security`: de herbouw is niet (volledig) geïnstalleerd |
| 2 | exact `2.4.1-4 (0a86619f)` | `+da8-security`: Pigeonhole is niet herbouwd. Stop Dovecot en bouw Pigeonhole alsnog (3b) |
| 3 | geen uitvoer | Elk genoemd bestand is niet opnieuw geschreven en hoort dus nog bij de gepatchte build. Laat Dovecot zo niet draaien: de originele Dovecot mag geen module van de gepatchte build laden |
| 4 | `4` | Minder: een compressiebibliotheek ontbreekt in de herbouw; gecomprimeerde mail (zstd) is dan mogelijk onleesbaar |
| 5 | `configuratie ongewijzigd` | De configuratie is aangepast (bij 3a door CustomBuild). Beoordeel de verschillen; terugzetten kan met `cp -a /root/da8-herstel/etc-dovecot.voor/. /etc/dovecot/` en een herstart. Let vooral op `mail_compress` in `/etc/dovecot/conf/*mail_plugins.conf`: stond de plugin aan terwijl `options.conf` `mail_compress=no` zegt, dan kan CustomBuild hem weghalen. Verdwijnt hij, dan zijn eerder gecomprimeerde berichten onleesbaar; zet dan de configuratie terug |
| 6 | `rechten ongewijzigd` | Rechten of eigenaar zijn gewijzigd. Een rechtstreekse `make install`, zoals bij 3a, zet de map `/etc/dovecot` zelf op 755. Stond die strakker, zet dat dan terug met de opdracht hieronder |
| 7 | `configuratie leesbaar` | Lees de foutmelding van `doveconf -n` |
| 8 | `active` | `journalctl -u dovecot -n 100` |

<!-- test: cb-rechten-herstellen -->
```sh
chmod --reference=/root/da8-herstel/etc-dovecot.voor /etc/dovecot && chown --reference=/root/da8-herstel/etc-dovecot.voor /etc/dovecot
```

Had 3.3 een werkend masterprogramma, vergelijk dan ook de build-opties:
`/usr/sbin/dovecot --build-options | diff /root/da8-herstel/build-options.voor - && echo "build-opties gelijk"`.

Test daarna zelf een login (IMAP en webmail) en de aflevering van een bericht,
en kijk in `/var/log/maillog` naar `Panic`, `Fatal` en `Error`.

De gepatchte installatie had bestanden toegevoegd die de originele build niet
heeft (bij `da8-security.1` vier headerbestanden onder `/usr/include/dovecot`,
geen uitvoerbare code). De eerste opdracht hieronder toont de bestanden die
nog de inhoud van het artifact hebben en sinds `begin` niet opnieuw zijn
geschreven; de tweede verwijdert precies die bestanden. Beide weigeren als
het masterprogramma niet nieuwer is dan `begin`, want dan is de herbouw niet
geïnstalleerd of is de markering daarna opnieuw gezet. Het artifact staat
hier op de plaats uit de installatiehandleiding (stap 1): `/root/da8`.

<!-- test: cb-resten -->
```sh
if [ /usr/sbin/dovecot -nt /root/da8-herstel/begin ]; then tar -xzOf /root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz dovecot-2.4.1-4-da8-security.1-el8.x86_64/file-sha256sums.txt | (cd / && sha256sum -c - 2>/dev/null) | sed -n 's|^\./\(.*\): OK$|/\1|p' | while read -r f; do [ "$f" -nt /root/da8-herstel/begin ] || echo "$f"; done; else echo "NIET UITGEVOERD: /usr/sbin/dovecot is niet nieuwer dan /root/da8-herstel/begin"; fi
```

<!-- test: cb-resten-verwijderen -->
```sh
if [ /usr/sbin/dovecot -nt /root/da8-herstel/begin ]; then tar -xzOf /root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz dovecot-2.4.1-4-da8-security.1-el8.x86_64/file-sha256sums.txt | (cd / && sha256sum -c - 2>/dev/null) | sed -n 's|^\./\(.*\): OK$|/\1|p' | while read -r f; do [ "$f" -nt /root/da8-herstel/begin ] || rm -fv -- "$f"; done; else echo "NIET UITGEVOERD: /usr/sbin/dovecot is niet nieuwer dan /root/da8-herstel/begin"; fi
```

### 3.7 Instellingen van CustomBuild terugzetten

<!-- test: cb-terugzetten -->
```sh
if [ -f /root/da8-herstel/custom_versions.txt.oorspronkelijk ]; then cat /root/da8-herstel/custom_versions.txt.oorspronkelijk > /usr/local/directadmin/custombuild/custom_versions.txt && cmp /root/da8-herstel/custom_versions.txt.oorspronkelijk /usr/local/directadmin/custombuild/custom_versions.txt && echo "custom_versions.txt is weer zoals het was"; elif [ -e /root/da8-herstel/custom_versions.txt.bestond-niet ]; then rm -f /usr/local/directadmin/custombuild/custom_versions.txt && echo "custom_versions.txt bestond niet en is weer verwijderd"; else echo "custom_versions.txt is niet gewijzigd door deze procedure"; fi
```

Daarna is CustomBuild weer ingesteld zoals vóór het herstel. Staat Dovecot
dan niet vastgezet en staan automatische updates aan, dan zal CustomBuild op
termijn weer de versie uit `versions.txt` willen bouwen, net als vóór de
installatie van de gepatchte build.

### 3.8 De installatie van de gepatchte build afsluiten

De scripts weten niet dat de server langs deze weg is hersteld. Zet hun
gegevens opzij, zodat de bewaking niet blijft waarschuwen en een latere
installatie schoon begint. De tweede opdracht zoekt achtergebleven tijdelijke
bestanden van een afgebroken installatie; ze horen er niet te zijn en mogen
weg.

<!-- test: cb-afsluiten -->
```sh
mv /var/lib/da8-security /var/lib/da8-security.afgesloten-$(date +%Y%m%d-%H%M%S) && ls -d /var/lib/da8-security.afgesloten-*
find /usr/sbin /usr/bin /usr/lib64/dovecot /usr/libexec/dovecot /usr/include/dovecot /usr/share /usr/lib/systemd/system /usr/lib/tmpfiles.d -name '.da8new.*' 2>/dev/null
```

Verwijder ook de cronregel van de bewaking als je die had aangemaakt
(`/etc/cron.d/da8-security`, installatiehandleiding stap 9). De map
`/root/da8-herstel` en de opzijgezette map mogen weg zodra de oorzaak is
uitgezocht.

### Patches van DirectAdmin

DirectAdmin 1.717 levert drie patches voor Dovecot mee. De CI past ze bij
elke run op proef toe op de bron van 2.4.1-4:

| Patch | Past op 2.4.1-4 | Betekenis |
|---|---|---|
| `dovecot-log-pid.patch` | ja | Zit in de referentiebuild en in elke herbouw |
| `dovecot-2.4.2-min-lua-version.patch` | nee | Bedoeld voor 2.4.2 en nieuwer |
| `dovecot-maildirlock.patch` | nee | Wijzigt een bestand dat in Dovecot 2.4 niet meer bestaat |

Welke patches de huidige CustomBuild op 2.4.1-4 toepast, en wat er gebeurt
als er één niet past, is niet te testen. Stopt `da build dovecot` op een
patch, dan is er nog niets geïnstalleerd: gebruik 3b.

### Wat is getest en wat niet

Getest in de AlmaLinux 8-VM (job "VM - herstel via CustomBuild", bij elke run
van *Build en test*), met de opdrachten uit dit document zoals ze hier staan,
geplakt in een root-shell met de gebruikelijke aliassen (`rm -i`, `cp -i`,
`mv -i`):

- de controle van de bronarchieven, ook met een beschadigd en een ontbrekend
  archief, en dezelfde controle in de preflight;
- vastzetten en terugzetten van `custom_versions.txt` in vier uitgangssituaties
  (geen bestand, leeg bestand, andere regels zonder afsluitende regelovergang,
  een bestaande regel voor Dovecot met commentaar en afwijkende rechten):
  andere regels, rechten en eigenaar blijven behouden en het bestand is na
  afloop byte voor byte gelijk;
- een rollback die weigert op een beschadigde back-up en naar deze stap
  verwijst, zonder iets te wijzigen;
- variant 3b volledig: compileren en in een aparte map installeren terwijl de
  gepatchte build ongestoord doordraait, de controles vóór de omschakeling,
  de omschakeling en de controles uit 3.6;
- dat de omschakeling niets wijzigt zolang er na het stoppen nog een
  Dovecot-proces draait;
- het resultaat: exact de oorspronkelijke versie-aanduiding van Dovecot en
  Pigeonhole, dezelfde bestandenlijst, rechten, eigenaars en SELinux-labels
  als de referentie-installatie, dezelfde build-opties, geen enkel bestand
  met code van de gepatchte build, `/etc/dovecot` (ook de rechten van de map),
  PAM, de systemd-unit, de certificaten en een bestaande mailbox ongewijzigd,
  en dezelfde uitkomst van de functionele tests als vóór de installatie;
- dat de configure-opties in het bestand van DirectAdmin gelijk zijn aan die
  van de referentiebuild (`build/build.env`);
- dat de bewaking de overschreven build meldt;
- dat het opruimen van de resten weigert zolang de herbouw niet is
  geïnstalleerd of de markering `begin` daarna opnieuw is gezet;
- het afsluiten uit 3.8, en daarna een nieuwe preflight, installatie en
  rollback op de herstelde server;
- als benadering van 3a: een rechtstreekse `make install` van dezelfde herbouw
  over de gepatchte installatie, met Dovecot gestopt. Ook dan is het resultaat
  volledig de originele build en blijft de inhoud van `/etc/dovecot`
  ongewijzigd; alleen de rechten van de map zelf gaan naar 755 (controle 6).
  Of CustomBuild het zo doet, is niet bekend.

Niet te testen zonder een gelicenseerde DirectAdmin-installatie. DirectAdmin
publiceert de buildlogica niet; ze zit in het programma `directadmin`, dat
hier niet wordt uitgevoerd en niet wordt ingezien.

| Onderdeel van 3a | Waarom het ertoe doet | Hoe het risico is afgedekt |
|---|---|---|
| Of `da build dovecot` de regel `dovecot:2.4.1-4:` volgt en precies die versie bouwt | Anders bouwt CustomBuild 2.4.5, wat op AlmaLinux 8 niet lukt | Formaat volgens de documentatie van DirectAdmin; controle 1 in 3.6; uitwijk 3b |
| Of CustomBuild de archieven uit de cache gebruikt zonder te downloaden | De versie staat niet meer op de servers van DirectAdmin | Het gedrag is beschreven in forumberichten; kopie buiten de cache (3.2); uitwijk 3b |
| Of CustomBuild de inhoud van de archieven controleert | `versions.txt` bevat voor Dovecot geen controlesom | Eigen controle in 3.1 |
| Welke patches CustomBuild toepast en wat er gebeurt als er één niet past | Twee van de drie patches passen niet op 2.4.1-4 | Proef in de CI; uitwijk 3b |
| Of Pigeonhole wordt meegebouwd en met welke opties | Een originele Dovecot met een gepatchte Pigeonhole is een gemengde set | Controles 2 en 3 in 3.6 |
| Of CustomBuild `/etc/dovecot` herschrijft | De beperkende maatregelen staan in de configuratie | Kopie in 3.3, controles 5 en 6 in 3.6 |
| Wanneer CustomBuild Dovecot stopt en start, en hoe lang de mail onbereikbaar is | Bepaalt de duur van de storing. Draait Dovecot door tijdens het installeren, dan kunnen nieuwe processen kort een gemengde set laden | Onbekend; bij 3b gemeten in de VM |
| Wat er op schijf staat als de build halverwege het installeren faalt | Mogelijk een gemengde set | Controle 3 in 3.6; uitwijk 3b of stap 4 |
| Of CustomBuild daarna andere onderdelen herbouwt of herstart | Bijvoorbeeld een eigen hulpprogramma van DirectAdmin | Controle in 3.6; de preflight meldt programma's die niet uit de build komen |
| Het gedrag van de DirectAdmin-versie die op dat moment op DA01 staat | Kan nieuwer zijn dan de hier gebruikte 1.717 | De preflight toont de versie; uitwijk 3b |

## Stap 4. VM-restore bij de hostingprovider

Laatste redmiddel, omdat snapshots en restores bij de hostingprovider lang
kunnen duren. Een volledige restore zet de hele server terug naar het moment
van de snapshot. Mail en wijzigingen van daarna zijn dan weg, tenzij de
provider alleen de systeemschijf terugzet of de maildata apart staat. Maak
de snapshot daarom zo kort mogelijk vóór de installatie en stem vooraf met de
provider af wat een restore precies terugzet en hoe lang die duurt.

## Gevolgen voor data na terugdraaien

De gepatchte build kan enkele hulpbestanden in mailboxen in een nieuwer
formaat schrijven. De oorspronkelijke versie gaat daar veilig mee om:

| Bestand | Wat er gebeurt na terugdraaien |
|---|---|
| `dovecot.index.thread` (strmap v2, CVE-2026-40017) | Versie wordt niet herkend: het bestand wordt weggegooid en opnieuw opgebouwd (alleen THREAD-cache) |
| Gecompileerde Sieve-scripts (`*.svbin`) | Worden bij een afwijkende header opnieuw gecompileerd |
| Sieve-CPU-boekhouding per gebruiker (nieuw bestand, CVE-2026-52681) | Wordt door de oude versie genegeerd |

Dit gedrag wordt in de CI gecontroleerd met de **rollbacktest**: de gepatchte
build wordt gebruikt (mail, THREAD, Sieve), daarna wordt de oorspronkelijke
build teruggezet en moeten dezelfde mailboxen zonder fouten werken. Het geldt
voor elke herstelstap hierboven, ook voor de herbouw in stap 3.

## Na het herstel

- Leg de oorzaak vast (`/var/log/maillog`, `/var/log/dovecot-*.log`,
  `journalctl -u dovecot` en de logboeken in de back-upmap).
- De bekende kwetsbaarheden zijn weer aanwezig; de beperkende maatregelen uit
  de huidige configuratie (`docs/resterende-risicos.md`) blijven nodig.
