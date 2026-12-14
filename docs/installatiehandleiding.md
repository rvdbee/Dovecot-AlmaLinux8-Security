# Installatiehandleiding DA01

Gepatchte Dovecot en Pigeonhole 2.4.1-4 (`da8-security.1`) op DA01:
controleren, installeren, bewaken en zo nodig terugdraaien.

> Niets uit deze handleiding is op DA01 uitgevoerd. Deel A wijzigt niets aan
> Dovecot of de configuratie. Deel B is de installatie: alleen na
> schriftelijke toestemming van de eigenaar, in een onderhoudsvenster, en
> alleen als alle GO-criteria uit
> [productie-gereedheid.md §13](productie-gereedheid.md#13-go--no-go-criteria)
> kloppen. Testresultaten en achtergrond staan in
> [productie-gereedheid.md](productie-gereedheid.md).

## Het eindartifact

| | |
|---|---|
| Bestand | `dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz` |
| SHA-256 | `d8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d` |
| Gebouwd, getest en geattesteerd in | run [48976039827](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48976039827) van *Build en test* op `main`, commit `fc46717` |
| Te downloaden tot | ongeveer 12 maart 2027 (GitHub bewaart de oplevering 90 dagen) |

Download de oplevering ruim vóór die datum en bewaar haar zelf. Daarna kan
alleen een nieuwe run een artifact maken. Dat wordt een ander bestand met een
andere SHA-256, en dan begint deze handleiding opnieuw bij stap 1.

## Zo gebruik je deze handleiding

- Elke opdracht staat los, op één regel, in een eigen blok. Voer één blok
  uit en vergelijk de uitvoer met wat eronder staat voordat je verdergaat.
- Opdrachten op DA01 voer je uit als root. Alle paden staan voluit; er zijn
  geen variabelen die je eerst moet zetten. Vul alleen `<DA01>` (stap 1) en
  `<testmailbox>` (stap 7 en 8) zelf in.
- Een opdracht die eindigt op `; echo "exitcode $?"` toont na afloop haar
  exitcode. De betekenis staat onder [Exitcodes](#exitcodes).
- Werkmappen op DA01: `/root/da8` (artifact, scripts, rapporten) en
  `/root/da8-herstel` (kopieën voor herstel). Laat beide staan zolang de
  gepatchte build draait; het herstel in deel C gebruikt ze.
- Deze handleiding gaat voor op `deploy/LEESMIJ.md` in het artifact. Dat
  bestand beschrijft dezelfde scripts, maar met variabelen en opdrachten over
  meerdere regels.

## Overzicht

| Stap | Wat | Wijzigt iets op DA01? |
|---|---|---|
| **Deel A** | **Voorbereiden** | |
| 1 | Eindartifact controleren en naar DA01 kopiëren | Alleen de werkmap `/root/da8` |
| 2 | Preflight en vergelijking van de configuratie | Nee; schrijft alleen het rapport in `/root/da8` |
| 3 | Controleren dat FTS niet gebruikt wordt | Nee |
| 4 | Geanonimiseerd rapport om te delen | Nee |
| 5 | Dry-run | Nee; een tijdelijke map in `/var/tmp` wordt weer opgeruimd |
| 6 | Uitkomsten beoordelen: GO of NO-GO | Nee |
| **Deel B** | **Installeren, alleen na toestemming** | |
| 7 | Venster voorbereiden: back-up, snapshot, bronarchieven, testmailbox | Ja: `/root/da8-herstel`, een testmailbox en een wachtwoordbestand |
| 8 | Installeren | Ja |
| 9 | Controleren, Dovecot vastzetten in CustomBuild, bewaking instellen | Ja: `custom_versions.txt` en `/etc/cron.d/da8-security` |
| 10 | De eerste 48 uur | Nee |
| **Deel C** | **Herstel: vijf mogelijkheden, in volgorde** | Ja |

## Deel A. Voorbereiden

### Stap 1. Eindartifact controleren en naar DA01 kopiëren

Op een werkstation met de GitHub CLI (`gh`), niet op DA01. Op macOS gebruik
je `shasum -a 256` in plaats van `sha256sum`.

```sh
gh run download 48976039827 -R rvdbee/Dovecot-AlmaLinux8-Security -n dovecot-2.4.1-4-da8-security.1-el8.x86_64 -D dovecot-2.4.1-4-da8-security.1-el8.x86_64
```

```sh
cd dovecot-2.4.1-4-da8-security.1-el8.x86_64
```

```sh
sha256sum -c SHA256SUMS
```

Verwacht: elke regel eindigt op `OK`.

```sh
gh attestation verify dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz -R rvdbee/Dovecot-AlmaLinux8-Security --signer-workflow rvdbee/Dovecot-AlmaLinux8-Security/.github/workflows/build-test.yml
```

Verwacht: `Verification succeeded!`, met als workflow `build-test.yml` op
`refs/heads/main`.

```sh
sha256sum dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz
```

Verwacht: precies `d8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d`. Een andere waarde: stoppen.

Maak op DA01 de werkmap aan:

```sh
install -d -m 700 /root/da8
```

Kopieer vanaf het werkstation het artifact en twee bestanden voor de
vergelijking van de configuratie (stap 2). `<DA01>` is de naam of het adres
waarmee je via SSH op DA01 inlogt; met sftp of een ander middel mag ook.

```sh
scp dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz reports/tools/conf_digest.py reports/tests/doveconf-n.vingerafdruk.txt root@<DA01>:/root/da8/
```

Controleer op DA01 dat het bestand onderweg niet is veranderd:

```sh
echo 'd8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d  /root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz' | sha256sum -c -
```

Verwacht: `/root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz: OK`.

### Stap 2. Preflight (alleen lezen)

Pak alleen de scripts uit. Dit maakt de map
`/root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64` met `deploy/` en
`artifact.json`.

```sh
tar -xzf /root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz -C /root/da8 dovecot-2.4.1-4-da8-security.1-el8.x86_64/deploy dovecot-2.4.1-4-da8-security.1-el8.x86_64/artifact.json
```

```sh
/root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64/deploy/preflight-da8.sh --artifact /root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz --sha256 d8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d --report /root/da8/preflight.txt --json /root/da8/preflight.json; echo "exitcode $?"
```

- Exitcode 0: geen blokkerende punten. 1: WARNING's, beoordelen in stap 6.
  2: FAIL, niet installeren.
- De preflight wijzigt niets, herstart niets en schrijft alleen
  `preflight.txt` en `preflight.json`. De uitvoer is geanonimiseerd (stap 4).
- Een geslaagde preflight bewijst niet dat alles werkt. Ze controleert wat ze
  kan zien: versies, opties, plugins, modules, configuratie, poorten,
  schijfruimte en de installatiestatus.

Vergelijk daarna de huidige configuratie met de configuratie waarmee in CI is
getest. De opdracht toont alleen namen van instellingen, geen waarden.

```sh
doveconf -n | /usr/libexec/platform-python -I /root/da8/conf_digest.py compare /root/da8/doveconf-n.vingerafdruk.txt -
```

Verwacht: een lijst verschillen. `alleen in -` staat alleen op DA01,
`alleen in /root/da8/doveconf-n.vingerafdruk.txt` alleen in de test, en
`andere waarde` heeft op DA01 een andere waarde. Verschillen bij certificaten,
hostnamen en limieten zijn normaal. Let vooral op namen met `plugin`, `fts`,
`passdb`, `userdb`, `auth` of `service`: daar wijkt DA01 af van wat getest
is. De dry-run in stap 5 laat zien of de nieuwe build die instellingen
accepteert.

### Stap 3. Controleren dat FTS niet gebruikt wordt

Het artifact bevat geen volledige-tekstzoeken (FTS, Xapian/flatcurve). De
preflight controleert dat al; deze opdrachten bevestigen het.

```sh
grep -A2 'Volledige-tekstzoeken' /root/da8/preflight.txt
```

Verwacht: `[PASS   ] Volledige-tekstzoeken (FTS, Xapian/flatcurve)` met
daaronder `niet in gebruik`.

```sh
grep -H '^dovecot_fts' /usr/local/directadmin/custombuild/options.conf
```

Verwacht: `dovecot_fts=no`, of geen uitvoer.

```sh
doveconf -n | grep -i -E 'fts|flatcurve|xapian'
```

Verwacht: geen uitvoer.

```sh
ls -l /etc/dovecot/conf.d/90-fts-xapian.conf
```

Verwacht: het bestand bestaat niet.

Toont een van deze opdrachten iets anders, dan gebruikt DA01 FTS en is dit
artifact NO-GO. De weg daarna staat in
[productie-gereedheid.md §8](productie-gereedheid.md#8-fts-xapianflatcurve-en-decode2textsh).

### Stap 4. Geanonimiseerd rapport om te delen

De preflight anonimiseert haar uitvoer zelf: hostnamen worden `<hostnaam>`,
domeinen `<domein-1>`, gebruikers `<gebruiker-1>`, IP-adressen `<ip-1>`,
e-mailadressen `<e-mailadres>`, en wachtwoorden, tokens en certificaten
worden verwijderd. Loopback-adressen (127.0.0.1, ::1) blijven staan.
Controleer het rapport toch voordat je het deelt.

```sh
grep -n -i -F "$(hostname -s)" /root/da8/preflight.txt /root/da8/preflight.json
```

Verwacht: geen uitvoer.

```sh
grep -n -E '([0-9]{1,3}\.){3}[0-9]{1,3}' /root/da8/preflight.txt
```

Verwacht: geen echt IP-adres. Loopback, `0.0.0.0` en versienummers met vier
delen mogen.

```sh
grep -n '@' /root/da8/preflight.txt
```

Verwacht: geen echt e-mailadres.

```sh
less /root/da8/preflight.txt
```

Lees het rapport helemaal. Het noemt versies, CustomBuild-instellingen, namen
van instellingen en enkele waarden van actieve beveiligingsmaatregelen (zoals
`mail_max_userip_connections`), maar geen wachtwoorden, klantnamen of
maildata. Deel alleen `preflight.txt`, of `preflight.json` als daarom wordt
gevraagd.

### Stap 5. Dry-run

```sh
/root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64/deploy/install-da8-security.sh --artifact /root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz --sha256 d8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d; echo "exitcode $?"
```

De dry-run controleert het artifact, doet de preflight opnieuw en pakt het
artifact uit in een tijdelijke map in `/var/tmp`. In een afgeschermde
omgeving start de nieuwe build tegen de echte configuratie
(`dovecot --version`, `doveconf -n`), en `ldd` controleert alle programma's en
bibliotheken. Daarna toont ze het plan en ruimt ze de map op. Dovecot draait
gewoon door.

Verwacht: de laatste regel is `DRY-RUN voltooid: er is niets gewijzigd. ...`
met exitcode 0, of 1 met dezelfde WARNING's als in stap 2. Exitcode 2: iets
blokkeert, en de melding zegt wat.

### Stap 6. Uitkomsten beoordelen

```sh
grep -E '^\[(FAIL|WARNING)' /root/da8/preflight.txt
```

```sh
grep '^Totaal' /root/da8/preflight.txt
```

Door naar deel B kan alleen bij 0 FAIL, een geslaagde dry-run en een
verklaring voor elke WARNING. Meldingen die je op DA01 kunt verwachten:

| Melding | Wanneer | Wat te doen |
|---|---|---|
| WARNING *Automatische CustomBuild-updates* | `updates=yes` en `cron=yes` in `options.conf` | Verwacht. Stap 9 voorkomt dat zo'n update Dovecot overschrijft |
| WARNING *CustomBuild-versies en eigen aanpassingen* | `dovecot` staat al vastgezet in `custom_versions.txt`, bijvoorbeeld op 2.4.1 of 2.4.1-4 | Verwacht. Stap 9 zet de regel op `dovecot:2.4.1-4:`, de versie van de archieven in de cache |
| WARNING *Bronarchieven voor herstel via CustomBuild* | Een archief in de cache ontbreekt of wijkt af | Geen blokkade voor de installatie, wel voor herstel 3 zoals getest. Zet vóór het venster de ondertekende releases klaar ([rollback.md, 3.1](rollback.md#31-bronarchieven-controleren-alleen-lezen)) |
| WARNING *Instellingen buiten de geteste DirectAdmin-configuratie* | DA01 gebruikt instellingen die niet in CI zijn getest | Beoordeel elke naam. De dry-run laat zien of de nieuwe build ze accepteert |
| WARNING *Systeembibliotheken* | `glibc-gconv-extra` ontbreekt | Acceptabel: de huidige build heeft dezelfde beperking |
| WARNING *Dovecot-processen* | `doveadm` of `dsync` draait buiten de service, bijvoorbeeld uit cron | Kies een venster waarin die taken niet draaien. De installatie wacht kort en weigert anders |
| WARNING *Runtime-bibliotheken van het artifact*: `libzstd.so.1 -> /usr/local/lib/...` | Er staat een zelf gebouwde zstd die vóór de RPM-versie gaat | Controleer de versie (`ls -l /usr/local/lib/libzstd*`). Een nieuwere 1.x-versie is getest in de VM (scenario `zstd-usr-local`); zie ook [resterende-risicos.md](resterende-risicos.md) |
| Andere WARNING's: bibliotheken niet uit een RPM-pakket, een afwijkende systemd-unit, een ander mailboxformaat dan Maildir, Exim zonder LMTP naar Dovecot, waarschuwingen van `doveconf -n` | DA01 wijkt af van de geteste situatie | Eerst uitzoeken; onverklaard is NO-GO |
| FAIL *Volledige-tekstzoeken* | FTS in gebruik | NO-GO (stap 3) |
| WARNING *DirectAdmin-hulpprogramma buiten het artifact (maildirlock)* | CustomBuild heeft maildirlock gebouwd | Verwacht op een CustomBuild-server. Blijft staan en is getest op de gepatchte bibliotheken (zie hieronder) |
| FAIL *Programma's, bibliotheken en modules op de server die niet in het artifact zitten* | Gecompileerde Dovecot-code van buiten het artifact | NO-GO |
| Elke andere FAIL | | NO-GO; de melding zegt wat er mis is |

**Twee gevallen die de preflight zelf toetst.** Ze geven geen FAIL meer, maar
een toelichting:

- `/usr/bin/dsync -> doveadm`: een koppeling die Dovecot 2.3 achterliet. Ze
  wijst na de installatie naar de nieuwe `doveadm`. Een losstaand programma
  `dsync` blijft FAIL.
- `/usr/libexec/dovecot/maildirlock`: gebouwd door CustomBuild en gebruikt
  door `dovecot_compress.sh` van DirectAdmin. WARNING *DirectAdmin-hulpprogramma
  buiten het artifact* als het exact het gecontroleerde profiel heeft; elke
  afwijking blijft FAIL. Niet verwijderen.

Achtergrond: [productie-gereedheid.md §7](productie-gereedheid.md#losse-programmas).

Bij GO beslist de eigenaar over deel B, aan de hand van alle punten in
[productie-gereedheid.md §13](productie-gereedheid.md#13-go--no-go-criteria).

## Deel B. Installeren (alleen na schriftelijke toestemming)

### Stap 7. Het venster voorbereiden

Doe dit de dag ervoor of aan het begin van het venster.

**Back-up, snapshot en console.**

- Er is een recente, gecontroleerde back-up van de maildata, los van deze
  scripts.
- Maak zo kort mogelijk vóór de installatie een snapshot bij de provider
  (herstel 4). Vraag vooraf na wat een restore terugzet en hoe lang die duurt.
- Zorg voor toegang tot de console van de server (KVM/IPMI of via de
  provider), voor het geval SSH niet bereikbaar is.

**Bronarchieven voor herstel 3 controleren en veiligstellen.** Dezelfde
opdrachten als [rollback.md, 3.1 en 3.2](rollback.md#31-bronarchieven-controleren-alleen-lezen).
De eerste leest alleen; de tweede maakt `/root/da8-herstel` met twee kopieën.

```sh
printf '%s  %s\n' fb188603f419ed7aaa07794a8692098c3ec2660bb9c67d0efe24948cbb32ae00 /usr/local/directadmin/custombuild/cache/dovecot-2.4.1-4.tar.gz b016b79503543f1d6047e7bc93ef6d2fb5bfc3d697cab1418c5dc488b1974e0e /usr/local/directadmin/custombuild/cache/dovecot-pigeonhole-2.4.1-4.tar.gz | sha256sum -c -
```

Verwacht: twee regels die op `OK` eindigen. Anders: zie
[rollback.md, 3.1](rollback.md#31-bronarchieven-controleren-alleen-lezen).

```sh
mkdir -p /root/da8-herstel && chmod 700 /root/da8-herstel && install -p -m 600 -v /usr/local/directadmin/custombuild/cache/dovecot-2.4.1-4.tar.gz /usr/local/directadmin/custombuild/cache/dovecot-pigeonhole-2.4.1-4.tar.gz /root/da8-herstel/
```

```sh
printf '%s  %s\n' fb188603f419ed7aaa07794a8692098c3ec2660bb9c67d0efe24948cbb32ae00 /root/da8-herstel/dovecot-2.4.1-4.tar.gz b016b79503543f1d6047e7bc93ef6d2fb5bfc3d697cab1418c5dc488b1974e0e /root/da8-herstel/dovecot-pigeonhole-2.4.1-4.tar.gz | sha256sum -c -
```

Verwacht: twee regels die op `OK` eindigen.

**Testmailbox.** Maak in DirectAdmin een aparte mailbox aan voor de
controles, bijvoorbeeld `da8test@` op een eigen domein, met een lang
willekeurig wachtwoord. Nooit een klantaccount. De installatie logt daarmee
in en levert er een testbericht in af, dat ze daarna weer verwijdert. Zet het
wachtwoord in een bestand dat alleen root kan lezen; de opdracht vraagt erom
zonder het te tonen:

```sh
( umask 077; read -r -s -p 'Wachtwoord van de testmailbox: ' P; echo; printf '%s\n' "$P" > /root/da8-test.pass )
```

Controleer of inloggen werkt met de huidige build (vraagt het wachtwoord
nogmaals):

```sh
doveadm auth test <testmailbox>
```

Verwacht: `auth succeeded`. Een verkeerde testmailbox is niet gevaarlijk: de
installatie controleert de login vóór ze iets wijzigt en stopt dan met
exitcode 2.

**Moment.** Kies een venster zonder lopende of geplande CustomBuild-build en
zonder cron-taken die `doveadm` of `dsync` starten.

**Optioneel: herstel 3b vooraf compileren.** Het compileren van de originele
Dovecot kan vooraf, terwijl Dovecot draait; dan kost herstel 3b later alleen
de omschakeling van 7 tot 8 seconden. Het belast de server enkele minuten. Zie
[rollback.md, 3b](rollback.md#3b-met-de-hand).

### Stap 8. Installeren

Volg in een tweede SSH-sessie de logs:

```sh
journalctl -fu dovecot
```

```sh
tail -f /var/log/exim/mainlog
```

Noteer in de eerste sessie hoeveel berichten er nu in de Exim-wachtrij
staan, om na de installatie te vergelijken:

```sh
exim -bpc
```

Start daarna de installatie in de eerste sessie. `tmux` of `screen` mag als
het er al is, maar is niet nodig: een verbroken SSH-verbinding breekt de
installatie niet af, en alle uitvoer staat ook in het logboek.

Had de preflight in stap 6 geen enkele WARNING:

```sh
/root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64/deploy/install-da8-security.sh --artifact /root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz --sha256 d8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d --apply --test-account <testmailbox> --test-password-file /root/da8-test.pass; echo "exitcode $?"
```

Had ze alleen WARNING's die je in stap 6 hebt beoordeeld en geaccepteerd:

```sh
/root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64/deploy/install-da8-security.sh --artifact /root/da8/dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz --sha256 d8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d --apply --allow-warnings --test-account <testmailbox> --test-password-file /root/da8-test.pass; echo "exitcode $?"
```

Het script toont eerst de preflight en het plan en vraagt dan om `JA` te
typen. Controleer vóór je dat doet dat de WARNING's dezelfde zijn als in
stap 6. Elk ander antwoord stopt zonder iets te wijzigen.

Daarna maakt het script een back-up, zet de nieuwe bestanden klaar,
schakelt om, controleert de nieuwe build en observeert 30 seconden. Alleen
tijdens het omschakelen is de mail onbereikbaar; het script meldt hoe lang.
In de test-VM duurde de hele installatie onder belasting 53 seconden.
Inloggen via IMAP lukte daarbij hoogstens 0,8 seconde niet, en van de 52
berichten die intussen binnenkwamen, ging er geen verloren.

| Exitcode | Toestand | Wat nu |
|---|---|---|
| 0 | Geïnstalleerd en gecontroleerd | Stap 9 |
| 2 | Geweigerd of onderbroken vóór de omschakeling; er is niets vervangen | Lees de melding. Opnieuw proberen kan pas als de oorzaak bekend is |
| 3 | Mislukt, automatisch teruggezet en gecontroleerd (herstel 1) | De oude build draait weer. Zoek de oorzaak in `/var/lib/da8-security/backup-*/installatie.log`; niet opnieuw installeren in hetzelfde venster |
| 4 | Terugzetten mislukt | Deel C, herstel 2 |

### Stap 9. Na de installatie

**Controleren.**

```sh
/usr/sbin/dovecot --version
```

Verwacht: `2.4.1-4 (7d8c0e5759+da8-security.1)`.

```sh
systemctl is-active dovecot
```

Verwacht: `active`.

```sh
exim -bpc
```

Verwacht: ongeveer het aantal van vóór de installatie, en niet oplopend.
Herhaal de opdracht na een paar minuten.

Controleer daarna met de hand:

- inloggen via Roundcube met de testmailbox;
- via Roundcube een bericht versturen naar een andere mailbox op de server;
- een bericht ontvangen van buiten;
- een Sieve-filter aanmaken en testen (Roundcube, Instellingen, Filters).

Twijfel je, zet dan terug met herstel 2 (deel C).

**Dovecot vastzetten in CustomBuild.** Dit voorkomt dat een automatische
CustomBuild-update de gepatchte build vervangt, terwijl alle andere
onderdelen (Exim, PHP, Roundcube, de webserver en DirectAdmin zelf) gewoon
automatisch blijven bijwerken. Het zijn dezelfde opdrachten als
[rollback.md, 3.4](rollback.md#34-dovecot-vastzetten-op-241-4-alleen-voor-3a).
De eerste bewaart `custom_versions.txt` zoals het nu is; de tweede vervangt
alleen een eventuele regel voor `dovecot` door `dovecot:2.4.1-4:` en laat
alle andere regels staan.

```sh
mkdir -p /root/da8-herstel && if [ -e /root/da8-herstel/custom_versions.txt.oorspronkelijk ] || [ -e /root/da8-herstel/custom_versions.txt.bestond-niet ]; then echo "al bewaard"; elif [ -f /usr/local/directadmin/custombuild/custom_versions.txt ]; then cp -pv /usr/local/directadmin/custombuild/custom_versions.txt /root/da8-herstel/custom_versions.txt.oorspronkelijk; else touch /root/da8-herstel/custom_versions.txt.bestond-niet && echo "custom_versions.txt bestond niet"; fi
```

```sh
{ grep -v '^dovecot:' /root/da8-herstel/custom_versions.txt.oorspronkelijk 2>/dev/null; echo 'dovecot:2.4.1-4:'; } > /root/da8-herstel/custom_versions.txt.herstel && cat /root/da8-herstel/custom_versions.txt.herstel > /usr/local/directadmin/custombuild/custom_versions.txt && cat /usr/local/directadmin/custombuild/custom_versions.txt
```

Verwacht: je eigen regels ongewijzigd, met als laatste regel
`dovecot:2.4.1-4:`.

Verder geldt zolang deze build staat:

- Draai geen `da build dovecot` en geen `da build all`. Met de vastzetting
  bouwen die de ongepatchte 2.4.1-4 uit de cache en zetten die over de
  gepatchte build heen.
- Zet `updates`, `cron` en `dovecot` in `options.conf` niet uit. Dat zou alle
  updates blokkeren, of CustomBuild Dovecot niet meer laten beheren met
  onbekende gevolgen voor de configuratie van Exim en Dovecot.
- Hoe CustomBuild de geïnstalleerde versie bepaalt, is niet openbaar en niet
  getest. Daarom de dagelijkse bewaking hieronder. Uitleg:
  [productie-gereedheid.md §16](productie-gereedheid.md#16-bewaking-en-custombuild-updates-na-de-installatie).

**Bewaking instellen.**

```sh
echo '17 6 * * * root /var/lib/da8-security/deploy/monitor-da8-security.sh --quiet --syslog' > /etc/cron.d/da8-security
```

Draai de bewaking één keer met de hand:

```sh
/var/lib/da8-security/deploy/monitor-da8-security.sh; echo "exitcode $?"
```

Verwacht: `[PASS   ] Gepatchte versie actief`,
`[PASS   ] Geïnstalleerde bestanden gelijk aan het artifact` en een WARNING
*Vastzetting in custom_versions.txt*, met exitcode 1. Die WARNING is met
deze aanpak verwacht en komt elke dag terug: cron mailt de uitvoer dan
dagelijks naar root. Het signaal waar het om gaat, is een FAIL bij
*Gepatchte versie actief* of *Geïnstalleerde bestanden gelijk aan het
artifact* (exitcode 4): dan is de gepatchte build overschreven of gewijzigd.
Installeer het artifact dan opnieuw in een onderhoudsvenster (stap 8); dat
is in de VM getest vanuit een overschreven toestand. Meldingen staan ook in
syslog:

```sh
grep 'da8-security' /var/log/maillog | tail -n 20
```

### Stap 10. De eerste 48 uur

```sh
grep -E 'dovecot.*(Panic|Fatal|killed with signal|Out of memory)' /var/log/maillog | tail -n 20
```

Verwacht: geen regels van na de installatie.

Let verder op het geheugen en het aantal Dovecot-processen naast die van
vóór de installatie, op de Exim-wachtrij (`exim -bpc`) en op klachten over
zoeken, Sieve-filters of quota: de onderdelen die de patches het meest
raken. Daarna mogen de testmailbox en `/root/da8-test.pass` weg.

## Deel C. Herstel

Vijf mogelijkheden, in deze volgorde. Ga pas naar de volgende als de vorige
niet kan of mislukt. Overzicht met tijden en testdekking:
[productie-gereedheid.md §9](productie-gereedheid.md#9-herstelmogelijkheden);
alle details: [rollback.md](rollback.md).

Is een installatie of rollback tijdens het omschakelen afgebroken (stroomuitval,
`kill -9`), dan staat `/usr/sbin/dovecot` bewust niet op schijf, zodat niets
Dovecot met een half vervangen set kan starten. Zet dat programma nooit met
de hand terug om "even te starten".

### Herstel 1. Automatische rollback

Niets te doen: het installatiescript zet bij elke fout na het begin van de
omschakeling zelf terug en controleert de oude build (exitcode 3). Na een
stroomuitval of `kill -9` tijdens het omschakelen start Dovecot niet; ga dan
naar herstel 2.

### Herstel 2. Handmatige lokale rollback

Eerst een dry-run; die wijzigt niets:

```sh
/var/lib/da8-security/deploy/rollback-da8-security.sh; echo "exitcode $?"
```

Dan terugzetten (vraagt om `JA`):

```sh
/var/lib/da8-security/deploy/rollback-da8-security.sh --apply; echo "exitcode $?"
```

Exitcode 0 betekent: elk bestand is gelijk aan de back-up en Dovecot draait
met de vorige versie. In de test-VM was IMAP daarbij 4,3 seconden
onbereikbaar. De opdracht mag herhaald worden; een onderbroken rollback
wordt dan afgemaakt. Controleer:

```sh
/usr/sbin/dovecot --version
```

Verwacht: `2.4.1-4 (7d8c0e5759)`.

Weigert het script omdat de back-up beschadigd is, dan is er niets gewijzigd:
ga naar herstel 3. Is het script zelf onbruikbaar, zet dan met de hand terug
uit de back-up: [rollback.md, 2b](rollback.md#2b-met-de-hand-uit-de-back-up).

Ga je daarna niet opnieuw installeren, zet dan ook `custom_versions.txt`
terug zoals het vóór stap 9 was, en verwijder de cronregel. Dezelfde
opdracht als [rollback.md, 3.7](rollback.md#37-instellingen-van-custombuild-terugzetten);
heb je `custom_versions.txt` na stap 9 zelf gewijzigd, dan gaan die
wijzigingen hiermee verloren.

```sh
if [ -f /root/da8-herstel/custom_versions.txt.oorspronkelijk ]; then cat /root/da8-herstel/custom_versions.txt.oorspronkelijk > /usr/local/directadmin/custombuild/custom_versions.txt && cmp /root/da8-herstel/custom_versions.txt.oorspronkelijk /usr/local/directadmin/custombuild/custom_versions.txt && echo "custom_versions.txt is weer zoals het was"; elif [ -e /root/da8-herstel/custom_versions.txt.bestond-niet ]; then rm -f /usr/local/directadmin/custombuild/custom_versions.txt && echo "custom_versions.txt bestond niet en is weer verwijderd"; else echo "custom_versions.txt is niet gewijzigd door deze procedure"; fi
```

```sh
rm -v /etc/cron.d/da8-security
```

### Herstel 3a en 3b. De originele Dovecot opnieuw compileren

Voor als de back-up onbruikbaar is. Beide bouwen de originele 2.4.1-4 uit de
bronarchieven in de cache van CustomBuild, met de patch en de configure-opties
van DirectAdmin. Het resultaat is de build die er vóór de installatie stond.

- **3a, via CustomBuild** (`da build dovecot` met Dovecot vastgezet op
  2.4.1-4). Niet getest: dat kan alleen op een gelicenseerde
  DirectAdmin-server. Volgorde in rollback.md: 3.1, 3.3, 3.4 (overslaan als
  Dovecot sinds stap 9 al vastgezet is), 3.5 (3a), 3.6, 3.7 en 3.8.
- **3b, met de hand.** Volledig getest in de VM: omschakelen in 7 tot 8
  seconden, waarvan 2 tot 2,5 seconden zonder IMAP; het compileren (2,5 tot
  ruim 4 minuten) kan vooraf terwijl Dovecot draait. Gebruik 3b als 3a faalt
  of iets anders bouwt. Volgorde in rollback.md: 3.1, 3.3, 3.5 (3b), 3.6, 3.7
  en 3.8.

Begin bij [rollback.md, stap 3](rollback.md#stap-3-herstel-via-custombuild).
Die opdrachten staan alleen daar, omdat de CI precies die tekst in de VM
uitvoert; een kopie hier zou niet getest zijn. Ook daar staat elke opdracht
op één regel, met per opdracht de verwachte uitvoer. Voer ze één voor één
uit.

### Herstel 4. VM-restore bij de provider

Laatste redmiddel, via de provider. De server gaat terug naar het moment van
de snapshot uit stap 7; mail en wijzigingen van daarna kunnen verloren gaan.
Niet getest.

Na elk herstel draait weer de oorspronkelijke build, met de bekende
kwetsbaarheden. De beperkende maatregelen in de configuratie blijven dan
nodig ([resterende-risicos.md](resterende-risicos.md)).

## Exitcodes

| Code | Betekenis |
|---|---|
| 0 | Geslaagd, of niets te doen |
| 1 | Geslaagd met waarschuwingen (preflight, dry-run, bewaking) |
| 2 | Geweigerd, geblokkeerd of onderbroken vóór de omschakeling; er is niets vervangen en Dovecot is niet gestopt |
| 3 | Installatie mislukt en automatisch teruggezet; de oude build draait weer en is gecontroleerd |
| 4 | Kritiek: terugzetten mislukt, build overschreven (bewaking) of onverwachte fout. Handmatig ingrijpen |
| 5 | Verkeerd gebruik, bijvoorbeeld `--apply` zonder `--sha256` |

## Wat de scripts niet doen

- Ze raken `/etc/dovecot`, maildata, certificaten, de configuratie van
  DirectAdmin en CustomBuild en klantinstellingen niet aan.
- Ze installeren geen pakketten en herstarten Exim niet.
- Ze maken geen verbinding met andere systemen.
- Ze verwijderen geen bestanden die niet uit het artifact komen, en beëindigen
  geen processen met geweld.
