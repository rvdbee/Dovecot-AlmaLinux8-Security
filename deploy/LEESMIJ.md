# Scripts voor preflight, installatie, rollback en bewaking

Deze map zit in elk installatie-artifact (`<artifact>/deploy/`). De scripts
draaien met de Python 3.6 van AlmaLinux 8 (`/usr/libexec/platform-python`)
en hebben geen extra pakketten nodig.

> **Lees eerst [docs/productie-gereedheid.md](../docs/productie-gereedheid.md).**
> Er is geen DirectAdmin-testserver. Alle tests draaien in tijdelijke
> GitHub-runners en VM's met synthetische gegevens. Installatie op DA01 mag
> alleen na expliciete toestemming van de eigenaar. Niets in deze repository
> installeert automatisch, en geen enkele workflow maakt verbinding met DA01.

| Script | Wat het doet | Wijzigt iets? |
|---|---|---|
| `preflight-da8.sh` | Controleert de server tegen het artifact (PASS/WARNING/FAIL per punt), geanonimiseerd | Nee |
| `install-da8-security.sh` | Installeert de gepatchte build met back-up, validatie en automatische rollback | Alleen met `--apply` |
| `rollback-da8-security.sh` | Zet de build terug die er vóór de installatie stond | Alleen met `--apply` |
| `monitor-da8-security.sh` | Bewaking, bijvoorbeeld dagelijks via cron | Nee |

## 0. Artifact ophalen en de herkomst controleren (op een werkstation)

Doe dit niet op DA01. Gebruik de oplevering van een run op `main` (of een
handmatig gestarte run). Alleen die runs krijgen een attestatie; runs van pull
requests niet.

```sh
gh run download <run-id> -R rvdbee/Dovecot-AlmaLinux8-Security -n dovecot-2.4.1-4-da8-security.1-el8.x86_64 -D dovecot-2.4.1-4-da8-security.1-el8.x86_64
cd dovecot-2.4.1-4-da8-security.1-el8.x86_64
sha256sum -c SHA256SUMS
gh attestation verify dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz \
  -R rvdbee/Dovecot-AlmaLinux8-Security \
  --signer-workflow rvdbee/Dovecot-AlmaLinux8-Security/.github/workflows/build-test.yml
sha256sum dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz
```

Noteer de SHA-256 die door `gh attestation verify` is bevestigd. Die waarde
geef je hieronder met `--sha256` mee. De scripts controleren daarmee dat het
bestand op de server precies het geattesteerde bestand is.

## 1. Preflight (alleen lezen)

Kopieer het `.tar.gz` naar de server, bijvoorbeeld naar `/root/da8/`, en pak
alleen de scripts uit:

```sh
cd /root/da8
A=dovecot-2.4.1-4-da8-security.1-el8.x86_64
tar -xzf $A.tar.gz $A/deploy $A/artifact.json
$A/deploy/preflight-da8.sh --artifact $A.tar.gz --sha256 <sha256> --report preflight.txt --json preflight.json
```

- Exitcode 0: geen blokkerende problemen. 1: waarschuwingen die je eerst
  beoordeelt. 2: FAIL, niet installeren.
- De uitvoer is geanonimiseerd (hostnaam, domeinen, gebruikers en
  IP-adressen vervangen). Lees het rapport toch na voordat je het deelt.
- De preflight wijzigt niets, herstart niets en schrijft alleen de bestanden
  die je met `--report` en `--json` vraagt.
- FAIL bij een actieve plugin die het artifact niet heeft. Dat geldt ook voor
  FTS (flatcurve/Xapian): dit artifact bevat geen flatcurve.
- **Een geslaagde preflight is geen bewijs van volledige
  productiecompatibiliteit.** De preflight controleert alleen wat hij kan
  zien: versies, opties, plugins, configuratie, poorten, schijfruimte en de
  installatiestatus.

## 2. Dry-run (standaard)

```sh
$A/deploy/install-da8-security.sh --artifact $A.tar.gz --sha256 <sha256>
```

De dry-run doet stap 1 tot en met 4 hieronder en stopt daarna:

- Het artifact wordt in een tijdelijke map in `/var/tmp` uitgepakt en weer
  opgeruimd.
- In een privé mount-namespace start de nieuwe build tegen de echte
  configuratie (`dovecot --version`, `doveconf -n`). `ldd` controleert dan
  alle ELF-bestanden; de oude Dovecot-bibliotheken zijn daarbij onzichtbaar.
- Dovecot wordt niet gestopt en er verandert niets.

## 3. Installeren (alleen met toestemming van de eigenaar)

Start de installatie in `tmux` of `screen`, zodat je de uitvoer blijft zien
als de SSH-verbinding wegvalt. Nodig is dat niet: een verbroken verbinding
breekt de omschakeling niet af, en alle uitvoer staat ook in het logboek.

```sh
$A/deploy/install-da8-security.sh --artifact $A.tar.gz --sha256 <sha256> --apply \
  [--allow-warnings] [--test-account test@<domein> --test-password-file /root/da8-test.pass] [--observe 30]
```

| Stap | Wat er gebeurt |
|---|---|
| 1. Artifact controleren | SHA-256, archiefstructuur (geen `..`, geen absolute paden, geen setuid, alleen toegestane paden), manifest per bestand, schijfruimte, uitpakken |
| 2. Preflight | Bij FAIL stoppen. Bij WARNING alleen verder met `--allow-warnings` |
| 3. Geïsoleerde validatie | Zoals bij de dry-run |
| 4. Plan | Welke bestanden worden vervangen of toegevoegd en wat er na de start wordt gecontroleerd |
| 5. Nulmeting | De huidige build moet gezond zijn; anders stoppen |
| 6. Back-up | Alle Dovecot-bestanden en de configuratie. Gecontroleerd door terug te pakken en te vergelijken |
| 7. Voorbereiden | Nieuwe bestanden worden als verborgen tijdelijke bestanden naast de oude gezet; Dovecot draait nog |
| 8. Laatste controle | Back-up, manifest, status en rollback-scripts staan duurzaam op schijf en de back-up is van schijf teruggelezen. Niets is gewijzigd sinds de back-up en de preflight. Geen CustomBuild-build. Geen Dovecot-opdrachten buiten de service (`doveadm`, `dsync`) |
| 9. Omschakelen | Dovecot stoppen. Alle Dovecot-programma's weghalen. Bibliotheken en modules plaatsen, `ldconfig`, programma's, SELinux-labels. Het masterprogramma `/usr/sbin/dovecot` als allerlaatste. Starten. Alleen hier is de mail onbereikbaar; de duur wordt gemeld |
| 10. Gezondheidscontrole | Service, versie, poorten, IMAP/POP3/ManageSieve, LMTP, authenticatie, geen processen met oude bestanden, stabiel gedurende `--observe` seconden, geen Panic/Fatal in de logs. Daarna: elk bestand op schijf is gelijk aan het artifact |

Tot en met stap 8 is er niets vervangen en draait Dovecot gewoon door. Elke
fout, weigering of onderbreking (Ctrl-C, `kill`) ruimt daar alleen de
tijdelijke bestanden op (exitcode 2).

Vanaf stap 9 eindigt de opdracht altijd in precies één van drie toestanden:

- **geïnstalleerd en gecontroleerd** (exitcode 0);
- **teruggezet en gecontroleerd** (exitcode 3): elke fout, elke onverwachte
  fout in het script zelf en elk verzoek om te stoppen (Ctrl-C, `kill`)
  leidt tot automatisch terugzetten van de oude build;
- **terugzetten mislukt** (exitcode 4): het script meldt de werkelijke
  toestand en de herstelstappen, in de volgorde van
  [docs/rollback.md](../docs/rollback.md).

Wat je verder moet weten:

- Tijdens het vervangen staat `/usr/sbin/dovecot` niet op schijf. Niets kan
  Dovecot dan starten met een half vervangen set bestanden, ook de
  servicebewaking van DirectAdmin of een herstart van de server niet. Staat
  het programma er, dan is de set compleet.
- Valt de server uit of wordt het script hard beëindigd (`kill -9`) tijdens
  stap 9, dan start Dovecot daarna niet. Dat is bewust. Herstel met
  `/var/lib/da8-security/deploy/rollback-da8-security.sh --apply`.
- Een verbroken SSH-verbinding (SIGHUP) breekt stap 9 en 10 niet af.
- Met `--test-account` worden ook een login en een LMTP-aflevering naar die
  mailbox gecontroleerd. Gebruik een aparte testmailbox, nooit een
  klantaccount. Het testbericht wordt daarna verwijderd.
- Niet aangeraakt: `/etc/dovecot`, maildata, certificaten,
  DirectAdmin/CustomBuild-configuratie en klantinstellingen. Er worden geen
  pakketten geïnstalleerd.
- **Geen vreemde modules.** De 22 interne structuren van deze build hebben
  een andere indeling dan die van de officiële build, terwijl de
  ABI-aanduiding gelijk is. Dovecot weigert een oude module dus niet zelf.
  Daarom blokkeert de installatie (FAIL) bij elk programma, elke bibliotheek
  en elke module in de Dovecot-mappen die niet uit het artifact komt. Dat
  geldt ook voor mappen waaruit Dovecot alles automatisch laadt (`auth`,
  `dict`, `doveadm`, `settings`), voor plugins die per gebruiker zijn
  ingesteld en voor afwijkende modulemappen. Het script verwijdert zulke
  bestanden niet zelf.

## 4. Bewaking na de installatie

Het installatiescript bewaart de scripts in `/var/lib/da8-security/deploy/`.
Bewaking draait niet vanzelf. Wil je die, maak dan zelf een cronregel aan,
bijvoorbeeld `/etc/cron.d/da8-security`:

```
17 6 * * * root /var/lib/da8-security/deploy/monitor-da8-security.sh --quiet --syslog
```

De bewaking meldt:

- of de gepatchte build nog draait en of de bestanden nog gelijk zijn aan het
  artifact. Een `da build dovecot` of een CustomBuild-update kan de build
  overschrijven; dan volgt exitcode 4;
- of DirectAdmin een nieuwere officiële Dovecot aanbiedt. Dat is het moment
  om te beoordelen of je naar de officiële versie overstapt;
- of `dovecot` in `custom_versions.txt` vastgezet is, en of er een
  CustomBuild-build loopt.

De bewaking wijzigt niets. Ze verandert de CustomBuild-configuratie niet en
blokkeert geen toekomstige officiële updates.

## 5. Terugzetten

```sh
/var/lib/da8-security/deploy/rollback-da8-security.sh            # dry-run
/var/lib/da8-security/deploy/rollback-da8-security.sh --apply    # terugzetten
```

- De back-up van de laatste installatie wordt eerst gecontroleerd (SHA-256).
  Is ze beschadigd, dan verandert er niets en verwijst het script naar de
  volgende herstelstap.
- Volgorde: Dovecot stoppen, alle programma's weghalen, toegevoegde
  bestanden verwijderen, bibliotheken en modules terugzetten, programma's
  terugzetten, het masterprogramma als allerlaatste, starten.
- Dovecot wordt nooit gestart met bestanden waarvan de inhoud afwijkt van de
  back-up. Zolang dat zo is, ontbreekt het masterprogramma.
- Geslaagd (exitcode 0) is het terugzetten alleen als elk bestand gelijk is
  aan de back-up (inhoud, rechten, eigenaar, labels), Dovecot draait met de
  vorige versie en de gezondheidscontrole slaagt. Anders exitcode 4.
- Eenmaal begonnen wordt het terugzetten afgemaakt: Ctrl-C, `kill` en een
  verbroken verbinding worden genoteerd en genegeerd.
- Het script beëindigt nooit zelf processen met geweld. Blijft een
  Dovecot-proces draaien, dan stopt het terugzetten met een aanwijzing.
- Herstelvolgorde als dit niet lukt: [docs/rollback.md](../docs/rollback.md).

## Exitcodes

| Code | Betekenis |
|---|---|
| 0 | Geslaagd, of niets te doen |
| 1 | Geslaagd met waarschuwingen (preflight, dry-run, bewaking) |
| 2 | Geweigerd, geblokkeerd of onderbroken vóór de omschakeling; er is niets vervangen en Dovecot is niet gestopt |
| 3 | Installatie mislukt en automatisch teruggezet; de oude build draait weer en is gecontroleerd |
| 4 | Kritiek: terugzetten mislukt, build overschreven (bewaking) of onverwachte fout. Handmatig ingrijpen |
| 5 | Verkeerd gebruik (bijvoorbeeld `--apply` zonder `--sha256`) |
| 130 | Onderbroken voordat er iets is gewijzigd |

## Bestanden op de server

- `/var/lib/da8-security/state.json`: status en geschiedenis.
- `/var/lib/da8-security/backup-<id>/`: back-up per installatie, met het
  plan, het preflight-rapport en de logboeken `installatie.log` en
  `rollback.log` (alle uitvoer, ook als de terminal wegviel). Oude back-ups
  ruim je zelf op.
- `/var/lib/da8-security/deploy/`: de scripts van de geïnstalleerde versie.
- `/var/lib/da8-security/installed-manifest.json`: hashes voor de bewaking.
- `/run/da8-security.lock`: vergrendeling tegen gelijktijdige runs.

De scripts bevatten geen testhaken of verborgen schakelaars. De tests wekken
fouten van buitenaf op (zie `tests/vm/`).
