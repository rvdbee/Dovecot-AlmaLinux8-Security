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
gh run download <run-id> -R rvdbee/Dovecot-AlmaLinux8-Security -n dovecot-2.4.1-4-da8-security.1-el8.x86_64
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
| 7. Voorbereiden | Nieuwe bestanden worden als tijdelijke bestanden naast de oude gezet; Dovecot draait nog |
| 8. Omschakelen | Dovecot stoppen, bestanden atomair hernoemen, SELinux-labels, `ldconfig`, starten. Alleen hier is de mail onbereikbaar; de duur wordt gemeld |
| 9. Gezondheidscontrole | Service, versie, poorten, IMAP/POP3/ManageSieve, LMTP, authenticatie, stabiel gedurende `--observe` seconden, geen Panic/Fatal in de logs |

- Mislukt stap 9, dan wordt automatisch teruggezet (exitcode 3).
- Mislukt ook die rollback, dan volgen exitcode 4 en instructies.
- Met `--test-account` worden ook een login en een LMTP-aflevering naar die
  mailbox gecontroleerd. Gebruik een aparte testmailbox, nooit een
  klantaccount. Het testbericht wordt daarna verwijderd.
- Niet aangeraakt: `/etc/dovecot`, maildata, certificaten,
  DirectAdmin/CustomBuild-configuratie en klantinstellingen. Er worden geen
  pakketten geïnstalleerd.
- Modules die op de server staan maar niet in het artifact (bijvoorbeeld een
  eigen plugin) blijven staan en worden gemeld.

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

- De back-up van de laatste installatie wordt gecontroleerd en de oude
  bestanden komen terug.
- Bestanden die de installatie heeft toegevoegd, worden verwijderd.
- Daarna volgt dezelfde gezondheidscontrole als bij de installatie.
- Handmatige procedure: [docs/rollback.md](../docs/rollback.md).

## Exitcodes

| Code | Betekenis |
|---|---|
| 0 | Geslaagd, of niets te doen |
| 1 | Geslaagd met waarschuwingen (preflight, dry-run, bewaking) |
| 2 | Geweigerd of geblokkeerd; er is niets gewijzigd |
| 3 | Installatie mislukt en automatisch teruggezet |
| 4 | Kritiek: rollback mislukt, build overschreven of onverwachte fout. Handmatig ingrijpen |
| 5 | Verkeerd gebruik (bijvoorbeeld `--apply` zonder `--sha256`) |

## Bestanden op de server

- `/var/lib/da8-security/state.json`: status en geschiedenis.
- `/var/lib/da8-security/backup-<id>/`: back-up per installatie. Oude
  back-ups ruim je zelf op.
- `/var/lib/da8-security/deploy/`: de scripts van de geïnstalleerde versie.
- `/var/lib/da8-security/installed-manifest.json`: hashes voor de bewaking.
- `/run/da8-security.lock`: vergrendeling tegen gelijktijdige runs.

Maak nooit `/etc/da8-security-ci-test` aan. Dat bestand zet testhaken aan die
alleen in de CI-VM's bedoeld zijn.
