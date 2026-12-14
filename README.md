# Dovecot-AlmaLinux8-Security

Beveiligingsgepatchte build van **Dovecot 2.4.1-4 en Pigeonhole 2.4.1-4** voor
een DirectAdmin-server (CustomBuild) op **AlmaLinux 8**, met de officiële
beveiligingsbackports van Debian (`1:2.4.1+dfsg1-6+deb13u7`, DSA-6526-1).
Gebouwd en getest in GitHub Actions; er worden geen systeembibliotheken
vervangen.

> **Niet officieel.** Dit is geen release van DirectAdmin of van
> Dovecot/Open-Xchange. De build meldt zich als
> `2.4.1-4 (7d8c0e5759+da8-security.1)`.
>
> **Niets installeren zonder expliciete toestemming.** Er is geen
> automatische deployment en deze repository maakt geen verbinding met een
> productieserver. Er is ook geen DirectAdmin-testserver: de integratie is
> in tijdelijke CI-VM's getest. Dat is geen volledige vervanging. Wat wel en
> niet is aangetoond, en de GO/NO-GO-criteria, staan in
> `docs/productie-gereedheid.md`. Installeren gaat alleen met de scripts in
> `deploy/`, stap voor stap volgens `docs/installatiehandleiding.md`, en
> alleen na toestemming van de eigenaar.

## Waarom

DirectAdmin CustomBuild biedt Dovecot 2.4.5 aan, maar die bouwt niet op
AlmaLinux 8 (o.a. PCRE2); upstream ondersteunt RHEL 8 sinds 2.4.2 niet meer.
Debian onderhoudt 2.4.1 met beveiligingsbackports. Deze repository past die
backports toe op exact dezelfde upstream-bron die CustomBuild gebruikt, met de
DirectAdmin-compilatieopties.

## Resultaat in het kort

- 41 CVE's opgelost die op 2.4.1-4 van toepassing zijn; 5 niet van toepassing.
  Per CVE: `docs/cve-matrix.md`.
- 164 Debian-patches + 1 DirectAdmin-patch, byte-identiek aan de bron en
  zonder fuzz toegepast, plus 1 officiële upstream-fix zonder CVE
  (heap-use-after-free bij IMAP `APPEND`, niet door Debian overgenomen):
  `docs/patches.md`.
- Wat niet is opgelost of aangetoond: `docs/resterende-risicos.md`.

## Stand van de verificatie (12 december 2026)

### Fase 1: build, patches en beveiliging

Alle controles zijn groen in [run 48740359647](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48740359647).
De logs en artifacts van die run zijn op 11 december 2026 gewist, omdat ze
de DirectAdmin-configuratie bevatten (zie `docs/supply-chain.md`, §6); de
uitkomst per job is nog zichtbaar.

| Onderdeel | Resultaat |
|---|---|
| Herkomst: Debian-keten, OpenPGP-handtekening upstream, checksums | Geslaagd |
| Patches | 166 toegepast zonder fuzz (1 met alleen regelverschuiving) |
| Gepatchte build en referentiebuild (GCC 8.5.0, AlmaLinux 8) | Geslaagd |
| Upstream `make check` | Dovecot: 57.987 tests, 0 mislukt. Pigeonhole: 132 geslaagd, 0 mislukt. Eén Pigeonhole-plugintest faalt in beide builds door een bekende upstream-fout in een plugin die DA01 niet gebruikt |
| Functionele tests gepatchte build (DirectAdmin-configuratie) | **22 van 22 geslaagd** |
| CVE-gedragstests tegen de gepatchte build | **8 van 8 niet kwetsbaar** |
| CVE-gedragstests tegen de referentiebuild (zoals DA01 nu draait) | **7 van 8 aantoonbaar kwetsbaar**. De achtste CVE bestaat pas vanaf 2.4.3 |
| Installatie- en rollbacktest | Geslaagd. Mail en Sieve bleven werken; na de rollback zijn versie en `doveconf -n` gelijk aan ervoor |
| Installatie-artifact, SBOM, provenance | Gemaakt; het rapport meldt "alle controles geslaagd". Checksums staan in `SHA256SUMS` van het artifact en in het CI-log |

Wat de referentiebuild in de CVE-gedragstests deed, en wat de gepatchte build
deed:

| CVE | Referentiebuild | Gepatchte build |
|---|---|---|
| CVE-2026-33605 | managesieve-login crasht vóór het inloggen (Panic) | Antwoordt `NO "CR sent without LF"` |
| CVE-2026-40014/40017 | IMAP-proces sterft bij `THREAD` (eerder: poging om 4 GB te reserveren) | `THREAD` klaar in 1,4 s |
| CVE-2026-42391 | `ID` vóór het inloggen kost kwadratisch CPU: 7,7 s bij 80.000 parameters | 0,01 s |
| CVE-2026-33607 | Een `LIST`-patroon gebruikt meer dan 15 s CPU | 0,00 s |
| CVE-2026-52687 | `COMPRESS ZSTD` wordt geaccepteerd terwijl alleen DEFLATE is aangeboden | Geweigerd |
| CVE-2025-59028 | Ongeldige SASL-invoer verbreekt de verbinding met het auth-proces | Nette foutmelding; inloggen blijft werken |
| CVE-2026-27857/42006 | Diep geneste lijsten worden onbegrensd verwerkt | Begrensd: `Too many '('` |

De gedragstest voor CVE-2025-59028 liet het lek in de referentiebuild in
latere runs maar soms zien (3 van 7 runs): een login-proces dat al langer dan
5 seconden bestaat, maakt na de verbroken verbinding meteen opnieuw verbinding
met het auth-proces, zodat een daarna verstuurde aanmelding gewoon slaagt.
Sinds fase 2 stuurt de test die aanmelding mee in dezelfde schrijfactie als de
ongeldige invoer. Het login-proces verwerkt haar dan nog vóórdat het de
verbroken verbinding opmerkt, zodat ze in de kwetsbare build volgens de
Dovecot-broncode altijd verloren gaat. De ongeldige invoer bestaat nu ook
alleen uit tekens van het base64-alfabet: tekens daarbuiten hield de patch
voor CVE-2026-33603 in de gepatchte build al in het login-proces tegen,
waardoor de reparatie in het auth-proces zelf niet werd getest. De gepatchte
build was in alle runs veilig.

### Fase 2: productiegereedheid zonder testserver

Er is geen DirectAdmin-testserver. In tijdelijke AlmaLinux 8-VM's (KVM,
systemd) is daarom met de echte scripts en het echte artifact getest, met de
officiële DirectAdmin-configuratie en echte Exim, Roundcube, PHP en MariaDB.
Details, grenzen en GO/NO-GO-criteria: `docs/productie-gereedheid.md`.

| Onderdeel | Resultaat |
|---|---|
| Preflight, installatie, rollback en foutscenario's (VM) | **23 van 23 geslaagd** (15 echt, 8 gesimuleerd); mailtoegang 1,0 s onderbroken ([run 48823041608](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48823041608)) |
| Integratie met Exim 4.100.3, Roundcube 1.7.7, PHP en MariaDB (VM, DirectAdmin-configuratie) | **9 van 9 mailstromen geslaagd** vóór en na installatie, rollback en herinstallatie; tijdens de wissels 0 berichten verloren en de Roundcube-sessie bleef werken ([run 48823041608](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48823041608)) |
| Belasting en stabiliteit (gepatcht tegen referentie) | **Geslaagd**: doorvoer en CPU binnen 1%, 0 crashes, 0 van 30 herstarts mislukt, valgrind gelijk ([run 48792494665](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48792494665)) |
| ABI | 0 incompatibele wijzigingen volgens `abidiff`, wel 22 structuren met een andere indeling. Daarom blokkeert de preflight actieve plugins en doveadm-plugins die niet uit het artifact komen |
| FTS (Xapian/flatcurve) | Onderzocht, niet gebouwd. Gebruikt DA01 FTS, dan weigert de preflight de installatie |

### Fase 3: herstel, review, langdurige test en afronding

De deploy-scripts zijn kritisch nagelopen en verbeterd, het herstel door de
originele Dovecot opnieuw te compileren is uitgewerkt en getest, en er is een
stabiliteitstest van 3 uur gedraaid. Details: `docs/productie-gereedheid.md`.

| Onderdeel | Resultaat |
|---|---|
| Installatie, rollback en foutscenario's (VM) | **47 van 47 geslaagd**; bij 23 is de fout van buitenaf opgewekt (signalen, `kill -9`, schrijffouten, stroomuitval) |
| Herstel door de originele Dovecot opnieuw te compileren (VM) | **115 van 115 controles**; omschakelen in 7 tot 8 s, waarvan 2 tot 2,5 s zonder IMAP |
| Integratie met Exim 4.100.3, Roundcube 1.7.7, PHP en MariaDB 10.6 Community (VM) | **9 van 9 mailstromen**; installatie onder belasting met hoogstens 0,8 s zonder IMAP-login en 0 van 52 berichten verloren. DA01 gebruikt MariaDB 10.6 Enterprise; die is niet getest. Dovecot zelf gebruikt in de DirectAdmin-configuratie geen database |
| Stabiliteitstest van 3 uur (VM, gepatcht naast referentie) | **Formeel niet geslaagd, oorzaak buiten de patch**: 1 van 39.154 berichten verloren door gedrag van Exim 4.100.3 bij een eigen herstart (in de Exim-bron aangetoond en zonder Dovecot nagebootst), en in beide builds 1 LMTP-aflevering die rond een reload als mislukt werd gemeld terwijl het bericht er was. Verder geen verschil: zo'n 408.000 bewerkingen per build, 0 fouten buiten herstarts, 0 crashes, geen geheugengroei ([run 48951438040](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48951438040)) |
| ABI | Elke module of elk programma op de server dat niet uit het artifact komt, is NO-GO. Alleen een koppeling naar een bestand van het artifact (zoals `/usr/bin/dsync -> doveadm`) en het maildirlock van DirectAdmin met exact het gecontroleerde profiel tellen niet mee ([§7](docs/productie-gereedheid.md#losse-programmas)) |

**Eindartifact:** `dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz` uit
[run 48976039827](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48976039827)
op `main` (commit `fc46717`), SHA-256 `d8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d`, met attestatie. Welke
testresultaten precies op dit bestand betrekking hebben, staat in §10 van
`docs/productie-gereedheid.md`.

Oordeel: **kandidaat, klaar voor de eigen controles op DA01; niet
productiegereed verklaard.** Wat alleen op DA01 kan worden gecontroleerd,
staat in §14 van `docs/productie-gereedheid.md`; de stappen, met elke
opdracht los op één regel, in `docs/installatiehandleiding.md`.

**Installeer niets op DA01** zonder expliciete toestemming van de eigenaar.
Er is geen testserver met DirectAdmin; de vervangende tests in CI en de
grenzen daarvan staan in `docs/productie-gereedheid.md`.

## Workflows

| Workflow | Doel |
|---|---|
| **Build en test** (`build-test.yml`) | Herkomst van de patches bewijzen; gepatchte build en referentiebuild (zoals nu op de server) compileren met GCC 8.5 in `almalinux:8`; upstream-unittests en Sieve-testsuite; functionele tests met de DirectAdmin-configuratie; CVE-regressietests (referentie vs. gepatcht); installatie- en rollbacktest; eenheidstests van de deploy-scripts; geheimen-scan; installatie-artifact; in een AlmaLinux 8-VM (KVM, systemd): installatie, rollback en foutscenario's met de echte scripts, en integratie met Exim 4.100.3, Roundcube 1.7.7, PHP en MariaDB; belasting- en stabiliteitstest; ABI-vergelijking (abidiff); oplevering met SBOM, provenance, checksums en (op `main`) attestatie. Handmatig te starten met `hergebruik_run` om alleen de tests opnieuw te draaien met de builds van een eerdere run. |
| **Broninventarisatie** (`source-inventory.yml`) | Debian-bron, upstream-tarballs en DirectAdmin CustomBuild ophalen en cryptografisch verifiëren; Debian-reeks proefsgewijs toepassen. |
| **Stabiliteitstest (langdurig)** (`stabiliteit.yml`) | Handmatig te starten: de gepatchte build en de referentie elk in een eigen AlmaLinux 8-VM met Exim, Roundcube en MariaDB, urenlang onder belasting met herstarts en reloads; 12 harde controles per build en een vergelijking. |
| **Security-watch** (`security-watch.yml`) | Twee keer per week: nieuwe Debian-revisies, adviezen, upstream-releases, CVE's, wijzigingen bij DirectAdmin en het einde van de Debian-ondersteuning. Maakt GitHub-issues; neemt zelf niets op. |

Het installatie-artifact staat bij een groene run van *Build en test*
(Actions → run → Artifacts): `dovecot-2.4.1-4-da8-security.1-el8.x86_64`.
GitHub bewaart het 90 dagen. Het eindartifact komt uit run 48976039827; ophalen
en controleren: `docs/installatiehandleiding.md`, stap 1.

## Structuur

```
sources/             vastgelegde versies, checksums en vertrouwensankers
patches/             debian/ (byte-identiek), upstream/, tests/ (upstream-fixes voor de
                     testsuite, geen productcode), series, excluded.txt, SHA256SUMS
build/               build.env (revisie, image, configure-opties) en pakketlijsten
directadmin/         vastgezette DirectAdmin-versie en checksums; de bestanden zelf worden
                     tijdens build en test uit het officiële pakket gehaald (licentie)
scripts/             ophalen/verifiëren, patches, build, inventaris, rapportage, watch
deploy/              preflight-, installatie-, rollback- en bewakingsscripts (Python 3.6, zit in het artifact)
tests/               functional/ (functioneel, CVE), deploy/ (eenheidstests), vm/ (VM-scenario's en
                     integratie), load/ (belasting), abi/ (abidiff)
security/            cves.json (CVE-data), patch-upstream-match.json, watch-baseline.json
docs/                documentatie (zie hieronder)
```

## Documentatie

- `docs/productie-gereedheid.md`: wat is getest, wat niet, risico's en GO/NO-GO-criteria
- `docs/installatiehandleiding.md`: stap voor stap op DA01, van controle tot herstel, elke opdracht los op één regel
- `docs/rollback.md`: de vijf herstelmogelijkheden met alle opdrachten
- `deploy/LEESMIJ.md`: de scripts voor preflight, installatie, rollback en bewaking (zit ook in het artifact)
- `docs/cve-matrix.md`, `docs/patches.md`: CVE's en patches (gegenereerd)
- `docs/resterende-risicos.md`: wat nog openstaat
- `docs/herkomst-en-verificatie.md`, `docs/supply-chain.md`: bronnen, vertrouwensketen, CI-beveiliging
- `docs/versie-aanduiding.md`: waarom `+da8-security.N` in de revisie
- `docs/installatievereisten.md`; `docs/installatie-concept.md` (vervangen door de scripts, alleen ter referentie)
- `docs/directadmin-integratie.md`: CustomBuild, voorkomen dat updates de build overschrijven, terug naar officieel
- `docs/onderhoud.md`: Security-watch en het opnemen van nieuwe backports

## Afspraken

- Geen wijzigingen aan, of verbindingen met, de productieserver vanuit dit
  project.
- Geen productiewachtwoorden, -sleutels, -certificaten of -configuratie in
  deze repository; tests gebruiken alleen synthetische accounts en
  testcertificaten.
- Nieuwe patches alleen via een pull request met review en een volledig
  groene *Build en test*.
- De repository is openbaar (besluit van de eigenaar, 11 december 2026). Er
  staat niets in dat naar DA01 te herleiden is: geen hostnamen, IP-adressen,
  domeinen, wachtwoorden, sleutels of productieconfiguratie.

## Licentie

De eigen scripts, workflows, tests en documentatie in deze repository vallen
onder de MIT-licentie (`LICENSE`, copyright rvdbee). Dat geldt niet voor werk
van anderen: Dovecot en Pigeonhole (LGPL-2.1/MIT), de Debian-patches (licentie
van het upstream-bestand dat ze wijzigen) en DirectAdmin (eigen licentie; de
DirectAdmin-bestanden staan daarom niet in deze repository, zie
`directadmin/HERKOMST.md` en `docs/supply-chain.md`).
