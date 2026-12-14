# Productiegereedheid: Dovecot 2.4.1-4 `da8-security.1` voor DA01

Stand: 12 december 2026, afronding van fase 3. Build
`2.4.1-4 (7d8c0e5759+da8-security.1)` met Pigeonhole
`2.4.1-4 (0a86619f+da8-security.1)`, Debian-patchset
`1:2.4.1+dfsg1-6+deb13u7` (DSA-6526-1) plus upstream-fix `58b051c84`.

**Eindartifact:** `dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz` uit run
[49299938489](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/49299938489)
van *Build en test* op `main` (commit `dcf9abf`), SHA-256
`75b3d7f76a523da1ca4cf91a511fad88af851a086534b222d159cc2eaf1ab748`.
Die run heeft het artifact gebouwd, getest en geattesteerd (§10). Alleen dit
bestand is bedoeld voor DA01.

> **Oordeel: kandidaat, klaar voor de eigen controles op DA01; niet
> productiegereed verklaard.** Alles hieronder is getest in tijdelijke
> GitHub-runners en VM's met synthetische gegevens. Dat bewijs is breed maar
> niet volledig: DirectAdmin zelf (gelicenseerd), CustomBuild, de echte
> configuratie van DA01 en echt verkeer zijn niet getest (§11). Of er wordt
> geïnstalleerd, beslist de eigenaar, na de controles uit
> [installatiehandleiding.md](installatiehandleiding.md) en de criteria in
> [§13](#13-go--no-go-criteria). Niets in deze repository installeert
> automatisch en geen workflow maakt verbinding met DA01.

## 1. Samenvatting van het bewijs

| Onderdeel | Uitkomst | Waar |
|---|---|---|
| Kwetsbaarheden | 41 CVE's gerepareerd (byte-identieke Debian-patches, fuzz 0). 8 aanvalspaden nagespeeld: de gepatchte build is op geen enkel pad kwetsbaar, de huidige build van DA01 op 7 van 8 (het achtste pad bestaat pas vanaf 2.4.3) | container |
| Upstream-tests | `make check` van Dovecot zonder fouten; Pigeonhole 1 bekende upstream-fout, ook in de referentie | container |
| Functioneel | 22 van 22 (IMAP, POP3, LMTP, ManageSieve, Sieve, TLS, quota, zstd, PAM, passwd-file) | container, en VM onder systemd |
| Installatie, rollback en foutscenario's | 49 van 49 scenario's met de echte scripts; bij 23 is de fout of het tijdstip van buitenaf opgewekt (signalen, `kill -9`, schrijffouten, stroomuitval), zie §5 | VM |
| Herstel door de originele Dovecot opnieuw te compileren (variant 3b) | 115 van 115 controles; omschakelen 7 tot 8 s, waarvan 2 tot 2,5 s zonder IMAP, zie §9 | VM |
| Integratie met Exim, Roundcube, PHP en MariaDB | 9 van 9 mailstromen in vier fasen; installatie onder belasting met hoogstens 0,8 s zonder IMAP-login en 0 van 52 berichten verloren, zie §4 | VM |
| Korte belastingtest | gepatcht binnen 3% van de referentie; geen fouten, crashes of geheugengroei, zie §6.1 | containers |
| Stabiliteitstest van 3 uur | formeel niet geslaagd; beide afwijkingen komen niet door de patch, zie §6.2 | VM, eenmalig |
| ABI | geen verwijderde symbolen; wel een andere indeling van 22 structuren, daarom NO-GO bij elke module die niet uit het artifact komt, zie §7 | abidiff, gemengde test |
| Herkomst en artifact | 168 Debian-patches byte-identiek aan de geverifieerde Debian-bron; bronnen en DirectAdmin-bestanden op SHA-256 en handtekening; SBOM, provenance en attestatie, zie §10 | CI |
| Deploy-scripts | 111 eenheidstests onder Python 3.6 | container |

Alle onderdelen behalve de stabiliteitstest van 3 uur draaien in elke run van
*Build en test*, dus ook in de run die het eindartifact heeft gemaakt. Wat
dat betekent voor de herleidbaarheid staat in §10.

## 2. Geteste versies

| Onderdeel | Getest | DA01 / DirectAdmin 1.717 |
|---|---|---|
| Besturingssysteem | AlmaLinux 8.10 (container `almalinux:8` op digest; VM `AlmaLinux-8-GenericCloud-8.10-20261123`, ondertekend), systemd 239 | AlmaLinux 8 |
| Dovecot / Pigeonhole | 2.4.1-4 gepatcht; referentie 2.4.1-4 met alleen de DirectAdmin-patch | 2.4.1-4 (`7d8c0e5759`) |
| Exim | 4.100.3, ondertekende bron, gebouwd met de Makefile van DirectAdmin | 4.100.3 |
| Roundcube | 1.7.7, ondertekende release, DirectAdmin-`config.inc.php` | 1.7.7 |
| PHP | 8.2 (AppStream) | 8.4 (CustomBuild) |
| Database (alleen voor Roundcube) | MariaDB 10.6.28 Community uit de officiële repository van MariaDB (ondertekende pakketten, vastgezette sleutel) | **MariaDB 10.6 Enterprise** |
| Webserver | Apache httpd 2.4 met php-fpm (AppStream) | CustomBuild-webserver |
| OpenSSL | 1.1.1k (AlmaLinux 8) | idem, tenzij CustomBuild een eigen OpenSSL bouwt |
| DirectAdmin-configuratie | bestanden uit het officiële pakket 1.717 (vastgezette SHA-256), niet in de repo | 1.717 |

**MariaDB.** DA01 gebruikt MariaDB 10.6 Enterprise; eerdere versies van dit
rapport noemden ten onrechte 10.11. De test gebruikt de dichtstbijzijnde
vrij verkrijgbare versie, MariaDB 10.6 Community. Community en Enterprise zijn
niet identiek: Enterprise heeft eigen releases, backports, plugins en
standaardinstellingen. In de DirectAdmin-configuratie gebruikt Dovecot geen
database (aanmelden gaat via de passwd-bestanden van DirectAdmin en PAM); de
preflight toont welke backends DA01 gebruikt, en geeft FAIL bij SQL of Lua,
die niet in de build zitten. MariaDB is dan alleen de database van
Roundcube. De test laat dus zien dat Roundcube met de gepatchte
Dovecot werkt op MariaDB 10.6. Dat hetzelfde op Enterprise geldt, is
aannemelijk maar niet getest. De scripts raken MariaDB niet aan en er is niets
aan de MariaDB-installatie van DA01 gewijzigd.

## 3. Opgeloste en resterende kwetsbaarheden

- Opgelost: zie [cve-matrix.md](cve-matrix.md). 41 CVE's; 5 zijn niet van
  toepassing op 2.4.1-4.
- Resterend: zie [resterende-risicos.md](resterende-risicos.md), onder meer
  upstream-robuustheidsfixes zonder CVE na 2.4.1 (laag tot middel), de
  afhankelijkheid van Debian voor nieuwe fixes, en alles wat na deze datum
  bekend wordt.
- De gedragstest voor CVE-2025-59028 stuurt de tweede aanmelding mee in
  dezelfde schrijfactie als de ongeldige invoer, zodat de uitkomst volgens de
  broncode vastligt; uitleg in `tests/functional/cve_tests.py`.
- Na een rollback zijn alle kwetsbaarheden terug. Laat de bestaande
  maatregelen op DA01 daarom staan (`restart_request_count = 1`,
  `client_limit = 1`, ManageSieve afgeschermd door CSF).

## 4. Integratie met Exim, Roundcube, PHP en MariaDB (VM)

In een KVM-VM met AlmaLinux 8.10, systemd en SELinux permissive:

- Dovecot (eerst de referentiebuild) met de DirectAdmin-configuratie;
- Exim 4.100.3 uit de ondertekende bron, gebouwd met de DirectAdmin-Makefile,
  met `exim.conf`, `exim.pl`, filters en strings uit het DirectAdmin-pakket en
  de DirectAdmin-systemd-unit;
- Roundcube 1.7.7 met PHP 8.2, MariaDB 10.6 Community en Apache.

Getest, telkens met de referentiebuild, na de installatie, na de rollback en
na herinstallatie:

| Stroom | Wat |
|---|---|
| Ontvangst | SMTP naar Exim (poort 25) → LMTP → Maildir, met zstd-compressie op schijf |
| Lezen | IMAP en POP3 met TLS |
| Roundcube | login, verzenden via Exim (587), Sieve-filter aanmaken en activeren via de managesieve-plugin; het filter werkt bij aflevering |
| Doorsturen | DirectAdmin-forwarder (`/etc/virtual/<domein>/aliases`) en Sieve `redirect` |
| Quota | aflevering boven de quota wordt door Dovecot geweigerd en door Exim correct afgehandeld |
| Herstart | `systemctl restart dovecot` en `exim`; diensten komen terug |
| Wachtrij | Dovecot gestopt → Exim houdt de mail vast (tijdelijke fout) → na de start wordt de wachtrij afgeleverd |

Tijdens installatie, rollback en herinstallatie loopt een meting: elke 0,25 s
een IMAP-login en elke seconde een SMTP-bericht.

Uitkomst: **geslaagd**, 9 van 9 mailstromen in alle vier fasen, in de run van
het vorige eindartifact
([run 48976039827](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48976039827), de cijfers hieronder) en
opnieuw in de run van het huidige eindartifact
([run 49299938489](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/49299938489)).

| Meting | Installatie | Rollback | Herinstallatie |
|---|---|---|---|
| Exitcode van het script | 0 | 0 | 0 |
| Duur van het script, inclusief gezondheidscontrole en observatie (30 s; bij de rollback 10 s) | 53,0 s | 19,3 s | 52,9 s |
| Langste onderbreking van IMAP-logins | 0,8 s | 4,3 s | 0,5 s |
| SMTP-berichten geaccepteerd tijdens de wissel | 52 | 19 | 52 |
| Daarvan niet afgeleverd | 0 | 0 | 0 |
| Open Roundcube-sessie bleef werken | ja | ja | ja |

Run 48970683697 (dezelfde code, een eerdere compilatie) gaf vrijwel
dezelfde cijfers: 51,5 / 18,6 / 51,5 s en 0,5 / 4,3 / 0,5 s.

Verder: de preflight herkent Exim 4.100.3, de LMTP-koppeling en Roundcube
1.7.7 met zijn plugins; 84 beschermde paden (configuratie, certificaten,
Exim- en Roundcube-configuratie, een klantmailbox) zijn na afloop bit voor
bit gelijk; er staan geen panics, fatale fouten of crashes in de journal; de
bewaking na de installatie meldt alleen de vastzetting in
`custom_versions.txt` (WARNING, verwacht, zie §16).

**Bevinding over de DirectAdmin-configuratie (los van Dovecot).** Bij mail
van een ingelogde afzender, zoals verzenden via Roundcube, zoekt Exim eerst
de MX van het ontvangende domein op (router `lookuphost`), ook als dat
domein op de server zelf staat. Zonder werkende DNS voor zo'n domein weigert
Exim de ontvanger met `550 No such recipient here`. In de VM is daarom een
lokale DNS ingericht met per testdomein een MX naar de VM zelf. Op DA01 hoort
de DNS van de eigen domeinen al te werken; de controle na de installatie in
§15 dekt dit.

Afwijkingen van een echte DirectAdmin-server worden per run vastgelegd in
`afwijkingen.txt`, onder meer: PHP 8.2 in plaats van 8.4; MariaDB 10.6
Community in plaats van Enterprise; Apache uit AppStream in plaats van de
CustomBuild-webserver; Exim zonder SPF (libspf2 zit niet in de officiële
AlmaLinux 8-repo's) en met `-fPIE`; de DirectAdmin-Exim-patch voor 4.99 past
niet op 4.100.3; een door de test aangemaakt `exim.variables.conf` en wat
DirectAdmin zelf aanlegt (systeemaccounts, bestanden onder `/etc/virtual/`);
een lokale DNS-server; Roundcube via `public_html/`.

## 5. Installatie en rollback: wat in de VM is aangetoond

### 5.1 Uitkomst van de review

De deploy-scripts en Python-modules zijn in fase 3 kritisch nagelopen. Wat
gevonden en gerepareerd is, met een regressietest per punt:

- De gezondheidscontrole na de omschakeling stond buiten het
  exception-blok; een onverwachte Python-fout daar sloeg de automatische
  rollback over. Nu leidt na het begin van de omschakeling elke fout, elk
  signaal (Ctrl-C, SIGTERM, verbroken SSH) en elke onderbreking tot
  terugzetten, of tot de duidelijke eindtoestand `rollback-mislukt`
  (exitcode 4).
- Het masterprogramma `/usr/sbin/dovecot` wordt als eerste weggehaald en als
  laatste teruggeplaatst, ook bij het terugzetten. Halverwege een
  omschakeling (crash, `kill -9`, stroomuitval) kan niets Dovecot starten met
  een gemengde set bestanden.
- Back-up, manifest, plan, status en de bewaarde rollback-scripts staan
  aantoonbaar op schijf (fsync, teruggelezen) voordat er iets wordt
  vervangen; het eindresultaat ook.
- Vlak voor het stoppen wordt opnieuw gecontroleerd dat er sinds de preflight
  niets is veranderd: Dovecot-bestanden, configuratie, vreemde modules, een
  lopende CustomBuild-build en losse `doveadm`-processen.
- Fouten van `ldconfig`, `restorecon` en `systemctl` leiden tot terugzetten.
  Een beschadigde back-up wordt vóór het terugzetten herkend; dan verandert er
  niets en verwijst het script naar de volgende herstelstap.
- Een terugzetting telt alleen als geslaagd als elk bestand gelijk is aan de
  back-up (inhoud, rechten, eigenaar, labels) en de gezondheidscontrole
  slaagt. Een gedeeltelijk herstel eindigt altijd in exitcode 4.
- Testhaken zijn uit de productiecode verwijderd. De VM-tests wekken fouten
  van buitenaf op.

### 5.2 Scenario's

Met de echte scripts uit het artifact, op een server die als
DirectAdmin-server is ingericht met de referentiebuild. "Opgewekt" betekent
dat de fout of het tijdstip van buitenaf is veroorzaakt: met `strace` (een
fout, vertraging of SIGKILL bij één systeemaanroep), een tijdelijke
systemd-drop-in, een proces dat op het juiste moment start, of een harde
herstart van de VM zonder sync (`sysrq b`) voor stroomuitval.

| Groep | Scenario's | Echt / opgewekt |
|---|---|---|
| Preflight, dry-run en ABI | preflight alleen-lezen en geanonimiseerd; dry-run in een privé mount-namespace; actieve FTS-plugin; module, los programma, plugin per gebruiker en proces met een vervangen programma die niet uit het artifact komen; maildirlock van DirectAdmin (profiel, vergrendeling, installatie en rollback); zelf gebouwde zstd 1.5.1 in `/usr/local/lib` | 9 / 0 |
| Geweigerd vóór de omschakeling | verkeerde SHA-256, beschadigd archief, `../` in het archief, ontbrekende bibliotheek die de oude installatie zou maskeren, configuratiefout, te weinig ruimte (2x), losse `doveadm`-opdracht, SIGTERM tijdens de voorbereiding, CustomBuild bezig, schrijffout bij het vastleggen van de back-up | 9 / 2 |
| Gewijzigd tussen preflight en omschakeling | Dovecot-bestand, configuratie, CustomBuild start, vreemde module verschijnt | 0 / 4 |
| Fout na het begin van de omschakeling | nieuwe build start niet, LMTP of authenticatie werkt niet, onveranderbaar bestand, `rename` faalt halverwege, SIGTERM tijdens het vervangen, Ctrl-C tijdens de gezondheidscontrole, `doveadm` start tijdens het stoppen, iets anders start Dovecot, Dovecot van buitenaf gestart tussen stoppen en weghalen | 3 / 7 |
| Hard beëindigd (`kill -9`) | bij het weghalen van het masterprogramma, halverwege de bibliotheken, bij het terugplaatsen van het masterprogramma | 0 / 3 |
| Stroomuitval | tijdens het klaarzetten, halverwege het vervangen, direct na de installatie, halverwege het terugzetten | 0 / 4 |
| Gewone gang | installatie, tweede installatie, rollback, tweede rollback, SSH-verbinding valt weg | 5 / 0 |
| Bewaking en herstel | nieuwe officiële versie en gewijzigde bestanden gemeld; CustomBuild overschrijft de build (gemeld, exitcode 4, ook in syslog); beschadigde back-up en een rollback die zelf mislukt en daarna wordt hersteld | 0 / 3 |
| **Totaal** | **49** | **26 / 23** |

Configuratie, certificaten, `/etc/virtual`, de DirectAdmin-unit en een
bestaande mailbox worden in elk scenario op inhoud, rechten en tijdstempels
gecontroleerd.

Uitkomst: **49 van 49 geslaagd** in de run van het eindartifact
([49299938489](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/49299938489)). Daarvoor 47 van 47 in elke run sinds de review, vóór de twee nieuwe scenario's
([48933166932](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48933166932),
[48951437533](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48951437533),
[48970683697](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48970683697)
en [48976039827](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48976039827),
de run van het vorige eindartifact).

Aandachtspunt: Dovecot 2.4 maakt bij elk inlezen van de configuratie (ook
`doveconf -n`) een anoniem tijdelijk bestand in `/tmp` en verwijdert dat
meteen. De preflight schrijft zelf niets, maar de tijdstempel van `/tmp`
verandert.

## 6. Belasting en stabiliteit

### 6.1 Korte belastingtest (elke run)

Gepatcht tegen referentie, op dezelfde runner, in afwisselende rondes
(`tests/load/`): gelijktijdig IMAP, POP3, herhaald in- en uitloggen via IMAPS
en STARTTLS, LMTP-aflevering tot 5 MB en ManageSieve; een grote mailbox
(10.000 berichten) met `THREAD`, `SORT` en `SEARCH`, zstd-compressie en
Sieve-regels; een duurtest voor geheugengroei van lang-levende processen; 20
reloads en 10 herstarts onder belasting; valgrind memcheck.

Uitkomst: **geslaagd** in de run van het vorige eindartifact
([run 48976039827](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48976039827), de cijfers hieronder; ter
vergelijking de eerdere run 48970683697, zelfde code) en in de run van het
huidige eindartifact
([run 49299938489](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/49299938489): referentie 1063,5,
gepatcht 1051,9 bewerkingen per seconde, -1%).

| Meting | Referentie | Gepatcht | Run 48970683697 (ref. / gepatcht) |
|---|---|---|---|
| Bewerkingen per seconde | 764,5 | 738,0 (-3%) | 780,0 / 778,5 (0%) |
| CPU-tijd per bewerking | 3,556 ms | 3,647 ms (+3%) | 4,047 / 4,061 ms (0%) |
| Piekgeheugen van alle Dovecot-processen | 1.153 MB | 1.139 MB | 1.087 / 1.092 MB |
| Fouten bij clients | 0 | 0 | 0 / 0 |
| Crashes, `Panic`, `Fatal` | 0 | 0 | 0 / 0 |
| Mislukte reloads en herstarts (30) | 0 | 0 | 0 / 0 |
| valgrind: fouten en verloren geheugen | gelijk | gelijk | gelijk |

Geen bewerking was meer dan 50% trager (p95). Het verschil in doorvoer
wisselt per run tussen 0 en 3% en blijft binnen de grens van de test.
Stoppen: met SIGTERM aan alle processen, zoals `systemctl stop` bij de
DirectAdmin-unit doet en zoals de scripts gebruiken, is alles in beide builds
binnen 0,2 s weg. Met `doveadm stop` was de master van de referentie binnen
1,3 s weg en die van de gepatchte build in deze run binnen 6,1 s (in run
48970683697 bij beide 1,3 s); kindprocessen met actieve clients mogen
volgens het ontwerp van Dovecot nog tot 30 s afronden (referentie 29,1 s,
gepatcht 6,1 s).

### 6.2 Stabiliteitstest van 3 uur

**Opzet.** Workflow *Stabiliteitstest (langdurig)* (`stabiliteit.yml`),
handmatig te starten. Per build een eigen VM (AlmaLinux 8.10, 3 vCPU, 8 GB)
met de volledige mailstack: Exim 4.100.3 met de DirectAdmin-configuratie,
Roundcube en MariaDB 10.6 Community. 32 gelijktijdige werkers, 3 uur:
IMAP en POP3, LMTP-aflevering, SMTP via Exim (poort 25 en 587 met
aanmelding), Roundcube (inloggen en verzenden), ManageSieve, een grote
mailbox met `SEARCH`, `THREAD` en `SORT`, mailcompressie en steeds nieuwe
verbindingen. De eerste 65% is gelijkmatige belasting; in de laatste 35%
volgt elke 180 s een herstart of reload van Dovecot of een herstart van
Exim, terwijl de aflevering doorloopt. Na afloop moet elk aangenomen bericht
bij de ontvanger staan, worden de indexen van elke map tegen de Maildir
gecontroleerd en moet de Exim-wachtrij leeg zijn. Per build gelden 12 harde
controles.

**Uitvoering.** [Run 48951438040](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48951438040),
12 december 2026, op het installatie-artifact van
[run 48879434631](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48879434631)
op `main`. Uitlezing van de opgeslagen resultaten:
[run 48970686845](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48970686845).

| Meting | Referentie | Gepatcht |
|---|---|---|
| Bewerkingen | 408.406 | 407.897 |
| Fouten buiten herstarts | 0 | 0 |
| Fouten tijdens herstarts (clients verbinden opnieuw) | 382 | 381 |
| Berichten aangenomen / aanwezig | 39.236 / 39.236 | 39.154 / 39.153 |
| Verloren / dubbel afgeleverd | 0 / 0 | 1 / 0 |
| Crashes, `Panic`, core dumps | 0 | 0 |
| Beschadigde indexen (103 mappen gecontroleerd) | 0 | 0 |
| Cycli: herstarts / reloads van Dovecot / herstarts van Exim | 9 / 8 / 4 | 9 / 8 / 4 |
| Langste herstel na een herstart of reload | 0,7 s | 0,7 s |
| Piekgeheugen van alle Dovecot-processen | 977 MB | 996 MB |
| Groei van lang-levende processen (anvil, auth, config, master, log, stats) | max. 264 kB | max. 132 kB |
| Nieuwe soorten foutmeldingen in de logs | - | geen |
| Exim-wachtrij na afloop | leeg | leeg |

**Uitkomst: formeel niet geslaagd.** Twee harde controles sloegen aan:

1. *Eén verloren bericht, alleen bij de gepatchte build* (1 van 39.154).
   De oorzaak ligt in Exim, niet in Dovecot. Exim bevestigde het bericht in
   dezelfde tiende seconde waarin de test Exim stopte voor een herstart. Exim
   4.100.3 zet bij een stopsignaal tijdens de ontvangst van een bericht alleen
   een vlag (`receive.c`). Komt het signaal net na de laatste regel van het
   bericht, dan bevestigt Exim het bericht nog (250). Bij het volgende
   commando op dezelfde TLS-verbinding ziet Exim de vlag en breekt af
   (`smtp_data_sigint_exit`); daarbij verwijdert het de spoolbestanden van
   het zojuist bevestigde bericht en antwoordt het 421. Dat past precies op de
   tijden: het volgende bericht van dezelfde werker werd 5,9 s later met 421
   geweigerd, en pas daarna was Exim gestopt (het stoppen duurde 6,0 s in
   plaats van 0,1 s). Dovecot werd op dat moment niet herstart en heeft over
   deze ontvanger niets gelogd. Het gedrag is daarna nagebootst met alleen
   Exim 4.100.3 uit dezelfde bron, zonder Dovecot: het bevestigde bericht
   verdwijnt, en zonder stopsignaal komt alles aan. Het Exim-log van de run
   zelf is niet bewaard (alleen de laatste 600 regels), dus voor de run is de
   oorzaak afgeleid uit de tijden.
2. *Eén LMTP-aflevering gemeld als mislukt terwijl het bericht wel is
   opgeslagen, bij beide builds.* Beide keren viel de foutmelding binnen
   0,1 s na het begin van een reload van Dovecot. De huidige build van DA01
   doet dit dus ook. Gevolg in de praktijk: Exim biedt zo'n bericht later
   opnieuw aan, wat een dubbel bericht kan opleveren; er gaat niets verloren.

**Verder geen verschil tussen de builds.** Geen fouten buiten herstarts,
geen crashes, geen beschadigde indexen, geen groei van lang-levende
processen, gelijk herstel na herstarts en reloads, geen nieuwe soorten
logmeldingen. Twee kanttekeningen bij de cijfers: (a) de helling van het
totale geheugen in de eerste fase was bij gepatcht 14,5 MB per uur tegen 0,9;
dat is opwarmen (de reeks begint bij 920 MB en vlakt af rond 965 MB, net als
de referentie), het piekgeheugen verschilt 2%; (b) CPU per bewerking (9,6
tegen 8,2 ms) en één latentiewaarschuwing (Roundcube-verzenden p95 199 tegen
96 ms) komen van twee runners met een verschillende processor. De korte
belastingtest op één runner (§6.1) toont 0% verschil.

**Betekenis voor DA01.** Het verlies bij een herstart van Exim kan ook nu al
op DA01 gebeuren, met elke Dovecot-build: zeldzaam, alleen bij een herstart
van Exim op het verkeerde moment. De scripts van dit project herstarten
Exim nooit. Herstart Exim op DA01 bij voorkeur niet op drukke momenten.

**Niet herhaald.** De eigenaar heeft op 12 december 2026 besloten de test
niet te herhalen. Beide afwijkingen zijn verklaard en liggen buiten de patch;
een herhaling duurt ruim vier uur.

**Herleidbaarheid.** De test draaide op het installatie-artifact van
run 48879434631 (commit `c8da91e`); de workflow heeft dat artifact opnieuw
samengesteld en op SHA-256 vergeleken. Het eindartifact komt uit een latere
run met exact dezelfde bouwinvoer: bronarchieven, patches, bouwscripts en
container-image zijn tussen die commits niet gewijzigd. Het verschil zit in
de deploy-scripts (de verbeteringen uit §5.1) en in het feit dat de
programma's opnieuw zijn gecompileerd. De uitslag van 3 uur geldt dus voor
dezelfde Dovecot-build uit dezelfde bron, niet voor exact dezelfde bytes.

## 7. ABI en plugins

`tests/abi/` vergelijkt elke bibliotheek en plugin met `abidiff` (met
DWARF-typeinformatie) en draait de functionele tests met de gepatchte
bibliotheken plus alle 39 plugins en modules uit de referentiebuild.

- 50 bibliotheken en plugins vergeleken: 31 identiek, 19 gewijzigd, 0
  incompatibel volgens `abidiff`. Geen geëxporteerde functies of variabelen
  verdwenen. De ABI-versie die Dovecot bij het laden controleert, blijft
  `2.4.ABIv1`.
- **Wel een andere indeling bij 22 structuren.** De Debian-patches voegen
  velden toe aan structuren die plugins gebruiken, zonder de ABI-versie te
  verhogen. Voorbeeld: `struct message_address_list` krijgt een veld `count`
  (CVE-2026-27852). Daarnaast wijzigen structuren in `libdovecot`,
  `-storage`, `-login`, `-lda`, `-dsync`, `-sql` en `-sieve`. Debian herbouwt
  alle plugins tegelijk en heeft daar geen last van.
- Alle plugins in het artifact zijn tegen de nieuwe indeling gebouwd en
  worden samen vervangen.
- Een module of programma van buiten het artifact, gebouwd tegen de oude
  headers, laadt zonder melding maar kan geheugen verkeerd lezen. Daarom is
  dit een **NO-GO**, met als enige uitzonderingen de twee hieronder
  omschreven gevallen (een koppeling naar een bestand van het artifact, en
  het maildirlock van DirectAdmin met exact het gecontroleerde profiel); geen
  algemene uitzondering voor modules. De preflight en de installatie geven
  FAIL bij elk programma, elke bibliotheek en elke module in de
  Dovecot-mappen die niet uit het artifact komt, ook in de mappen waaruit
  Dovecot alles automatisch laadt (`auth`, `dict`, `doveadm`, `settings`),
  bij plugins die alleen per gebruiker zijn ingesteld en bij afwijkende
  modulemappen. Vlak voor de omschakeling wordt dit opnieuw gecontroleerd, en
  na de omschakeling mag geen proces meer draaien met een vervangen bestand.
  Het script verwijdert zulke bestanden niet zelf.
- De gemengde test (oude plugins op nieuwe bibliotheken) slaagt 22 van 22.
  Dat is een geruststelling voor het moment tussen vervangen en herstarten,
  geen reden voor een uitzondering.

### Losse programma's

Een programma dat tegen de Dovecot-bibliotheken is gelinkt maar niet uit het
artifact komt, zou na de installatie de nieuwe bibliotheken gebruiken. Dat is
FAIL in de preflight, met twee nauw omschreven gevallen die op een server
met een CustomBuild-geschiedenis te verwachten zijn:

- **`/usr/bin/dsync` als koppeling naar `doveadm`.** Dovecot 2.3 maakte die
  koppeling aan; Dovecot 2.4 niet meer, maar ruimt haar ook niet op. Een
  symlink waarvan het uiteindelijke doel een bestand uit het artifact is,
  bevat geen eigen code en telt niet als vreemde code. Een losstaand
  programma `dsync`, of een koppeling naar iets anders, blijft FAIL. In
  Dovecot 2.4.1 heeft de naam `dsync` geen eigen betekenis meer
  (`doveadm_dsync_main` bestaat niet meer): `dsync X` doet hetzelfde als
  `doveadm X`, vóór en na de installatie.
- **`/usr/libexec/dovecot/maildirlock` van DirectAdmin.** Dovecot heeft
  maildirlock in 2.4.0 geschrapt. CustomBuild bouwt het zelf uit
  `custombuild/configure/maildirlock/maildirlock.c` tegen de geïnstalleerde
  Dovecot, en `scripts/dovecot_compress.sh` van DirectAdmin roept het aan via
  `doveadm exec maildirlock <map> <seconden>`. Het wordt niet verwijderd. Het
  telt alleen niet als vreemde code als het exact dit profiel heeft
  (`deploy/da8/inventory.py`, `DA_HELPERS`): een gewoon bestand van root,
  niet schrijfbaar voor anderen, met als enig bibliotheekzoekpad (RPATH) `/usr/lib64/dovecot` (zoals CustomBuild het bouwt), met alleen
  `libdovecot-storage.so.0`, `libdovecot.so.0`, `libm`, `libdl` en `libc`,
  en uit Dovecot uitsluitend deze 19 functies: `dec2str`,
  `file_dotlock_create`, `file_dotlock_delete`, `i_close_fd_path`, `i_error`,
  `i_fatal`, `io_loop_create`, `io_loop_destroy`, `io_loop_run`,
  `io_loop_stop`, `lib_deinit`, `lib_init`, `lib_signals_deinit`,
  `lib_signals_init`, `lib_signals_set_expected`, `lib_signals_set_handler`,
  `str_to_uint`, `t_strconcat`, `write_full`. Elke afwijking blijft FAIL. De
  preflight geeft dan een WARNING met deze toelichting.
  - *Waarom dit veilig is:* geen enkele patch wijzigt de broncode of de
    headers van file-dotlock, ioloop, lib-signals, failures, strfuncs,
    strnum, write-full of fd-util. De enige structuur die het programma zelf
    vult en doorgeeft, `struct dotlock_settings` (velden `timeout`,
    `stale_timeout`, `use_excl_lock`, `nfs_flush`, `use_io_notify`), is
    ongewijzigd, net als de constanten uit `maildir-uidlist.h`. In de headers
    van `src/lib` komen alleen commentaar en nieuwe declaraties bij
    (`str_equals_hash_timing_safe`, `t_openat_safe*`, `str_stable_hash`,
    `hash_init`); bestaande declaraties en structuren blijven gelijk. De
    enige gedragswijziging op het pad van het programma is dat `lib_init()`
    nu ook een willekeurige hash-seed zet (hardening van `str_hash`).
  - *Getest (VM, scenario `da-maildirlock`):* het programma wordt gebouwd uit
    het DirectAdmin-bestand tegen de referentiebuild, zoals CustomBuild doet,
    en moet aan het profiel voldoen. Daarna: vergrendelen, een tweede
    vergrendeling die wacht en na de time-out opgeeft, vrijgeven met SIGTERM
    (lockbestand weg) en opnieuw vergrendelen, op de referentiebuild, na de
    installatie (gepatchte bibliotheken, `ldd -r` zonder ontbrekende
    symbolen) en na de rollback. Het programma blijft bit voor bit gelijk.
    Alleen synthetische maildirs.

## 8. FTS (Xapian/flatcurve) en `decode2text.sh`

- Het artifact bevat geen FTS-plugin. Gebruikt DA01 FTS (CustomBuild-optie
  `dovecot_fts=yes`, `conf.d/90-fts-xapian.conf` of een actieve
  `fts`-plugin)? Dan geeft de preflight FAIL en weigert de installatie. In de
  VM is dat getest. De installatiehandleiding heeft een aparte controle.
- Als DA01 FTS gebruikt, is een build met flatcurve plus een FTS-test in CI de
  volgende stap. Dat wordt een nieuwe revisie (`da8-security.2`) en die vraagt
  opnieuw goedkeuring. Mogelijk zonder systeembibliotheken te vervangen:
  Xapian statisch in de plugin linken of `libxapian` in de privémap
  `/usr/lib64/dovecot`. Xapian valt onder GPL-2.0-or-later en staat niet in de
  officiële AlmaLinux 8-repo's (wel in EPEL); bestaande flatcurve-indexen
  moeten leesbaar zijn voor de gekozen Xapian-versie of opnieuw worden
  opgebouwd. Status: onderzocht, niet gebouwd of getest.
- `decode2text.sh`: de patch voor CVE-2025-59031 levert dit script niet meer,
  omdat het onveilig is. Een bestaand exemplaar op de server blijft staan en
  wordt alleen gebruikt als de configuratie ernaar verwijst (FTS-decoder). De
  preflight meldt het (INFO).

## 9. Herstelmogelijkheden

Vijf mogelijkheden, in deze volgorde. Ga pas naar de volgende als de vorige
niet kan of mislukt. Uitwerking met opdrachten: [rollback.md](rollback.md);
de opdrachten staan ook in de installatiehandleiding.

| # | Middel | Wanneer | Mail onbereikbaar | Getest |
|---|---|---|---|---|
| 1 | Automatische rollback door het installatiescript | Vanzelf, bij elke fout nadat de omschakeling is begonnen | Seconden | Ja, VM: elke fase, ook met `kill`, signalen en stroomuitval |
| 2 | Handmatige lokale rollback met het bewaarde rollback-script, zo nodig met de hand uit de back-up | Stap 1 mislukt (exitcode 4), of later terug willen | In de VM 4,3 s (script 19 s) | Ja, VM, ook een rollback die zelf mislukt; met de hand uit de back-up niet apart |
| 3a | De originele Dovecot opnieuw laten bouwen door CustomBuild (`da build dovecot`, vastgezet op 2.4.1-4) | De back-up is onbruikbaar | Onbekend | Nee: kan alleen op een gelicenseerde DirectAdmin-server. Een benadering (`make install` over de gepatchte build) is in de VM getest: 15 tot 20 s, waarvan 10 tot 15 s zonder IMAP |
| 3b | De originele Dovecot met de hand compileren uit dezelfde bronarchieven in de cache, apart installeren en in één keer omschakelen | 3a faalt of bouwt iets anders | 7 tot 8 s omschakelen, waarvan 2 tot 2,5 s zonder IMAP; compileren (2,5 tot ruim 4 min) kan vooraf terwijl Dovecot draait | Ja, VM, volledig, met 115 controles |
| 4 | Volledige VM-restore bij de hostingprovider | Laatste redmiddel | Lang; mail van na de snapshot kan verloren gaan | Nee |

Elke stap laat de server achter in een toestand waarin de volgende nog kan.
Na stap 2, 3a of 3b draait weer precies de oorspronkelijke build met alle
bekende kwetsbaarheden; de beperkende maatregelen uit §3 blijven nodig.

## 10. Herkomst, herleidbaarheid en licenties

**Herleidbaarheid van de testresultaten naar het eindartifact.** In één run
van *Build en test* gebeurt het volgende:

- De job *Build (patched)* compileert de gepatchte build en legt per bestand
  de SHA-256 vast (manifest).
- De job *Installatie-artifact samenstellen* maakt daaruit het artifact.
- De VM-jobs (installatie en foutscenario's, herstel via CustomBuild,
  integratie) downloaden dat artifact, controleren eerst de SHA-256 en testen
  dan precies dat bestand.
- De containerjobs (functionele tests, CVE-tests, rollbacktest, ABI,
  belasting) testen de build waaruit het artifact is gemaakt.
- De opleverjob neemt het geteste artifact byte voor byte over en controleert
  dat de Dovecot-bestanden erin gelijk zijn aan het manifest van de build.
  Alleen als alle testjobs geslaagd zijn, wordt er opgeleverd.
- Op `main` attesteert de laatste job precies dat bestand (GitHub
  artifact-attestatie, ondertekend via Sigstore).

| Resultaat | Betrekking op het eindartifact |
|---|---|
| VM: 49 scenario's, herstel via CustomBuild, integratie | Precies dit bestand, in de run van het eindartifact |
| Container: functioneel, CVE, rollback, ABI, korte belastingtest | Dezelfde build waaruit het eindartifact is gemaakt, in dezelfde run |
| Upstream-tests (`make check`) | Dezelfde build, in dezelfde run |
| Stabiliteitstest van 3 uur | Een eerdere build uit exact dezelfde bouwinvoer, met de deploy-scripts van vóór de review (§6.2) |
| Eerdere runs genoemd in dit rapport | Dezelfde bouwinvoer en patches als het eindartifact, maar een andere compilatie en de deploy-scripts van vóór PR 5 (runs 48970683697 en 48976039827) |

**Controle op het eindartifact** (14 december 2026, run 49299938489):

- Alle 16 jobs van de run zijn geslaagd. In deze run zelf: 115
  eenheidstests; 168 Debian-patches byte-identiek aan de geverifieerde
  Debian-bron; functionele en CVE-tests (gepatcht 0 van 8 kwetsbaar);
  upstream-tests; ABI 50 bestanden vergeleken, 0 incompatibel, gemengde test
  22 van 22; korte belastingtest geslaagd (-1% doorvoer); in de VM 49 van 49
  scenario's (waaronder maildirlock 38 van 38 en zstd 1.5.1 7 van 7), 115
  van 115 herstelcontroles en de integratie met Exim, Roundcube, PHP en
  MariaDB.
- De job *Installatie-artifact samenstellen* maakte het bestand met SHA-256
  `75b3d7f76a523da1ca4cf91a511fad88af851a086534b222d159cc2eaf1ab748`. Alle
  drie VM-jobs noemen precies die SHA-256. De opleverjob noemt dezelfde
  SHA-256 in `SHA256SUMS`.
- [Attestatie 81034957](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/attestations/81034957)
  (Sigstore, Rekor-logindex 4400005813) dekt dit bestand en de vijf andere
  opleverbestanden. Ze noemt als bron `.github/workflows/build-test.yml` op
  `refs/heads/main`, commit `dcf9abf8addff9ba9e648d4c4eb68782f91cbdfe`,
  run 49299938489.
- SBOM: 23 componenten, 139 patches voor Dovecot en 27 voor Pigeonhole.
- Ten opzichte van het vorige eindartifact (run 48976039827, SHA-256
  `d8e8330d02d393405fc1bee1182c5022acabf41749347486ec66cf5e84555e7d`) zijn
  alleen de deploy-scripts, de tests en de documentatie gewijzigd (PR 5:
  dsync-koppeling en maildirlock in de preflight); de Debian-patches en de
  bouwinvoer zijn gelijk.
- De oplevering is bij GitHub te downloaden tot 14 maart 2027.

**Herkomst.** De bronarchieven zijn de door Dovecot ondertekende releases
(SHA-256 vastgezet in `sources/sha256sums.lock`); de 168 Debian-patches zijn
byte-identiek aan het geverifieerde Debian-bronpakket; de DirectAdmin-bestanden
komen uit het officiële pakket met vastgezette SHA-256. Details:
[herkomst-en-verificatie.md](herkomst-en-verificatie.md) en
[supply-chain.md](supply-chain.md).

**SBOM en provenance.** De oplevering bevat een CycloneDX-SBOM
(`sbom.cdx.json`: de upstream-bron, elke toegepaste patch (139 voor Dovecot,
27 voor Pigeonhole), de status per CVE en de runtime-afhankelijkheden), een
onondertekende SLSA-provenance (`provenance.intoto.json`) en
`SHA256SUMS` over alle bestanden. De ondertekende provenance is de
attestatie.

**Licenties.**

- Eigen scripts: MIT, copyright rvdbee (`LICENSE`).
- Dovecot: LGPL-2.1 en MIT; Pigeonhole: LGPL-2.1. Beide vragen bij
  verspreiding van de gecompileerde code de licentietekst en de bijbehorende
  broncode. De oplevering bevat de gepatchte bron (`custombuild-*.tar.gz`, met
  de licentiebestanden van Dovecot en Pigeonhole) naast het artifact; de
  patches en bouwscripts staan in deze repository.
- Twee punten om te weten: (a) het installatie-artifact zelf bevat de
  licentieteksten nog niet, alleen de oplevering ernaast; (b) de patch
  `dovecot-log-pid.patch` van DirectAdmin zit in de build, maar niet in de
  repository en niet in de meegeleverde bron, omdat de licentie van
  DirectAdmin verspreiding van zijn bestanden niet toestaat. De patch is
  openbaar beschikbaar in het officiële DirectAdmin-pakket; de SHA-256 staat
  in `patches/SHA256SUMS`. Voor eigen gebruik op DA01 maakt dit niets uit.
  De artifacts van deze openbare repository zijn wel voor anderen te
  downloaden; wie het artifact aan derden geeft, moet (a) en (b) oplossen.
  Een aanpassing die de licentieteksten in het artifact opneemt, ligt klaar
  voor een volgende revisie.
- Geen Debian-binaries: alleen broncodepatches, gecompileerd op AlmaLinux 8.

## 11. Wat is getest en wat niet

| Onderdeel | Status |
|---|---|
| Gepatchte Dovecot en Pigeonhole: functies, CVE-aanvalspaden, upstream-tests | Getest op het eindartifact (container) |
| Installatie, dry-run, preflight, rollback, foutscenario's, stroomuitval | Getest op het eindartifact (VM met systemd en SELinux permissive) |
| Integratie met Exim 4.100.3, Roundcube 1.7.7, PHP, MariaDB, DirectAdmin-configuratie | Getest op het eindartifact (VM), met de afwijkingen uit §4 |
| Herstel 3b (met de hand compileren) | Getest (VM) |
| Bewaking: overschreven build, gewijzigde bestanden, nieuwe versie | Getest; het overschrijven door CustomBuild is nagebootst |
| Langdurige stabiliteit | 3 uur getest op een eerdere build uit dezelfde bron (§6.2); dagen of weken niet |
| MariaDB 10.6 Enterprise | Niet getest; wel 10.6 Community (§2) |
| PHP 8.4 en de CustomBuild-webserver | Niet getest; wel PHP 8.2 met Apache |
| DirectAdmin zelf, CustomBuild (`da build ...`), herstel 3a | Niet getest: gelicenseerde software, niet uitgevoerd en niet ingezien |
| Hoe CustomBuild de geïnstalleerde versie bepaalt (belangrijk voor §16) | Niet getest |
| De echte configuratie, plugins en gegevens van DA01 | Niet getest; de preflight en dry-run op DA01 controleren dit |
| CSF/lfd, ClamAV, SpamAssassin/rspamd, DKIM, SPF, DNS | Niet getest |
| LDAP, SQL en Lua als Dovecot-backend | Niet getest; niet in de DirectAdmin-configuratie. De preflight toont welke backends DA01 gebruikt |
| FTS (Xapian/flatcurve) | Niet gebouwd en niet getest (§8) |
| SELinux enforcing | Niet getest (DirectAdmin vereist meestal SELinux uit) |
| Echt klantverkeer, grote echte mailboxen | Niet getest |
| Herstel 4 (VM-restore bij de provider) | Niet getest |

## 12. Resterende onzekerheden en risico's

| Onzekerheid | Gevolg | Beperking |
|---|---|---|
| DA01 wijkt af van de DirectAdmin-standaard (eigen instellingen, plugins, paden) | Nieuwe build start niet of gedraagt zich anders | Preflight en dry-run op DA01 (de nieuwe build tegen de echte configuratie, `ldd` op alle onderdelen); automatische rollback |
| Een module of programma van buiten het artifact | Geheugenfouten door de andere struct-indeling | FAIL in preflight en installatie, ook vlak voor de omschakeling (§7) |
| Een achtergebleven `/usr/bin/dsync` of het maildirlock van DirectAdmin | FAIL in de preflight van het vorige artifact (run 48976039827) | Opgelost in de preflight, zie §7 |
| CustomBuild bouwt Dovecot opnieuw (handmatig of automatisch) | De ongepatchte versie staat er weer, kwetsbaar maar werkend | Maatregelen in §16; de bewaking meldt het; opnieuw installeren is getest |
| Hoe CustomBuild de versie bepaalt | Een vastzetting werkt mogelijk anders dan verwacht | De versie heeft hetzelfde nummer (`2.4.1-4`), alleen de revisie tussen haakjes verschilt ([versie-aanduiding.md](versie-aanduiding.md)); dagelijkse bewaking |
| Gedrag onder echt verkeer en over langere tijd | Trager of meer geheugen | 3 uur zonder verschil met de referentie; bewaking na de installatie (§16) |
| Exim verliest zelden een bevestigd bericht bij een eigen herstart | Eén bericht weg, los van Dovecot | Exim niet op drukke momenten herstarten; de scripts herstarten Exim nooit |
| Een LMTP-aflevering tijdens een reload van Dovecot | Mogelijk een dubbel bericht, geen verlies | Bestaand gedrag, ook in de huidige build |
| Herstel 3a en 4 zijn niet getest | Herstel kan langer duren | Eerst 1, 2 en 3b; archieven vooraf veiligstellen; 3b kan vooraf worden gecompileerd |
| Nieuwe kwetsbaarheden na 12 december 2026 | Niet gedekt | Workflow *Security-watch*; nieuwe revisie via dezelfde weg |

## 13. GO / NO-GO-criteria

**GO alleen als alle punten kloppen:**

1. De eigenaar heeft schriftelijk toestemming gegeven voor deze build en dit
   onderhoudsvenster.
2. Het eindartifact is op een werkstation gecontroleerd: SHA-256 en
   `gh attestation verify` geslaagd, en dezelfde SHA-256 op DA01
   (installatiehandleiding stap 1).
3. Preflight op DA01: 0 FAIL. Elke WARNING is beoordeeld en geaccepteerd. De
   te verwachten WARNING's staan in de installatiehandleiding, stap 6.
4. Geen FTS in gebruik (stap 3) en geen module of programma van buiten het
   artifact (§7).
5. Dry-run op DA01 geslaagd: de nieuwe build accepteert de echte
   configuratie en `ldd` vindt alle afhankelijkheden.
6. Er is een recente, gecontroleerde back-up van de maildata, los van deze
   scripts, en zo mogelijk een snapshot bij de provider (herstel 4).
7. De originele bronarchieven zijn gecontroleerd en veiliggesteld in
   `/root/da8-herstel` (herstel 3).
8. Er is een testmailbox (geen klantaccount) voor `--test-account`.
9. Er is een onderhoudsvenster en toegang tot de console van de server
   (KVM/IPMI of provider) voor het geval SSH niet bereikbaar is.
10. Het is besloten hoe CustomBuild-updates van Dovecot worden voorkomen
    (§16) en de bewaking wordt ingesteld.

**NO-GO bij één van deze punten:**

- een FAIL in de preflight of een mislukte dry-run;
- een WARNING die niet verklaard kan worden;
- een rode job of een ontbrekende attestatie in de run van het eindartifact,
  of een SHA-256 die afwijkt;
- FTS in gebruik, of een module of programma van buiten het artifact (behalve de twee gevallen in §7);
- DirectAdmin biedt inmiddels een officiële, beveiligde Dovecot die op
  AlmaLinux 8 bouwt; die heeft dan de voorkeur;
- er is een nieuwe kwetsbaarheid die deze build niet dekt;
- geen back-up of geen consoletoegang.

## 14. Resterende handmatige controles

Alleen op of met DA01, alleen door of met toestemming van de eigenaar.
Stap voor stap, met elke opdracht los op één regel:
[installatiehandleiding.md](installatiehandleiding.md).

- [ ] Eindartifact controleren op een werkstation en op DA01.
- [ ] Preflight op DA01 draaien en het rapport beoordelen (alleen lezen).
- [ ] Bevestigen dat FTS niet gebruikt wordt.
- [ ] Een geanonimiseerd preflight-rapport maken als het gedeeld moet worden.
- [ ] Dry-run op DA01.
- [ ] `doveconf -n` van DA01 vergelijken met de geteste configuratie.
- [ ] Bronarchieven controleren en veiligstellen (herstel 3).
- [ ] Een testmailbox aanmaken via DirectAdmin.
- [ ] Back-up, snapshot en consoletoegang bevestigen; onderhoudsvenster
      plannen.
- [ ] Beslissen over het voorkomen van CustomBuild-updates van Dovecot (§16).

## 15. Controles tijdens en na de installatie

1. Installatie met `--test-account` en de standaard observatietijd van
   30 seconden. Mail in een tweede sessie meelezen met `journalctl -fu dovecot`
   en `tail -f /var/log/exim/mainlog`.
2. Na de installatie:
   - inloggen via Roundcube met de testmailbox;
   - via Roundcube een bericht versturen naar een andere mailbox op de
     server (gebruikt de DNS van het domein, zie §4);
   - een bericht ontvangen van buiten;
   - een Sieve-filter aanmaken en testen;
   - controleren of de Exim-wachtrij leeg raakt (`exim -bpc`).
3. Bij twijfel: herstel 2,
   `/var/lib/da8-security/deploy/rollback-da8-security.sh --apply`.

## 16. Bewaking en CustomBuild-updates na de installatie

**Bewaking.** Dagelijks `monitor-da8-security.sh --quiet --syslog` via cron
(installatiehandleiding, stap 9). Die meldt een overschreven build
(exitcode 4, ook in syslog), gewijzigde bestanden, een nieuwe officiële
Dovecot-versie, een vastzetting in `custom_versions.txt` en een lopende
CustomBuild-build. De eerste 48 uur verder: de logs op `Panic`, `Fatal`,
`killed with signal` en `Out of memory`; geheugen en processen van Dovecot
naast die van vóór de installatie; de Exim-wachtrij; klachten over zoeken,
Sieve-filters of quota, de onderdelen die de patches het meest raken.

**Voorkomen dat CustomBuild de build overschrijft, zonder andere updates te
blokkeren.** CustomBuild kan Dovecot op drie manieren opnieuw bouwen: met
een automatische update (`updates=yes` in `options.conf`, via de cron van
CustomBuild), met `da build dovecot` en met `da build all`. Aanbevolen:

1. Zet Dovecot vast op de huidige versie met de regel `dovecot:2.4.1-4:` in
   `custom_versions.txt` (andere regels blijven staan). Dat is het
   gedocumenteerde middel van DirectAdmin om één onderdeel op een versie te
   houden. Automatische updates blijven aan voor al het andere: Exim, PHP,
   Roundcube, de webserver en DirectAdmin zelf.
2. Draai op DA01 geen `da build dovecot` en geen `da build all` zolang deze
   build staat. Met de vastzetting bouwen die de ongepatchte 2.4.1-4 uit de
   cache; zonder vastzetting proberen ze 2.4.5, die op AlmaLinux 8 niet bouwt.
3. Zet `updates`, `cron` en `dovecot` in `options.conf` niet uit:
   `updates=no` en `cron=no` blokkeren alle updates, en `dovecot=no` laat
   CustomBuild Dovecot niet meer beheren, met onbekende gevolgen voor de
   configuratie van Exim en Dovecot.
4. Laat de dagelijkse bewaking draaien. Meldt die een overschreven build
   (exitcode 4), installeer het artifact dan opnieuw in een
   onderhoudsvenster; dat is in de VM getest vanuit een overschreven
   toestand.

De preflight en de bewaking melden de vastzetting als WARNING. Met deze
aanpak is die WARNING verwacht en geaccepteerd. Wat niet te testen is: hoe
CustomBuild de geïnstalleerde versie bepaalt. Leest het alleen het
versienummer, dan ziet het `2.4.1-4` en laat het Dovecot met rust (daarom
heeft deze build hetzelfde nummer, [versie-aanduiding.md](versie-aanduiding.md)).
Vergelijkt het de volledige versietekst, dan kan een automatische update de
ongepatchte 2.4.1-4 terugzetten; de bewaking meldt dat dan binnen een dag.
Uitwerking en de weg terug naar een officiële versie:
[directadmin-integratie.md](directadmin-integratie.md).

Nieuwe Debian-beveiligingsupdates voor Dovecot meldt de workflow
*Security-watch*. Een nieuwe revisie volgt dezelfde weg: pull request,
review, groene CI en toestemming.
