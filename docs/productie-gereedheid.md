# Productiegereedheid: Dovecot 2.4.1-4 `da8-security.1` voor DA01

Stand: 11 december 2026. Build `2.4.1-4 (7d8c0e5759+da8-security.1)` met
Pigeonhole `2.4.1-4 (0a86619f+da8-security.1)`, Debian-patchset
`1:2.4.1+dfsg1-6+deb13u7` (DSA-6526-1) plus upstream-fix `58b051c84`.

> **Oordeel: kandidaat, niet productiegereed verklaard.** Er is geen
> DirectAdmin-testserver. Alles hieronder is getest in tijdelijke
> GitHub-runners en VM's met synthetische gegevens. Dat bewijs is breed maar
> niet volledig: DirectAdmin zelf (gelicenseerd), CustomBuild, de echte
> configuratie van DA01 en echt verkeer zijn niet getest. De installatie op
> DA01 mag alleen na de controles in [§11](#11-go--no-go-criteria) en met
> expliciete toestemming van de eigenaar. Die beslissing ligt bij de
> eigenaar; niets in deze repository installeert automatisch.

## 1. Samenvatting van het bewijs

| Onderdeel | Uitkomst | Soort bewijs |
|---|---|---|
| Kwetsbaarheden | 41 CVE's gerepareerd (byte-identieke Debian-patches, fuzz 0); 8 aanvalspaden getest: gepatcht niet kwetsbaar, referentie in 7 van 8 wel (de achtste bestaat pas vanaf 2.4.3) | echt, container |
| Upstream-tests | `make check` 57.987 tests 0 fouten; Pigeonhole 132 geslaagd, 1 bekende upstream-fout | echt, container |
| Functioneel | 22/22 tests (IMAP, POP3, LMTP, ManageSieve, Sieve, TLS, quota, zstd, PAM, passwd-file) | echt, container én VM met systemd |
| Installatie, rollback, foutscenario's | 23 scenario's met de echte scripts, zie §5 | echt (15) en gesimuleerd (8), VM |
| Integratie Exim, Roundcube, PHP, MariaDB | 9 van 9 mailstromen geslaagd vóór en na installatie, rollback en herinstallatie; installatie onder belasting zonder verloren berichten, zie §4 | echte onderdelen, DirectAdmin-configuratie, VM |
| Belasting en stabiliteit | gepatcht tegen referentie, zie §6 | echt, containers |
| ABI | geen verwijderde symbolen; wél andere struct-indeling, zie §7 | abidiff + gemengde test |
| Herkomst | patches, bronnen en DirectAdmin-bestanden op SHA-256 en handtekening; SBOM, provenance, attestatie | CI |

De runnummers staan per onderdeel hieronder en in de PR-beschrijving; de
details in de rapporten van het artifact (`reports/`).

## 2. Geteste versies

| Onderdeel | Getest | DA01 / DirectAdmin 1.717 |
|---|---|---|
| Besturingssysteem | AlmaLinux 8.10 (container `almalinux:8` op digest; VM `AlmaLinux-8-GenericCloud-8.10-20261123`, ondertekend), systemd 239 | AlmaLinux 8 |
| Dovecot / Pigeonhole | 2.4.1-4 gepatcht; referentie 2.4.1-4 met alleen de DirectAdmin-patch | 2.4.1-4 (`7d8c0e5759`) |
| Exim | 4.100.3, ondertekende bron, gebouwd met de Makefile van DirectAdmin | 4.100.3 |
| Roundcube | 1.7.7, ondertekende release, DirectAdmin-`config.inc.php` | 1.7.7 |
| PHP | 8.2 (AppStream) | 8.4 (CustomBuild) |
| Database | MariaDB 10.11 (AppStream-module) | MariaDB 10.11 (CustomBuild) |
| Webserver | Apache httpd 2.4 met php-fpm (AppStream) | CustomBuild-webserver |
| OpenSSL | 1.1.1k (AlmaLinux 8) | idem, tenzij CustomBuild een eigen OpenSSL bouwt |
| DirectAdmin-configuratie | bestanden uit het officiële pakket 1.717 (vastgezette SHA-256), niet in de repo | 1.717 |

## 3. Opgeloste en resterende kwetsbaarheden

- Opgelost: zie [cve-matrix.md](cve-matrix.md). 41 CVE's; 5 zijn niet van
  toepassing op 2.4.1-4.
- Resterend: zie [resterende-risicos.md](resterende-risicos.md), onder meer
  upstream-robuustheidsfixes zonder CVE na 2.4.1 (laag tot middel), de
  afhankelijkheid van Debian voor nieuwe fixes, en alles wat na deze datum
  bekend wordt.
- De gedragstest voor CVE-2025-59028 was tijdsafhankelijk en toonde het lek
  in de referentiebuild maar in 3 van 7 runs aan; de gepatchte build was
  steeds veilig. De test stuurt de tweede aanmelding nu mee in dezelfde
  schrijfactie als de ongeldige invoer, waardoor de uitkomst volgens de
  broncode vastligt. Die invoer bestaat nu alleen uit base64-tekens, zodat
  ze voorbij de controle uit de patch voor CVE-2026-33603 in het
  login-proces komt en de reparatie in het auth-proces echt wordt getest
  (uitleg in `tests/functional/cve_tests.py`).
- Na een rollback zijn alle kwetsbaarheden terug. Laat de bestaande
  maatregelen op DA01 daarom staan (`restart_request_count = 1`,
  `client_limit = 1`, ManageSieve afgeschermd door CSF).

## 4. Integratie met Exim, Roundcube, PHP en MariaDB (VM)

In een KVM-VM met AlmaLinux 8.10, systemd en SELinux permissive:

- Dovecot (eerst de referentiebuild) met de DirectAdmin-configuratie;
- Exim 4.100.3 uit de ondertekende bron, gebouwd met de DirectAdmin-Makefile,
  met `exim.conf`, `exim.pl`, filters en strings uit het DirectAdmin-pakket en
  de DirectAdmin-systemd-unit;
- Roundcube 1.7.7 met PHP, MariaDB en Apache.

Werkelijk getest, telkens vóór de installatie, na de installatie, na de
rollback en na herinstallatie:

| Stroom | Wat |
|---|---|
| Ontvangst | SMTP naar Exim (poort 25) → LMTP → Maildir, met zstd-compressie op schijf |
| Lezen | IMAP en POP3 met TLS |
| Roundcube | login, verzenden via Exim (587), Sieve-filter aanmaken en activeren via de managesieve-plugin; het filter werkt bij aflevering |
| Doorsturen | DirectAdmin-forwarder (`/etc/virtual/<domein>/aliases`) en Sieve `redirect` |
| Quota | aflevering boven de quota wordt door Dovecot geweigerd en door Exim correct afgehandeld |
| Herstart | `systemctl restart dovecot` en `exim`; diensten komen terug |
| Wachtrij | Dovecot gestopt → Exim houdt de mail vast (tijdelijke fout) → na de start wordt de wachtrij afgeleverd |

Tijdens de installatie loopt een meting: elke 0,25 s een IMAP-login en elke
seconde een SMTP-bericht. Gemeten worden de onderbreking van de mailtoegang,
dat alle geaccepteerde berichten aankomen en dat een open Roundcube-sessie
blijft werken.

Uitkomst ([run 48823041608](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48823041608)):
**geslaagd**. Alle 9 mailstromen slaagden in alle vier fases: met de
referentiebuild, na de installatie, na de rollback en na herinstallatie.

| Meting | Installatie | Rollback | Herinstallatie |
|---|---|---|---|
| Exitcode van het script | 0 | 0 | 0 |
| Duur van het script | 53,9 s | 16,3 s | 52,9 s |
| Langste onderbreking van IMAP-logins | 1,3 s | 1,8 s | 1,3 s |
| SMTP-berichten geaccepteerd tijdens de wissel | 53 | 16 | 52 |
| Daarvan niet afgeleverd | 0 | 0 | 0 |
| Open Roundcube-sessie bleef werken | ja | ja | ja |

Verder: de preflight herkent Exim 4.100.3, de LMTP-koppeling en Roundcube
1.7.7 met zijn plugins; 84 beschermde paden (configuratie, certificaten,
Exim- en Roundcube-configuratie, een klantmailbox) zijn na afloop bit voor
bit gelijk; er staan geen panics, fatale fouten of crashes in de journal; de
bewaking na de installatie meldt alleen de vastzetting in
`custom_versions.txt` (WARNING, zie §14).

**Bevinding over de DirectAdmin-configuratie (los van Dovecot).** Bij mail
van een ingelogde afzender, zoals verzenden via Roundcube, zoekt Exim eerst
de MX van het ontvangende domein op (router `lookuphost`), ook als dat
domein op de server zelf staat. Zonder werkende DNS voor zo'n domein weigert
Exim de ontvanger met `550 No such recipient here`. In de VM is daarom een
lokale DNS ingericht met per testdomein een MX naar de VM zelf, zoals een
echte server die in DNS heeft. Op DA01 hoort de DNS van de eigen domeinen al
te werken; de controle na de installatie in §12 dekt dit.

Afwijkingen van een echte DirectAdmin-server worden per run vastgelegd in
`afwijkingen.txt`, onder meer:

- PHP 8.2 in plaats van 8.4;
- Apache uit AppStream in plaats van de CustomBuild-webserver;
- Exim zonder SPF (libspf2 zit niet in de officiële AlmaLinux 8-repo's) en
  met `-fPIE` (de Perl-linkopties van AlmaLinux 8 maken een PIE);
- de DirectAdmin-Exim-patch voor 4.99 past niet op 4.100.3;
- een door de test aangemaakt `exim.variables.conf` (poorten,
  berichtgrootte, TLS-paden en de benoemde lijsten die `exim.conf` gebruikt
  maar CustomBuild aanmaakt, zoals `relay_hosts`: in de test alleen
  localhost);
- wat DirectAdmin zelf aanlegt: systeemaccounts waar `exim.conf` naar
  verwijst (zoals `majordomo`), lege bestanden en mappen onder
  `/etc/virtual/` waar `exim.conf` en `exim.pl` naar verwijzen (ook per
  domein) en de koppeling `/usr/sbin/exim`;
- een lokale DNS-server (dnsmasq) met per testdomein een MX naar de VM
  zelf; Roundcube houdt daardoor de DNS-controle van e-mailadressen
  (`email_dns_check`) aan, zoals in de DirectAdmin-configuratie;
- Roundcube via `public_html/` als webroot (Apache-alias `/roundcube`).

## 5. Installatie en rollback: wat in de VM is aangetoond

Met de echte scripts uit het artifact (`deploy/`), op een server die als
DirectAdmin-server is ingericht met de referentiebuild:

| Scenario | Soort | Verwachting |
|---|---|---|
| Preflight | echt | alleen lezen, volledig, geanonimiseerd; exitcode 0/1 |
| FTS actief, artifact zonder flatcurve | echt | preflight FAIL, installatie geweigerd |
| Dry-run | echt | validatie in privé mount-namespace; niets gewijzigd |
| Verkeerde SHA-256, beschadigd archief, `../` in archief | echt | geweigerd, niets gewijzigd |
| Ontbrekende bibliotheek die de oude installatie zou maskeren | echt | geweigerd door `ldd` in de namespace |
| Configuratiefout op de server | echt | geweigerd |
| Te weinig ruimte om uit te pakken / voor de back-up | echt | geweigerd vóór enige wijziging |
| CustomBuild-build bezig | gesimuleerd | geweigerd |
| Nieuwe build start niet / LMTP faalt / authenticatie faalt | gesimuleerd (testhaak) | automatische rollback, exitcode 3 |
| Fout tijdens vervangen (onveranderbaar bestand) | echt | automatische rollback |
| Installatie gedood tijdens het vervangen (`kill -9`) | gesimuleerd | preflight en installatie blokkeren; rollback met het bewaarde script herstelt |
| Installatie | echt | back-up, onderbreking < 30 s, SELinux-labels, 22/22 functionele tests onder systemd |
| Tweede installatie, tweede rollback | echt | doet niets |
| Bewaking | gesimuleerd | nieuwe officiële versie en gewijzigd bestand gemeld |
| Rollback | echt | alle Dovecot-bestanden bit voor bit terug (inhoud, rechten, eigenaar, labels); mailbox ongewijzigd |
| CustomBuild overschrijft de build | gesimuleerd | bewaking meldt het (exitcode 4, syslog) |
| Rollback mislukt (poort bezet) | gesimuleerd | exitcode 4 met instructies; na het verhelpen slaagt een nieuwe rollback |

Configuratie, certificaten, `/etc/virtual`, de DirectAdmin-unit en een
bestaande mailbox worden in elk scenario op inhoud, rechten en tijdstempels
gecontroleerd.

Uitkomst ([run 48823041608](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48823041608)):
**23 van 23 scenario's geslaagd** (15 echt, 8 gesimuleerd). De mailtoegang
was bij de installatie 1,0 s onderbroken (eerdere runs: 0,7 en 1,5 s). Na
de installatie slaagde de volledige functionele suite onder systemd
(22/22), net als bij de referentiebuild vooraf.

Aandachtspunt: Dovecot 2.4 maakt bij elk inlezen van de configuratie
(ook `doveconf -n`) een anoniem tijdelijk bestand in `/tmp` en verwijdert dat
meteen. De preflight schrijft zelf niets, maar de tijdstempel van `/tmp`
verandert.

## 6. Belasting en stabiliteit

Gepatcht tegen referentie, op dezelfde runner, in afwisselende rondes
(`tests/load/`):

- gelijktijdig IMAP (12 clients), POP3 (4), herhaald in- en uitloggen via
  IMAPS en STARTTLS (4), LMTP-aflevering (6, tot 5 MB) en ManageSieve (1);
- een grote mailbox (10.000 berichten, draden van 5) met `THREAD`, `SORT` en
  `SEARCH`, zstd-compressie en Sieve-regels bij elke aflevering;
- een duurtest van 6.000 sessies voor geheugengroei van lang-levende
  processen;
- 20 reloads en 10 herstarts onder belasting;
- valgrind memcheck voor imap, pop3, lmtp, managesieve en doveadm.

Beoordeling: zie `tests/load/compare.py`. FAIL bij een crash, meer fouten,
mislukte herstarts, meer valgrind-fouten of geheugengroei boven 2 MB per
1.000 sessies. WARNING bij verschillen in doorvoer, CPU, latentie of geheugen
boven de marges. Gedeelde runners geven meetruis; een WARNING is een reden om
te herhalen, geen bewijs van een regressie.

Uitkomst ([run 48792494665](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48792494665),
twee rondes per build, afwisselend): **geslaagd**.

| Meting | Referentie | Gepatcht |
|---|---|---|
| Bewerkingen per seconde | 1.207,0 | 1.194,0 (−1%) |
| CPU-tijd per bewerking | 2,636 ms | 2,670 ms (+1%) |
| Piekgeheugen van alle Dovecot-processen samen | 1.127 MB (max. 125 processen) | 1.186 MB (max. 131 processen) |
| Geheugengroei van lang-levende processen per 1.000 sessies | auth 21 KB, stats 18 KB, anvil 9 KB, master 2 KB | auth 21 KB, stats 16 KB, anvil 10 KB, master 1 KB |
| Fouten bij clients | 0 | 0 |
| Crashes, `Panic`, `Fatal` | 0 | 0 |
| Mislukte reloads/herstarts (30) | 0 | 0 |
| valgrind: fouten en *definitely lost* | alleen pop3: 1 fout, 1.024 bytes | gelijk |

Geen bewerking was meer dan 50% trager (p95). Het piekgeheugen lag 5%
hoger, bij 5% meer processen op het meetmoment; dat valt binnen de marge van
de test.

Stoppen: na `doveadm stop` is de master binnen ruim 6 s weg. Kindprocessen
met actieve clients (imap, imap-login, en de log-, anvil- en stats-processen
die op hen wachten) mogen volgens het ontwerp van Dovecot daarna nog tot
30 s afronden; dat deden ze in beide builds. Met SIGTERM aan alle processen,
wat `systemctl stop` met de DirectAdmin-unit doet (`KillMode=control-group`),
was alles binnen 6 s gestopt. Een herstart werkte in alle gevallen direct.

Eerdere runs telden bij geheugen en herstarts alleen de processen van root
(master, log, config); de processen van andere gebruikers waren zonder
ptrace-rechten niet te zien. Sinds deze run worden alle Dovecot-processen
gemeten.

Grenzen: dit zijn synthetische patronen van enkele minuten. Echte
klantpatronen, uren- of dagenlange werking en het geheugengebruik op DA01
zijn niet gemeten.

## 7. ABI en plugins

`tests/abi/` vergelijkt elke bibliotheek en plugin met `abidiff` (met
DWARF-typeinformatie) en draait de functionele tests met de gepatchte
bibliotheken plus alle 39 plugins uit de referentiebuild.

- 50 bibliotheken en plugins vergeleken ([run 48823041608](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48823041608)):
  31 identiek, 19 gewijzigd, 0 incompatibel volgens `abidiff`. Geen geëxporteerde functies of variabelen
  verdwenen. De ABI-versie die Dovecot bij het laden controleert, blijft
  `2.4.ABIv1`.
- **Wel een andere struct-indeling** bij 22 typen. De Debian-patches voegen
  velden toe aan structuren die plugins gebruiken, zonder de ABI-versie te
  verhogen.
  Voorbeeld: `struct message_address_list` krijgt een veld `count`
  (CVE-2026-27852). Daarnaast wijzigen structuren in `libdovecot`,
  `-storage`, `-login`, `-lda`, `-dsync`, `-sql` en `-sieve`. Debian herbouwt
  alle plugins tegelijk en heeft daar geen last van.
- Alle plugins in het artifact zijn tegen de nieuwe indeling gebouwd en
  worden samen vervangen.
- Een plugin van buiten het artifact die tegen de oude headers is gebouwd,
  laadt zonder melding maar kan geheugen verkeerd lezen. Daarom:
  - blokkeert de preflight een actieve plugin die niet in het artifact zit;
  - blokkeert de preflight een plugin in `doveadm/` die niet in het artifact
    zit (doveadm laadt die automatisch);
  - meldt de preflight andere achterblijvende modules als WARNING.
- De gemengde test (oude plugins op nieuwe bibliotheken) slaagt 22/22. Dat
  is een geruststelling voor het moment tussen vervangen en herstarten, geen
  bewijs dat oude plugins veilig zijn.

## 8. FTS (Xapian/flatcurve)

- Het artifact bevat geen FTS-plugin. Gebruikt DA01 FTS (CustomBuild-optie
  `dovecot_fts=yes`, `conf.d/90-fts-xapian.conf` of een actieve
  `fts`-plugin)? Dan geeft de preflight FAIL en weigert de installatie. In
  de VM is dat getest.
- Toevoegen zonder systeembibliotheken te vervangen kan. Dovecot 2.4.1 bouwt
  flatcurve mee als `xapian-core >= 1.4` via pkg-config gevonden wordt
  (`m4/want_flatcurve.m4`). `XAPIAN_CFLAGS`/`XAPIAN_LIBS` mogen
  overschreven worden. Twee varianten:
  1. Xapian statisch in `lib21_fts_flatcurve_plugin.so` linken. Dat geeft
     geen nieuwe bibliotheek en geen nieuw pakket. De plugin hangt dan alleen
     af van `libstdc++`, `zlib` en `libuuid` van AlmaLinux 8.
  2. `libxapian` in de privémap `/usr/lib64/dovecot` met RPATH, zoals de
     andere Dovecot-bibliotheken.

  Xapian staat niet in de officiële AlmaLinux 8-repo's (wel in EPEL). Een
  EPEL-pakket op productie vraagt aparte toestemming.
- Aandachtspunten:
  - Xapian valt onder GPL-2.0-or-later; een build met Xapian moet
    daaraan voldoen. De bron is openbaar en de patches staan in deze repo.
  - DirectAdmin 1.717 noemt Xapian 2.x. Bestaande flatcurve-indexen op DA01
    moeten leesbaar zijn voor de gekozen Xapian-versie, of opnieuw worden
    opgebouwd (`doveadm fts rescan`, daarna automatisch indexeren).
  - De ABI-bevinding uit §7 geldt ook hier: een flatcurve-plugin van
    CustomBuild (tegen de oude headers gebouwd) mag niet blijven staan.
- Status: **onderzocht, niet gebouwd of getest.** Als DA01 FTS gebruikt, is
  een build met flatcurve plus een FTS-test in CI de volgende stap. Dat
  wordt een nieuwe revisie (`da8-security.2`) en die vraagt opnieuw
  goedkeuring.

## 9. Niet getest of alleen nagebootst

- DirectAdmin zelf: de gelicenseerde `directadmin`-binary, het panel en
  CustomBuild (`da build ...`) zijn niet uitgevoerd; licentiecontroles zijn
  niet omzeild. Getest is met de officiële configuratiebestanden; het
  overschrijven door CustomBuild is nagebootst.
- De echte configuratie en gegevens van DA01, de CSF-firewall,
  brute-force-detectie (`lfd`), ClamAV, SpamAssassin/rspamd, DKIM-ondertekening,
  SPF en DNS.
- PHP 8.4 en de CustomBuild-webserver (wel PHP 8.2 met Apache).
- LDAP, SQL en Lua (niet in gebruik op DA01); FTS (niet gebouwd).
- SELinux enforcing (DirectAdmin vereist meestal SELinux uit; getest met
  permissive, labels actief).
- Echt klantverkeer, uren- of dagenlange werking, grote echte mailboxen.
- Upgradepad naar een officiële DirectAdmin-Dovecot (2.4.5) na deze build.

## 10. Risico's van het ontbreken van een testserver

| Risico | Gevolg | Beperking |
|---|---|---|
| DA01 wijkt af van de DirectAdmin-standaard (eigen instellingen, plugins, paden) | nieuwe build start niet of gedraagt zich anders | preflight + dry-run op DA01 (`doveconf -n` en `ldd` met de nieuwe build tegen de echte configuratie); automatische rollback |
| Plugin van buiten het artifact | geheugenfouten (struct-indeling) | preflight blokkeert actieve en doveadm-plugins |
| Onverwachte interactie met CustomBuild, DirectAdmin-taken of cron | build overschreven of half bijgewerkt | preflight blokkeert tijdens een build; dagelijkse bewaking |
| Gedrag onder echte belasting | trager of meer geheugen | belastingtest als indicatie; bewaking na installatie |
| Onderbreking langer dan verwacht | mailtoegang kort weg | Exim houdt mail vast; in de VM gemeten onderbreking; onderhoudsvenster |
| Rollback onder productieomstandigheden | herstel duurt langer | rollback in de VM getest inclusief mislukte rollback; handmatige procedure in `docs/rollback.md` |

## 11. GO / NO-GO-criteria

**GO alleen als alle punten kloppen:**

1. De eigenaar heeft schriftelijk toestemming gegeven voor deze build en dit
   onderhoudsvenster.
2. De laatste run van *Build en test* op `main` is volledig groen,
   inclusief attestatie. Het artifact is op een werkstation gecontroleerd
   met `gh attestation verify` (zie `deploy/LEESMIJ.md`).
3. Preflight op DA01: 0 FAIL. Elke WARNING is beoordeeld en geaccepteerd.
4. Dry-run op DA01 geslaagd. De nieuwe build accepteert de echte
   configuratie (`doveconf -n`) en `ldd` vindt alle afhankelijkheden.
5. Geen FTS in gebruik. Er zijn geen plugins of modules die niet in het
   artifact zitten, of ze zijn beoordeeld.
6. Er is een recente, gecontroleerde back-up van de maildata, los van deze
   scripts.
7. Er is een testmailbox (geen klantaccount) voor `--test-account`.
8. Er is een onderhoudsvenster en er is toegang tot de console van de
   server (KVM/IPMI of provider) voor het geval SSH niet bereikbaar is.
9. Het is besloten hoe CustomBuild-updates van Dovecot daarna worden
   behandeld (zie `docs/directadmin-integratie.md`). De bewaking wordt
   ingesteld.

**NO-GO bij één van deze punten:**

- een FAIL in de preflight of een mislukte dry-run;
- een WARNING die niet verklaard kan worden;
- een rode CI-job of een ontbrekende attestatie;
- DirectAdmin biedt inmiddels een officiële, beveiligde Dovecot die op
  AlmaLinux 8 bouwt. Die heeft dan de voorkeur;
- er is een nieuwe kwetsbaarheid die deze build niet dekt;
- geen back-up of geen consoletoegang.

## 12. Aanbevolen controles vóór en tijdens de installatie

1. Preflight met `--report` en `--json` (alleen lezen); rapport samen met de
   eigenaar doornemen.
2. `doveconf -n` van DA01 vergelijken met de geteste configuratie:
   `doveconf -n | /usr/libexec/platform-python -I reports/tools/conf_digest.py compare reports/tests/doveconf-n.vingerafdruk.txt -`.
   Het toont alleen namen van instellingen die ontbreken, extra zijn of een
   andere waarde hebben. Elke instelling die niet in de DirectAdmin-standaard
   staat, is ongetest.
3. Dry-run.
4. Installatie met `--test-account` en de standaard observatietijd van
   30 seconden. Mail in een tweede sessie meelezen:
   `journalctl -fu dovecot` en `tail -f /var/log/exim/mainlog`.
5. Na de installatie:
   - inloggen via Roundcube met de testmailbox;
   - via Roundcube een bericht versturen naar een andere mailbox op de
     server (gebruikt de DNS van het domein, zie §4);
   - een bericht ontvangen van buiten;
   - een Sieve-filter aanmaken en testen;
   - controleren of de Exim-wachtrij leeg raakt (`exim -bpc`).
6. Bij twijfel: `/var/lib/da8-security/deploy/rollback-da8-security.sh --apply`.

## 13. Bewaking na de installatie

- Dagelijks `monitor-da8-security.sh --quiet --syslog` via cron (zie
  `deploy/LEESMIJ.md`).
- De eerste 48 uur logs bekijken op `Panic`, `Fatal`,
  `killed with signal` en `Out of memory`:
  `journalctl -u dovecot --since -1h | grep -E 'Panic|Fatal|signal'`.
- Geheugen en processen van Dovecot vergelijken met vóór de installatie,
  bijvoorbeeld `ps -o rss,cmd -C dovecot,imap,auth`.
- De Exim-wachtrij (`exim -bpc`) en uitgestelde LMTP-afleveringen in
  `/var/log/exim/mainlog`.
- Klachten over zoeken, Sieve-filters of quota serieus nemen. Die
  onderdelen raken de patches het meest (THREAD/SEARCH, Sieve, adres- en
  MIME-parsing).
- Nieuwe Debian-beveiligingsupdates voor Dovecot meldt de workflow
  *Security-watch*. Een nieuwe revisie volgt dezelfde weg: pull request,
  review, groene CI en toestemming.

## 14. Resterende handmatige controles

Deze punten kunnen alleen op of met DA01 worden gedaan, en alleen met
toestemming van de eigenaar:

- [ ] Preflight op DA01 draaien en het rapport beoordelen (alleen lezen).
- [ ] Bevestigen dat FTS niet gebruikt wordt (de preflight toont
      `dovecot_fts`).
- [ ] `doveconf -n` van DA01 naast de geteste configuratie leggen.
- [ ] Bevestigen dat er geen eigen of extra Dovecot-plugins zijn.
- [ ] Controleren of `custom_versions.txt` `dovecot` vastzet en bepalen hoe
      `da build dovecot` en automatische CustomBuild-updates worden
      behandeld.
- [ ] Een testmailbox aanmaken via DirectAdmin.
- [ ] Back-up en consoletoegang bevestigen; onderhoudsvenster plannen.
- [ ] Na de installatie: de controles uit §12 punt 5 en de bewaking uit §13.
