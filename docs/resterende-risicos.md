# Resterende beveiligingsrisico's

Stand: 11 december 2026, build `2.4.1-4 (7d8c0e5759+da8-security.1)` met
Debian `1:2.4.1+dfsg1-6+deb13u7` (DSA-6526-1). Bij elke nieuwe revisie bijwerken.

Een geslaagde build en geslaagde tests bewijzen niet dat alle kwetsbaarheden
zijn opgelost. Dit document somt op wat na deze build nog openstaat of niet
is aangetoond.

## 1. Wat de build wél oplost

Alle 41 CVE's die Debian voor Dovecot/Pigeonhole 2.4.1 heeft gerepareerd en
die op 2.4.1-4 van toepassing zijn (zie `docs/cve-matrix.md`). Vijf CVE's zijn
niet van toepassing (code bestaat niet in 2.4.1-4 of alleen in Dovecot Pro).
De patches zijn byte-identiek aan Debian (gecontroleerd in elke CI-run) en
passen zonder fuzz.

## 2. Upstream-fixes zonder CVE na 2.4.1

Upstream (2.4.2 t/m 2.4.5) bevat ook robuustheidsfixes zonder CVE-nummer.
Debian heeft die niet als beveiligingsupdate overgenomen. Beoordeeld tegen de
broncode van 2.4.1-4 en de configuratie van DA01 (alleen de eerste is in deze
build opgenomen):

| Upstream-fix | Raakt 2.4.1-4 op DA01? | Inschatting |
|---|---|---|
| `istream-binary-converter`: heap-use-after-free bij een MIME-deel zonder body (`58b051c84`, 2.4.5) | **Ja.** Bereikbaar via IMAP `APPEND` met een BINARY-literal (`~{n}`), alleen na inloggen. | **Middel.** Geheugencorruptie in het eigen `imap`-proces van een ingelogde gebruiker. Dat proces draait onder de systeemgebruiker van het DirectAdmin-account; misbruik is lastig maar niet uitgesloten. **Opgenomen** als letterlijke upstream-commit (`patches/upstream/`, herkomst in CI gecontroleerd, upstream-unittest draait mee). Opname goedgekeurd door de eigenaar op 11 december 2026. |
| `istream-binary-converter`: onbegrensde recursie (`d235653eb`, 2.4.5) | Zelfde pad | Laag: met `-O2` (zoals hier) wordt dit een staartaanroep volgens de commit. |
| `message-parser-from-parts`: lezen van 1 byte vóór een buffer bij een lege preamble (`28d545da8`, 2.4.5) | Waarschijnlijk ja (IMAP FETCH van gecachete MIME-structuur) | Laag: leesactie van één byte, geen schrijfactie. |
| `thread`: panic bij parallelle `THREAD` in meerdere verbindingen (`83f259355`, 2.4.5) | Mogelijk (oorzaak sinds 2017 aanwezig) | Laag: gecontroleerde afbreking van het eigen `imap`-proces; `client_limit = 1`. |
| IMAP `REPLACE 0` assert (2.4.4), `GETMETADATA` met ongeldige UTF-8 (2.4.5) | Na inloggen; METADATA staat uit | Laag: alleen de eigen sessie. |
| `lib-smtp` assert bij lege localpart (2.4.5) | LMTP alleen via lokale socket vanuit Exim | Laag. |
| `anvil` busy-loop na verbreken admin-socket (2.4.5) | Alleen lokaal | Laag. |
| LZ4-decompressie (2.4.3+) | Alleen voor met LZ4 opgeslagen mail; DA01 gebruikt zstd | Laag. |
| `ostream-multiplex` busy-loops (2.4.5) | **Nee**: multiplex alleen voor vertrouwde proxyverbindingen (`login_trusted_networks`), niet op DA01 | n.v.t. |
| auth: request-lek bij onbekend mechanisme (`95ab00b72`) | **Nee**: in 2.4.1 wordt het mechanisme gecontroleerd vóór het aanmaken van het request | n.v.t. |
| `lib-master`: crash bij `client_limit` en `restart_request_count > 1` (`de906cffa`) | **Nee**: fout ontstond pas na 2.4.1 | n.v.t. |
| Punycode/IDN- en Unicode-normalisatie-fixes (2.4.3/2.4.5) | **Nee**: alleen met experimentele UTF-8-mail, of code bestaat niet in 2.4.1 | n.v.t. |
| Tekensetvertaling en `SEARCH MIMEPART FILENAME` (2.4.3) | **Nee**: fout ontstond pas na 2.4.1 | n.v.t. |

Bron: `NEWS` en commitgeschiedenis van https://github.com/dovecot/core
(tags 2.4.1 t/m 2.4.5), vergeleken met `patches/debian/`.

## 3. Grenzen van de tests

- **Stand 11 december 2026:** alle controles zijn groen in
  [run 48740359647](https://github.com/rvdbee/Dovecot-AlmaLinux8-Security/actions/runs/48740359647): de gepatchte build is in alle 8
  CVE-gedragstests niet kwetsbaar, de referentiebuild in 7 van de 8
  aantoonbaar wel, en de installatie- en rollbacktest is geslaagd. Dit is
  een container met de standaardconfiguratie van DirectAdmin, geen volledige
  DirectAdmin-installatie; zie de punten hieronder.
- De CVE-regressietests (`tests/functional/cve_tests.py`) bewijzen per CVE
  één aanvalspad, niet alle varianten. Voor de overige CVE's steunt de status
  op de patch (zie de matrix) en de upstream-unittests.
- Sinds fase 2 ook getest in een AlmaLinux 8-VM met systemd en SELinux
  (permissive): installatie, rollback en foutscenario's met de echte
  scripts, en integratie met Exim 4.100.3, Roundcube 1.7.7, PHP en MariaDB
  10.6 Community (DA01: 10.6 Enterprise, niet getest). Daarnaast een
  belasting- en stabiliteitstest en een ABI-vergelijking. Sinds fase 3 ook
  47 foutscenario's, het herstel door de originele Dovecot opnieuw te
  compileren en een stabiliteitstest van 3 uur. Stand 12 december 2026 en
  het eindartifact: `docs/productie-gereedheid.md`.
- Niet getest: FTS (niet gebouwd), LDAP-authenticatie (wel gebouwd, niet in
  gebruik), DirectAdmin zelf en CustomBuild, CSF, SELinux enforcing, echt
  verkeer, en werking over dagen of weken (3 uur wel). Volledig overzicht:
  `docs/productie-gereedheid.md` §11.
- De ABI-versie is gelijk, maar de Debian-patches wijzigen de indeling van
  structuren (bijvoorbeeld `struct message_address_list`). Plugins van
  buiten het artifact die tegen de oude headers zijn gebouwd, kunnen
  daardoor geheugen verkeerd lezen; de preflight blokkeert actieve en
  doveadm-plugins die niet in het artifact zitten.
- Eén upstream-test faalt bekend en wordt zichtbaar als waarschuwing
  gerapporteerd (`tests/known-upstream-failures.txt`): Pigeonhole
  `pipe/errors.svtest` 'Timeout'. Oorzaak is een fout in upstream
  `lib-program-client` (ook nog in 2.4.5): als een extern programma binnen
  dezelfde milliseconde start en zijn invoer krijgt, wordt de time-out niet
  gezet. Faalt even vaak in de referentiebuild. Niet relevant voor DA01: de
  extprograms-plugin (`vnd.dovecot.pipe`/`filter`/`execute`) staat in de
  DirectAdmin-configuratie niet aan.
- De tests gebruiken de standaardconfiguratie van DirectAdmin 1.717 plus de
  opgegeven maatregelen van DA01. De werkelijke configuratie van DA01 kan
  afwijken. Vergelijk vóór installatie `doveconf -n` van DA01 met de
  vingerafdruk van de geteste configuratie in de oplevering
  (`docs/installatiehandleiding.md`, stap 2). De vingerafdruk bevat alleen
  namen van instellingen en hashes van waarden, niet de
  DirectAdmin-configuratie zelf (licentie).

## 4. Afhankelijkheid van Debian

- Debian 13 (trixie) krijgt reguliere beveiligingsupdates tot ongeveer
  **9 augustus 2028** en LTS tot **30 juni 2030**
  ([endoflife.date](https://endoflife.date/debian),
  [Debian](https://www.debian.org/releases/trixie/)). LTS dekt niet
  gegarandeerd elk pakket.
- Debian kan trixie ook overzetten naar een nieuwere upstream-versie; dan
  stoppen de 2.4.1-backports eerder. De Security-watch meldt beide situaties.
- Debian-backports wijken soms af van de upstream-fix (aangepast aan 2.4.1).
  De mate van overeenkomst per patch staat in
  `security/patch-upstream-match.json`; de laagste (48%) is Debians eigen
  backport van upstream `2684624b` voor CVE-2026-33607.
- Zes patches uit de Debian-reeks zijn bewust niet toegepast (DFSG,
  `_FORTIFY_SOURCE=3`, 32-bits testaanpassing, manpagina's); zie
  `patches/excluded.txt`. Geen daarvan is een beveiligingsfix.

## 5. Herkomst en bouwketen

- DirectAdmin publiceert geen handtekeningen. De DirectAdmin-patch
  (`dovecot-log-pid.patch`) en de configuratie zijn alleen via TLS en een
  vastgelegde SHA-256 gecontroleerd.
- AlmaLinux-pakketten worden bij elke build uit de actuele AlmaLinux 8-repo's
  geïnstalleerd (RPM-handtekeningen worden gecontroleerd). De bouwomgeving kan
  daardoor tussen builds verschillen; de exacte versies staan in
  `reports/build/build-packages.tsv`.
- Ondertekende attestaties worden gemaakt voor runs op `main` en handmatig
  gestarte runs (de repository is openbaar), niet voor pull requests. Zonder
  attestatie steunt de integriteit van het artifact op `SHA256SUMS`, de
  onondertekende provenance en het CI-log.
- Bit-voor-bit-reproduceerbaarheid van de binaries is nog niet aangetoond.
  De tarballs zijn deterministisch opgebouwd.

## 6. Operationeel op DA01

- De integratie met CustomBuild is niet op een echte DirectAdmin-server
  gevalideerd. Er is geen testserver; de vervangende VM-tests en hun grenzen
  staan in `docs/productie-gereedheid.md`.
- `da build dovecot`, `da build all` of een automatische CustomBuild-update
  kan de build overschrijven met een ongepatchte versie. Voorkomen: Dovecot
  vastzetten op 2.4.1-4 in `custom_versions.txt`, zonder andere updates te
  blokkeren (`docs/installatiehandleiding.md` stap 9,
  `docs/directadmin-integratie.md`). Hoe CustomBuild de geïnstalleerde
  versie bepaalt, is niet te testen; `monitor-da8-security.sh` meldt een
  overschreven build (dagelijks via cron, door de beheerder in te stellen).
- Gebruikt DA01 FTS (Xapian/flatcurve)? Deze build bevat geen FTS. Dit moet
  vóór installatie bevestigd worden (`docs/installatiehandleiding.md`,
  stap 3); anders kunnen de mailprocessen de FTS-plugin niet laden. De
  preflight en de installatie weigeren in dat geval.
- Exim 4.100.3 kan bij een eigen herstart zelden een net bevestigd bericht
  verliezen: komt het stopsignaal vlak na de ontvangst, dan verwijdert Exim
  het bericht bij het volgende commando op dezelfde TLS-verbinding. Dit
  bleek uit de stabiliteitstest van 3 uur, is in de Exim-bron aangetoond en
  zonder Dovecot nagebootst. Het staat los van Dovecot en kan op DA01 nu al
  gebeuren. Herstart Exim bij voorkeur niet op drukke momenten; de scripts
  van dit project herstarten Exim nooit.
- Een LMTP-aflevering die precies tijdens een reload van Dovecot valt, kan
  als mislukt worden gemeld terwijl het bericht wel is opgeslagen. Exim biedt
  het dan later opnieuw aan, wat een dubbel bericht kan geven; er gaat niets
  verloren. Ook de huidige build van DA01 doet dit.
- Staat er een zelf gebouwde zstd in `/usr/local/lib`, dan gaat die via de
  linker vóór de RPM-versie, voor alle programma's op de server, ook voor
  Dovecot. Controleer de versie tegen bekende kwetsbaarheden (bijvoorbeeld
  CVE-2026-124851 in 1.5.1 t/m 1.5.7, opgelost in 1.6.0). Dit project wijzigt
  geen systeembibliotheken. De gepatchte build werkt met zo'n nieuwere versie
  (VM-scenario `zstd-usr-local`, zstd 1.5.1).
- Laden de door DirectAdmin beheerde bestanden in `/etc/dovecot/conf/` de
  plugin `mail_compress` terwijl `options.conf` `mail_compress=no` zegt, dan
  kan een herschrijving door CustomBuild (bijvoorbeeld bij herstel 3a) de
  plugin laten verdwijnen, en worden eerder gecomprimeerde berichten
  onleesbaar. Zie herstel 3a, controle 5, in `docs/rollback.md`.
- Na een rollback zijn alle kwetsbaarheden terug. De bestaande maatregelen op
  DA01 (o.a. `restart_request_count = 1`, `client_limit = 1`, ManageSieve
  afgeschermd) blijven daarom ook na installatie zinvol; verwijder ze niet.
- Kwetsbaarheden die na deze datum bekend worden, zijn niet gedekt totdat
  Debian (of upstream) een fix publiceert en die via een gereviewde pull
  request is opgenomen.
