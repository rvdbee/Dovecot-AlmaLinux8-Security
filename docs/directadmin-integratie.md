# Integratie met DirectAdmin CustomBuild

Status: **onderzoek en voorstel**. Niets hiervan is op DA01 uitgevoerd.

De bouwlogica van CustomBuild is geen leesbaar script: `da build ...` is een
onderdeel van het programma `directadmin`. Dat programma is gelicenseerd; het
is voor dit project niet uitgevoerd en niet onderzocht. Wat hieronder over het
gedrag van CustomBuild staat, komt daarom uit openbare bronnen (documentatie,
changelog, forum) en uit de losse bestanden van het pakket (namen, versieregels
en SHA-256-sommen). Punten gemarkeerd met *(niet te testen)* kunnen alleen op
een gelicenseerde DirectAdmin-server worden bevestigd. Er is geen testserver;
DA01 is de enige en die blijft ongemoeid.

## Wat we over CustomBuild weten (DirectAdmin 1.717, 10-12-2026)

| Onderwerp | Bevinding | Bron |
|---|---|---|
| Bouwlogica | `da build ...` is een onderdeel van het programma `directadmin`; het pakket bevat geen los `build`-script. | bestandslijst van het DirectAdmin-pakket |
| Aangeboden versie | `versions.txt`: `dovecot:2.4.5:` (geen checksumveld ingevuld). | `custombuild/versions.txt` |
| Configure-opties | `configure/dovecot/configure.dovecot`: `--prefix=/usr --sysconfdir=/etc --localstatedir=/var --with-ldap=yes --with-pam=yes --with-lua=no --with-icu=yes`. | DirectAdmin-pakket |
| Eigen configure-opties | Kopie in `custom/dovecot/configure.dovecot` heeft voorrang. | [docs: customize everything](https://docs.directadmin.com/custombuild/customize-everything.html) |
| Eigen configbestanden | Kopie onder `custom/dovecot/...` heeft voorrang op `configure/dovecot/...`; toepassen met `da build dovecot_conf`. | idem |
| Versie vastzetten | `custom_versions.txt` met `naam:versie:` overschrijft `versions.txt`. | [docs: upgrading services](https://docs.directadmin.com/custombuild/upgrading-services.html) |
| Versiedetectie | Hoe CustomBuild de geïnstalleerde versie bepaalt, is niet openbaar gedocumenteerd. `da build dovecot` zet een vlag `dovecot_legacy` in `directadmin.conf`, afhankelijk van de Dovecot-versie in `versions.txt`. | [changelog 1.674](https://docs.directadmin.com/changelog/version-1.674.html) |
| Pigeonhole | Geen eigen bouwopdracht meer (`da build dovecot_pigeonhole` is vervallen): `da build dovecot` bouwt Pigeonhole "indien nodig" mee. | idem |
| Cache | CustomBuild gebruikt een bronarchief dat al in `custombuild/cache/` staat en downloadt het dan niet opnieuw (logregel `download_with_cache: using cached`). | forum: [draad 69471](https://forum.directadmin.com/threads/error-updating-exim-from-4-96-1-7-g79877b70e-to-4-97.69471/), [draad 69578](https://forum.directadmin.com/threads/mariadb-10-3-packages.69578/) |
| Configuratie bij een herbouw | CustomBuild schrijft de door DirectAdmin beheerde configuratie (zoals `/etc/dovecot/conf/*.conf`) opnieuw vanuit sjablonen. Eigen instellingen horen in `custombuild/custom/dovecot/2.4/conf/`. | forum: [bericht 401924](https://forum.directadmin.com/goto/post?id=401924) |
| Patches | `custombuild/patches/`: `dovecot-log-pid.patch`, `dovecot-maildirlock.patch`, `dovecot-2.4.2-min-lua-version.patch`. | DirectAdmin-pakket |
| Integriteitscontrole bronarchieven | Geen handtekeningen; de regel voor dovecot in `versions.txt` heeft geen checksum. Wij gaan er daarom van uit dat CustomBuild de inhoud van een bronarchief niet controleert. De preflight vergelijkt de archieven in de cache zelf met de ondertekende release (`docs/rollback.md`, stap 3). | `versions.txt` |
| systemd | DirectAdmin levert `/etc/systemd/system/dovecot.service` (`Type=simple`, `dovecot -F`). | `configure/systemd/dovecot.service` |

Welke DirectAdmin-patches bij 2.4.1-4 horen:

- `dovecot-log-pid.patch` (syslog met PID): generiek, past op 2.4.1-4 → **toegepast**.
- `dovecot-maildirlock.patch`: wijzigt `src/util/maildirlock.c` uit Dovecot
  2.3. Dovecot heeft maildirlock in 2.4.0 geschrapt; de patch is dus niet van
  toepassing op deze build, en het artifact en de referentiebuild bevatten
  geen `maildirlock`. **CustomBuild bouwt het programma voor Dovecot 2.4 wel
  zelf**, uit een eigen bron in het pakket
  (`custombuild/configure/maildirlock/maildirlock.c`, de 2.3-code met
  `lib_signals_set_expected` en `use_io_notify`), tegen de geïnstalleerde
  Dovecot. `scripts/dovecot_compress.sh` van DirectAdmin gebruikt het om een
  maildir te vergrendelen tijdens het (de)comprimeren. Op een server die
  CustomBuild heeft gebouwd, kan het dus aanwezig zijn. De preflight
  toetst het tegen een vast profiel en geeft dan een WARNING in plaats van
  FAIL; elke afwijking blijft FAIL (`docs/productie-gereedheid.md` §7). De
  VM-test bouwt het uit hetzelfde bestand (`directadmin/SHA256SUMS`).
- `dovecot-2.4.2-min-lua-version.patch`: patcht de gegenereerde `configure` van
  2.4.2+ (Lua ≥ 5.3). Niet van toepassing op 2.4.1-4, en Lua staat uit.

## Het risico: ongemerkt terugvallen naar de kwetsbare versie

| Scenario | Gevolg | Maatregel |
|---|---|---|
| `da build dovecot` (handmatig of via `da build update_versions`/automatische updates) met `versions.txt` = 2.4.5 | Probeert 2.4.5; die bouwt niet op AlmaLinux 8 (PCRE2). Wat er na een mislukte build op schijf staat, is niet bekend *(niet te testen)*. Een [forumbericht](https://forum.directadmin.com/threads/custombuild-updating-to-docevot-2-4-3-breaks-dovecot.82126/post-400239) beschrijft een server waar Dovecot na een CustomBuild-update niet meer startte omdat een module een andere ABI-versie had: een gemengde set is dus mogelijk. | Dovecot vastzetten op 2.4.1-4 in `custom_versions.txt`, zodat ook een automatische update 2.4.5 niet probeert (zie Variant A). Geen `da build dovecot` op DA01 zolang deze build staat. De preflight en de installatie weigeren tijdens een lopende build; de bewaking meldt een lopende build, gewijzigde bestanden en een overschreven build. |
| `dovecot:2.4.1-4:` staat in `custom_versions.txt` en iemand draait `da build dovecot` | CustomBuild bouwt de **ongepatchte** 2.4.1-4 uit zijn cache en installeert die over onze build. Bewust uitgevoerd is dat herstelstap 3 (`docs/rollback.md`); ongemerkt is het een terugval naar de kwetsbare versie. | Geen `da build dovecot` en geen `da build all` zolang deze build staat. De preflight en de bewaking melden de vastzetting (WARNING); de bewaking meldt de overschreven build (exitcode 4). |
| DirectAdmin lost het AlmaLinux 8-probleem op en levert 2.4.5+ | Zonder vastzetting overschrijft de officiële build de onze. Dat is gewenst als die versie alle CVE's in de matrix dekt. | Met de vastzetting gebeurt dat niet vanzelf: de bewaking meldt de nieuwe officiële versie en de periodieke workflow de advisories; overstappen is dan een bewuste stap (zie "Terug naar een officiële DirectAdmin-versie"). |
| `da build dovecot_conf`, of een herbouw van Dovecot, herschrijft configuratie | Geen binaries, wel configuratie: aanpassingen in bestanden die DirectAdmin beheert, kunnen daarbij verdwijnen. Dat raakt de beveiligingsmaatregelen op DA01 (`restart_request_count = 1`, `client_limit = 1`) als die niet onder `custombuild/custom/` zijn vastgelegd. Onze build is getest met de standaard DirectAdmin 2.4-configuratie. | Na elke CustomBuild-actie controleren of de maatregelen nog actief zijn; de controles van herstelstap 3 in `docs/rollback.md` doen dat met een vooraf bewaarde `doveconf -n`. |

## Voorgestelde integratie

### Variant A (aanbevolen): installatie naast CustomBuild, Dovecot vastgezet, met bewaking

De opdrachten staan in [installatiehandleiding.md](installatiehandleiding.md),
stap 8 en 9.

1. Installeer het artifact met `deploy/install-da8-security.sh`.
   Configuratie, systemd-unit en PAM-bestand van DirectAdmin blijven
   ongemoeid.
2. Zet Dovecot vast op de huidige versie met de regel `dovecot:2.4.1-4:` in
   `custom_versions.txt`. Andere regels blijven staan. Automatische updates
   blijven aan voor al het andere: Exim, PHP, Roundcube, de webserver en
   DirectAdmin zelf.
3. Stel de bewaking in: `monitor-da8-security.sh` (wordt bij de installatie
   in `/var/lib/da8-security/deploy/` gezet), dagelijks via cron met
   `--quiet --syslog`. Het script meldt:
   - een overschreven build (exitcode 4);
   - gewijzigde bestanden;
   - een nieuwe officiële Dovecot-versie in CustomBuild;
   - een vastgezette `dovecot` in `custom_versions.txt` (met deze aanpak
     verwacht, dus elke dag een WARNING);
   - een lopende CustomBuild-build.

   Het script verandert niets aan CustomBuild. De installatie maakt de
   cronregel niet zelf aan. In de VM is getest dat een nagebootste
   `da build dovecot` (ongepatchte build eroverheen, herstart) gemeld wordt,
   ook in syslog.
4. Draai op DA01 geen `da build dovecot` en geen `da build all` zolang deze
   build staat. Met de vastzetting bouwen die de ongepatchte 2.4.1-4 uit de
   cache; zonder vastzetting proberen ze 2.4.5.

**Waarom vastzetten.** `custom_versions.txt` is het gedocumenteerde middel van
DirectAdmin om één onderdeel op een versie te houden, zonder de rest te
raken. De alternatieven zijn slechter: `updates=no` of `cron=no` in
`options.conf` blokkeert alle automatische updates, en `dovecot=no` laat
CustomBuild Dovecot helemaal niet meer beheren, met onbekende gevolgen voor de
configuratie die CustomBuild voor Exim en Dovecot schrijft. Zonder vastzetting
probeert een automatische update 2.4.5, die op AlmaLinux 8 niet bouwt; wat er
na zo'n mislukte build op schijf staat, is onbekend.

**Wat niet te testen is.** Hoe CustomBuild de geïnstalleerde versie bepaalt,
is niet openbaar. Leest het alleen het versienummer, dan ziet het `2.4.1-4`,
gelijk aan de vastzetting, en laat het Dovecot met rust (daarom heeft deze
build hetzelfde nummer, [versie-aanduiding.md](versie-aanduiding.md)).
Vergelijkt het de volledige versietekst, dan kan een automatische update de
ongepatchte 2.4.1-4 terugzetten. Die werkt dan wel, maar is kwetsbaar; de
bewaking meldt het binnen een dag, en opnieuw installeren is getest.

**Gevolg.** De vastzetting houdt ook een toekomstige officiële, beveiligde
versie tegen. De bewaking meldt zo'n versie; overstappen is dan een bewuste
stap (zie onder).

### Variant B: CustomBuild bouwt zelf de gepatchte bron *(niet te testen, niet uitgewerkt)*

Deze variant is alleen een idee voor later. Hij is niet getest en hoort niet
bij de voorgestelde installatie.

De build-workflow levert naast het binaire artifact ook een **CustomBuild-
bronpakket**: de gepatchte en met `autoreconf` voorbereide bronbomen als
`dovecot-2.4.1-4.tar.gz` en `dovecot-pigeonhole-2.4.1-4.tar.gz` (de bestandsnaam
moet gelijk zijn aan wat CustomBuild verwacht; de inhoud meldt zich als
`2.4.1-4 (7d8c0e5759+da8-security.1)`). Werkwijze in grote lijnen:

1. Zet `dovecot:2.4.1-4:` in `custombuild/custom_versions.txt`.
2. Vervang de twee tarballs in de CustomBuild-cache door die uit het bronpakket
   (originelen bewaren).
3. `da build dovecot` → CustomBuild bouwt met zijn eigen configure-opties en
   patches de gepatchte bron.
4. Controleren: `dovecot --version` bevat `+da8-security.1`.

Volgens de openbare bronnen hierboven gebruikt CustomBuild een archief dat
al in de cache staat. Het bronpakket bevat `dovecot-log-pid.patch` niet, in de
veronderstelling dat CustomBuild die patch zelf toepast; of dat zo is, is
zonder gelicenseerde DirectAdmin niet te testen. Bovendien zijn de originele
archieven voor herstelstap 3 uit de cache weg zolang de vervangende archieven
daar staan. Variant A blijft daarom de keuze.

Net als bij A houdt de vastzetting in `custom_versions.txt` de automatische
overstap naar een officiële versie tegen. Verwijder haar zodra een officiële
versie geschikt is (zie onder).

## Compatibiliteit

- **Configuratie**: getest met de standaard DirectAdmin 2.4-configuratie
  (DirectAdmin 1.717) plus de op DA01 actieve maatregelen (`auth_cache_size = 0`,
  `auth_mechanisms = plain`, `restart_request_count = 1` voor imap-login,
  `client_limit = 1` voor imap). Uitzondering: `90-fts-xapian.conf` (FTS
  flatcurve vereist Xapian, dat DirectAdmin apart bouwt). Als DA01 FTS gebruikt,
  moet dat vóór installatie worden gemeld; dan moet de build met Xapian.
- **systemd**: de DirectAdmin-unit in `/etc/systemd/system/dovecot.service` blijft
  leidend. De build installeert (net als een CustomBuild-build) ook
  `/usr/lib/systemd/system/dovecot.service` en `dovecot.socket`; die worden door
  de unit in `/etc` overschaduwd.
- **Exim**: levert af via de LMTP-socket `/var/run/dovecot/lmtp` (mode 0660,
  mail:mail) en gebruikt Dovecot niet als auth-backend in de standaardconfig.
  Socketpad en rechten zijn ongewijzigd en worden getest.
- **Roundcube**: gebruikt IMAP (143/993) en de ManageSieve-plugin (4190). Beide
  protocollen worden getest, inclusief STARTTLS, `AUTH=PLAIN` en Sieve-scripts.
  Gedragsverandering door de patches: IMAP `COMPRESS` adverteert alleen nog
  `DEFLATE` (CVE-2026-52687); Roundcube gebruikt geen COMPRESS.
- **Mailcompressie (zstd)**, **quota** (maildir, `userdb_quota_rule` uit het
  DirectAdmin-passwd-bestand), **PAM** en **passwd-file** worden getest.

## Terug naar een officiële DirectAdmin-versie

Een officiële versie is geschikt zodra:

1. CustomBuild de versie op AlmaLinux 8 met de systeem-PCRE2 kan bouwen, en
2. die versie alle CVE's uit `docs/cve-matrix.md` dekt (2.4.5 of nieuwer dekt
   de huidige lijst; controleer de advisories die daarna verschenen), en
3. de functionele tests uit deze repository slagen tegen die versie
   (zelfde workflow, andere bron), en de DirectAdmin-configuratie past.

Overstappen (concept):

1. Back-up maken (de back-up van de da8-installatie staat in
   `/var/lib/da8-security/backup-<id>/`; maak daarnaast een eigen back-up).
2. De vastzetting `dovecot:2.4.1-4:` uit `custom_versions.txt` halen: met
   de opdracht uit `docs/rollback.md` 3.7 (terug naar het bestand van vóór
   de installatie) of door alleen die regel te verwijderen. Eventueel
   vervangen cachebestanden terugzetten of verwijderen.
3. `da build update_versions` of `da build dovecot`; daarna `da build dovecot_conf`.
4. Controleren: `dovecot --version` toont de officiële versie zonder `+da8`.
5. De cronregel voor `monitor-da8-security.sh` verwijderen. Daarna mag
   `/var/lib/da8-security` weg.
