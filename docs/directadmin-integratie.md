# Integratie met DirectAdmin CustomBuild

Status: **onderzoek en voorstel**. Niets hiervan is op DA01 uitgevoerd. Punten
gemarkeerd met *(testserver)* moeten eerst op een DirectAdmin-testserver met
AlmaLinux 8 en dezelfde DirectAdmin-versie worden bevestigd, omdat
DirectAdmin de CustomBuild-logica niet als leesbare broncode publiceert.

## Wat we over CustomBuild weten (DirectAdmin 1.717, 10-12-2026)

| Onderwerp | Bevinding | Bron |
|---|---|---|
| Bouwlogica | Zit in de `directadmin`-binary (`da build ...`); er is geen los `build`-script meer. | DirectAdmin-pakket (inventaris-workflow) |
| Aangeboden versie | `versions.txt`: `dovecot:2.4.5:` (geen checksumveld ingevuld). | `custombuild/versions.txt` |
| Configure-opties | `configure/dovecot/configure.dovecot`: `--prefix=/usr --sysconfdir=/etc --localstatedir=/var --with-ldap=yes --with-pam=yes --with-lua=no --with-icu=yes`. | DirectAdmin-pakket |
| Eigen configure-opties | Kopie in `custom/dovecot/configure.dovecot` heeft voorrang. | [docs: customize everything](https://docs.directadmin.com/custombuild/customize-everything.html) |
| Eigen configbestanden | Kopie onder `custom/dovecot/...` heeft voorrang op `configure/dovecot/...`; toepassen met `da build dovecot_conf`. | idem |
| Versie vastzetten | `custom_versions.txt` met `naam:versie:` overschrijft `versions.txt`. | [docs: upgrading services](https://docs.directadmin.com/custombuild/upgrading-services.html) |
| Versiedetectie | DirectAdmin roept `/usr/sbin/dovecot --version` aan. | tekenreeks in de binary |
| Patches | `custombuild/patches/`: `dovecot-log-pid.patch`, `dovecot-maildirlock.patch`, `dovecot-2.4.2-min-lua-version.patch`. | DirectAdmin-pakket |
| Integriteitscontrole bronarchieven | Geen handtekeningen; `versions.txt` bevat bij dovecot geen checksum. CustomBuild controleert dus hooguit beschikbaarheid. | `versions.txt` |
| systemd | DirectAdmin levert `/etc/systemd/system/dovecot.service` (`Type=simple`, `dovecot -F`). | `configure/systemd/dovecot.service` |

Welke DirectAdmin-patches bij 2.4.1-4 horen:

- `dovecot-log-pid.patch` (syslog met PID): generiek, past op 2.4.1-4 → **toegepast**.
- `dovecot-maildirlock.patch`: wijzigt `src/util/maildirlock.c`, dat in Dovecot 2.4
  niet meer bestaat. Het hoort bij DirectAdmins **losse** `maildirlock`-tool die
  tegen de geïnstalleerde Dovecot wordt gebouwd. Niet van toepassing op deze
  build. Versie, sonames en ABI-versie blijven gelijk, maar de indeling van
  enkele structuren verandert (`docs/productie-gereedheid.md` §7). De tool
  gebruikt alleen de dotlock-functies van `libdovecot`; dat die blijven
  werken is aannemelijk maar niet getest.
- `dovecot-2.4.2-min-lua-version.patch`: patcht de gegenereerde `configure` van
  2.4.2+ (Lua ≥ 5.3). Niet van toepassing op 2.4.1-4, en Lua staat uit.

## Het risico: ongemerkt terugvallen naar de kwetsbare versie

| Scenario | Gevolg | Maatregel |
|---|---|---|
| `da build dovecot` (handmatig of via `da build update_versions`/automatische updates) met `versions.txt` = 2.4.5 | Probeert 2.4.5; faalt op AlmaLinux 8 (PCRE2). Bij een mislukte build wordt niet geïnstalleerd, onze build blijft staan. *(testserver: bevestigen dat er niets wordt overschreven)* | Monitoring (zie onder). |
| Iemand zet `dovecot:2.4.1-4:` in `custom_versions.txt` en draait `da build dovecot` | CustomBuild bouwt de **ongepatchte** 2.4.1-4 uit zijn cache en installeert die over onze build. | Variant B hieronder, plus monitoring. |
| DirectAdmin lost het AlmaLinux 8-probleem op en levert 2.4.5+ | Officiële build overschrijft de onze. Dat is gewenst als die versie alle CVE's in de matrix dekt. | Niet blokkeren; wel melding via monitoring en de periodieke workflow. |
| `da build dovecot_conf` / DirectAdmin herschrijft configuratie | Alleen config, geen binaries. Onze build is getest met de standaard DirectAdmin 2.4-configuratie. | Geen. |

## Voorgestelde integratie

### Variant A (aanbevolen om mee te starten): installatie naast CustomBuild, met bewaking

1. Installeer het artifact met `deploy/install-da8-security.sh`
   (`deploy/LEESMIJ.md`). Configuratie, systemd-unit en PAM-bestand van
   DirectAdmin blijven ongemoeid.
2. Laat `versions.txt`/CustomBuild **ongewijzigd** zodat officiële updates niet
   worden geblokkeerd.
3. Stel de bewaking in: `monitor-da8-security.sh` (wordt bij de installatie
   in `/var/lib/da8-security/deploy/` gezet), dagelijks via cron met
   `--quiet --syslog`. Het script meldt:
   - een overschreven build (exitcode 4);
   - gewijzigde bestanden;
   - een nieuwe officiële Dovecot-versie in CustomBuild;
   - een vastgezette `dovecot` in `custom_versions.txt`;
   - een lopende CustomBuild-build.

   Het script verandert niets aan CustomBuild. De cronregel staat in
   `deploy/LEESMIJ.md`; de installatie maakt die niet zelf aan. In de VM is
   getest dat een nagebootste `da build dovecot` (ongepatchte build
   eroverheen, herstart) gemeld wordt, ook in syslog.
4. Draai op DA01 geen `da build dovecot` zonder eerst deze documentatie te
   raadplegen (opnemen in het beheerdershandboek).

### Variant B: CustomBuild bouwt zelf de gepatchte bron *(testserver)*

De build-workflow levert naast het binaire artifact ook een **CustomBuild-
bronpakket**: de gepatchte en met `autoreconf` voorbereide bronbomen als
`dovecot-2.4.1-4.tar.gz` en `dovecot-pigeonhole-2.4.1-4.tar.gz` (de bestandsnaam
moet gelijk zijn aan wat CustomBuild verwacht; de inhoud meldt zich als
`2.4.1-4 (7d8c0e5759+da8-security.1)`). Werkwijze, eerst op een testserver:

1. Zet `dovecot:2.4.1-4:` in `custombuild/custom_versions.txt`.
2. Vervang de twee tarballs in de CustomBuild-cache door die uit het bronpakket
   (originelen bewaren).
3. `da build dovecot` → CustomBuild bouwt met zijn eigen configure-opties en
   patches de gepatchte bron.
4. Controleren: `dovecot --version` bevat `+da8-security.1`.

Open vragen voor de testserver: downloadt CustomBuild de tarball opnieuw (en
overschrijft het onze) als die al in de cache staat? Past CustomBuild
`dovecot-log-pid.patch` nogmaals toe (dan faalt het, want die zit er al in)?
Totdat dit bevestigd is, is variant A de veiligere keuze.

**Nadeel van B**: het blokkeert de automatische overstap naar 2.4.5 zolang de
pin in `custom_versions.txt` staat. Verwijder de pin zodra een officiële versie
geschikt is (zie onder).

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
2. Eventuele pin `dovecot:...` uit `custom_versions.txt` verwijderen en
   eventueel vervangen cachebestanden terugzetten/verwijderen.
3. `da build update_versions` of `da build dovecot`; daarna `da build dovecot_conf`.
4. Controleren: `dovecot --version` toont de officiële versie zonder `+da8`.
5. De cronregel voor `monitor-da8-security.sh` verwijderen. Daarna mag
   `/var/lib/da8-security` weg.
