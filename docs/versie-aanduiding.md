# Versie-aanduiding van de eigen build

## Keuze

| Onderdeel | Waarde |
|---|---|
| Upstream-versie (`PACKAGE_VERSION`) | `2.4.1-4` (ongewijzigd) |
| Eigen revisie | `da8-security.1` |
| `dovecot --version` | `2.4.1-4 (7d8c0e5759+da8-security.1)` |
| Pigeonhole | `2.4.1-4 (0a86619f+da8-security.1)` |
| Opstartregel in de log | `Dovecot v2.4.1-4 (7d8c0e5759+da8-security.1) starting up` |
| Artifactnaam | `dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz` |

`da8` staat voor *DirectAdmin, EL8*; `security.N` wordt opgehoogd bij elke nieuwe
patchronde (bijvoorbeeld een nieuwe Debian-revisie `deb13u8` → `da8-security.2`).
De aanduiding staat in `build/build.env` (`BUILD_REVISION`).

## Waarom niet `2.4.1-4-da8-security.1` als versienummer?

Technisch zou dat kunnen (Dovecot leest de versie uit het bestand `version`; de
ABI-versie blijft dan `2.4.ABIv1`), maar het heeft nadelen:

1. **DirectAdmin CustomBuild** vergelijkt de geïnstalleerde versie met
   `versions.txt` / `custom_versions.txt`. Hoe het die versie bepaalt, is niet
   openbaar gedocumenteerd. Met een ongewijzigd versienummer is er voor
   CustomBuild in elk geval geen onbekende versie; met een eigen versienummer
   zou het gedrag onvoorspelbaar zijn. Getest is dit niet: dat kan alleen op
   een gelicenseerde DirectAdmin-server.
2. **Configuratieversie**: Dovecot leidt `dovecot_config_version`-controles af
   van `PACKAGE_VERSION`. Ongewijzigd laten voorkomt elk risico daar.
3. **Plugins en Pigeonhole** worden bij het laden gecontroleerd op de
   ABI-versie (`2.4.ABIv1`); die blijft in beide varianten gelijk.

Daarom wordt alleen het **revisiedeel tussen haakjes** uitgebreid. Dat is
duidelijk zichtbaar in `--version`, in de logs en in de ManageSieve-/IMAP-
implementatiestring, zonder te suggereren dat het een officiële
DirectAdmin- of Dovecot-release is. De build-README en het artifact vermelden
expliciet dat het een eigen, niet-officiële build is.

Let op: een gelijk versienummer en een gelijke ABI-versie betekenen **niet**
dat modules of programma's van de originele build bij deze build passen. De
patches veranderen de indeling van interne structuren zonder de ABI-versie te
verhogen (`docs/productie-gereedheid.md` §7). Daarom vervangt de installatie
alle onderdelen tegelijk en geeft de preflight FAIL bij elk gecompileerd
Dovecot-onderdeel dat niet uit het artifact komt.

## Hoe het wordt toegepast

`scripts/build.sh` wijzigt na het patchen precies één regel in
`dovecot-version.h` en één in `pigeonhole-version.h` en faalt als het
verwachte formaat niet wordt aangetroffen. De diff staat in het buildlog en in
het artifact (`revision.diff`).
