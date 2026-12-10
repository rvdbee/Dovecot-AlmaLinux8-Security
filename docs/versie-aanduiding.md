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

1. **DirectAdmin CustomBuild** leest de geïnstalleerde versie met
   `/usr/sbin/dovecot --version` (deze aanroep staat letterlijk in de
   DirectAdmin-binary) en vergelijkt het eerste veld met `versions.txt` /
   `custom_versions.txt`. Met een afwijkend eerste veld ziet CustomBuild een
   onbekende versie; met `2.4.1-4` blijft het gedrag precies zoals nu.
2. **Configuratieversie**: Dovecot leidt `dovecot_config_version`-controles af
   van `PACKAGE_VERSION`. Ongewijzigd laten voorkomt elk risico daar.
3. **Plugins en Pigeonhole** worden gecontroleerd op de ABI-versie; die blijft
   in beide varianten gelijk, maar met een ongewijzigd versienummer blijft ook
   alle tooling (o.a. DirectAdmins losse `maildirlock`) gegarandeerd compatibel.

Daarom wordt alleen het **revisiedeel tussen haakjes** uitgebreid. Dat is
duidelijk zichtbaar in `--version`, in de logs en in de ManageSieve-/IMAP-
implementatiestring, zonder te suggereren dat het een officiële
DirectAdmin- of Dovecot-release is. De build-README en het artifact vermelden
expliciet dat het een eigen, niet-officiële build is.

## Hoe het wordt toegepast

`scripts/build.sh` wijzigt na het patchen precies één regel in
`dovecot-version.h` en één in `pigeonhole-version.h` en faalt als het
verwachte formaat niet wordt aangetroffen. De diff staat in het buildlog en in
het artifact (`revision.diff`).
