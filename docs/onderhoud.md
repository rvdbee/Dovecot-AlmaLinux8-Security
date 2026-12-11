# Onderhoud en toekomstige beveiligingsbackports

## Overzicht

| Wat | Hoe | Wie beslist |
|---|---|---|
| Nieuwe beveiligingsinformatie signaleren | Workflow **Security-watch** (maandag en donderdag, en handmatig) maakt per bevinding een GitHub-issue met label `security-watch` | automatisch |
| Nieuwe Debian-revisie verifiëren en proefsgewijs toepassen | Security-watch roept **Broninventarisatie** aan met de nieuwe versie (handtekeningen, uitpakken, toepassen op upstream 2.4.1-4) | automatisch, geïsoleerd |
| Patches opnemen, bouwen en testen | Pull request; **Build en test** moet volledig groen zijn | mens (review) |
| Productierelease | Artifact uit een groene run op `main`; installatie volgens `docs/installatie-concept.md` | mens, met expliciete toestemming per installatie |

Er is geen automatische deployment. De Security-watch kan niets vastleggen of
uitbrengen: de rapportjob heeft alleen `issues: write`.

## Wat de Security-watch controleert

1. **Debian** (via de ondertekende archieven in een Debian-container): de
   nieuwste dovecot-revisie in trixie, trixie-updates en trixie-security, plus
   ter informatie forky en sid. Een nieuwere revisie dan `sources/debian.env`
   wordt meteen geverifieerd en proefsgewijs op upstream toegepast.
2. **Debian Security Tracker**: CVE's voor dovecot die voor trixie open staan
   of in een nieuwere revisie zijn opgelost en nog niet in `security/cves.json`
   staan.
3. **dovecot.org/security**: nieuwe adviezen (Dovecot en Pigeonhole).
4. **Upstream-releases** van `dovecot/core` en `dovecot/pigeonhole` na 2.4.5,
   met de CVE-regels uit `NEWS`.
5. **NVD**: CVE's van de laatste 120 dagen die Dovecot noemen.
6. **DirectAdmin CustomBuild**: aangeboden Dovecot-versie (`versions.txt`),
   configuratie en patches, vergeleken met de checksums in
   `directadmin/SHA256SUMS` (de bestanden zelf staan niet in de repository).
   Een andere versie kan betekenen dat DirectAdmin het AlmaLinux 8-probleem
   heeft opgelost.
7. **Einde Debian-ondersteuning** voor trixie (vanaf 180 dagen vooraf).

Bekende uitgangspunten staan in `security/watch-baseline.json`. Een melding
die is afgehandeld, verdwijnt door het issue te sluiten (dezelfde bevinding
wordt niet opnieuw gemeld) of door de baseline via een pull request bij te
werken.

## Werkwijze bij een nieuwe Debian-revisie

1. Lees de DSA/DLA, de Debian-changelog en de bevinding in het issue
   (resultaat van de proefsgewijze toepassing).
2. Haal de geverifieerde bron op: workflow **Broninventarisatie** handmatig
   starten (of het artifact `inventory-debian` uit de Security-watch-run
   gebruiken) en uitpakken.
3. Patches overnemen:
   ```sh
   scripts/maintenance/import-debian-patches.sh . <map-met-inventory-debian>
   ```
   Het script vervangt `patches/debian/`, werkt `SHA256SUMS` bij en meldt
   welke patches nieuw zijn of vervallen.
4. Nieuwe patches in `patches/series` zetten (Debians volgorde, met een
   CVE-commentaarregel); Debian-specifieke patches die niet van toepassing
   zijn met reden in `patches/excluded.txt`.
5. `security/cves.json` aanvullen: CVE, advies, ernst, component, Debian-
   revisie, omschrijving, blootstelling op DA01 met toelichting en de patches.
   Daarna `python3 scripts/report/render.py .` voor de matrix en het
   patchoverzicht. Voeg waar mogelijk een gedragstest toe aan
   `tests/functional/cve_tests.py`.
6. `sources/debian.env` bijwerken (`DEBIAN_VERSION`, `DEBIAN_ADVISORY`) en de
   revisie ophogen in `build/build.env`: `da8-security.1` → `da8-security.2`.
7. Pull request openen. Vereist: alle jobs van **Build en test** groen
   (herkomst, beide builds, upstream-tests, functionele tests,
   CVE-regressietests, rollbacktest, artifact).
8. Na review en merge: het artifact van de run op `main` is de
   releasekandidaat. Installatie op DA01 blijft een aparte, expliciete
   beslissing (testserver eerst).

Faalt een patch bij het toepassen (patchconflict), dan stopt de build. Los dat
niet op met fuzz of eigen aanpassingen zonder beoordeling: documenteer het
conflict in het issue en beslis bewust.

## Revisie-aanduiding

`dovecot --version` toont `2.4.1-4 (7d8c0e5759+da8-security.N)`; N wordt per
nieuwe patchset opgehoogd. Zie `docs/versie-aanduiding.md`.

## Vastgezette onderdelen bijwerken

Elk kwartaal (of bij een melding):

- Containerdigests (`almalinux:8`, `debian:trixie`) in de workflows en
  `build/build.env`; daarna moet *Build en test* groen zijn.
- GitHub Actions: zie `docs/supply-chain.md` §3.
- Upstream-sleutel: alleen bij een aankondiging van een nieuwe sleutel;
  vingerafdruk en SHA-512 opnieuw uit twee onafhankelijke bronnen halen.

## Einde van de Debian-backports

Debian 13 (trixie) krijgt reguliere beveiligingsupdates tot ongeveer
9 augustus 2028 en LTS tot 30 juni 2030; LTS dekt niet gegarandeerd elk
pakket. Debian kan trixie ook eerder naar een nieuwere upstream-versie
overzetten. De Security-watch meldt beide.

Opties als er geen 2.4.1-backports meer komen (afwegen op dat moment):

1. **Overstappen naar een officiële DirectAdmin-versie** zodra die op
   AlmaLinux 8 bouwt en de CVE's uit de matrix dekt
   (`docs/directadmin-integratie.md`).
2. **DA01 migreren naar AlmaLinux 9 of 10**, waar nieuwere Dovecot-versies
   officieel worden ondersteund. Duurzaamste oplossing.
3. **Zelf upstream-fixes backporten** naar 2.4.1. Kan met dezelfde
   pipeline, maar vraagt meer beoordeling per patch en verhoogt het risico.
4. Andere distributies volgen: Ubuntu 26.04 LTS levert Dovecot 2.4.2 (niet
   2.4.1); die patches zijn hooguit referentiemateriaal.

Plan dit ruim vóór augustus 2028.
