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
> productieserver. Installatie gebeurt handmatig, eerst op een testserver,
> volgens `docs/installatie-concept.md`.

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

## Workflows

| Workflow | Doel |
|---|---|
| **Build en test** (`build-test.yml`) | Herkomst van de patches bewijzen; gepatchte build en referentiebuild (zoals nu op de server) compileren met GCC 8.5 in `almalinux:8`; upstream-unittests en Sieve-testsuite; functionele tests met de DirectAdmin-configuratie; CVE-regressietests (referentie vs. gepatcht); installatie- en rollbacktest; installatie-artifact met SBOM, provenance en checksums. |
| **Broninventarisatie** (`source-inventory.yml`) | Debian-bron, upstream-tarballs en DirectAdmin CustomBuild ophalen en cryptografisch verifiëren; Debian-reeks proefsgewijs toepassen. |
| **Security-watch** (`security-watch.yml`) | Twee keer per week: nieuwe Debian-revisies, adviezen, upstream-releases, CVE's, wijzigingen bij DirectAdmin en het einde van de Debian-ondersteuning. Maakt GitHub-issues; neemt zelf niets op. |

Het installatie-artifact staat bij een groene run van *Build en test*
(Actions → run → Artifacts): `dovecot-2.4.1-4-da8-security.1-el8.x86_64`.

## Structuur

```
sources/             vastgelegde versies, checksums en vertrouwensankers
patches/             debian/ (byte-identiek), directadmin/, tests/ (upstream-fixes voor de
                     testsuite, geen productcode), series, excluded.txt, SHA256SUMS
build/               build.env (revisie, image, configure-opties) en pakketlijsten
directadmin/         DirectAdmin 1.717 CustomBuild-configuratie (alleen voor tests)
scripts/             ophalen/verifiëren, patches, build, inventaris, rapportage, watch
tests/               functionele tests, CVE-regressietests, rollbacktest
security/            cves.json (CVE-data), patch-upstream-match.json, watch-baseline.json
docs/                documentatie (zie hieronder)
```

## Documentatie

- `docs/cve-matrix.md`, `docs/patches.md`: CVE's en patches (gegenereerd)
- `docs/resterende-risicos.md`: wat nog openstaat
- `docs/herkomst-en-verificatie.md`, `docs/supply-chain.md`: bronnen, vertrouwensketen, CI-beveiliging
- `docs/versie-aanduiding.md`: waarom `+da8-security.N` in de revisie
- `docs/installatievereisten.md`, `docs/installatie-concept.md`, `docs/rollback.md`
- `docs/directadmin-integratie.md`: CustomBuild, voorkomen van stil overschrijven, terug naar officieel
- `docs/onderhoud.md`: Security-watch en het opnemen van nieuwe backports

## Afspraken

- Geen wijzigingen aan, of verbindingen met, de productieserver vanuit dit
  project.
- Geen productiewachtwoorden, -sleutels, -certificaten of -configuratie in
  deze repository; tests gebruiken alleen synthetische accounts en
  testcertificaten.
- Nieuwe patches alleen via een pull request met review en een volledig
  groene *Build en test*.
- De repository blijft voorlopig privé.
