# Bouwketen en supply-chain-maatregelen

Dit project levert software voor een productie-mailserver. Elke schakel van
bron tot artifact is controleerbaar; waar een schakel niet cryptografisch te
controleren is, staat dat hieronder expliciet.

## 1. Bronnen

| Bron | Controle | Sterkte |
|---|---|---|
| Upstream-tarballs Dovecot en Pigeonhole 2.4.1-4 (dovecot.org) | OpenPGP-handtekening (`.sig`) met sleutel `EF0882079FD4ED32BF8B23B2A1B09EF84EDC5219`; het sleutelbestand zelf is vastgezet op SHA-512 (onafhankelijk bevestigd via Gentoo). Daarnaast SHA-512 tegen Alpine aports en SHA-256 tegen `sources/sha256sums.lock`. | Cryptografisch, drie onafhankelijke ankers |
| Debian-beveiligingspatches (`1:2.4.1+dfsg1-6+deb13u7`) | apt met de archiefsleutels uit het vastgezette `debian:trixie`-image → `InRelease` → `Sources` → `.dsc` → `dpkg-source --require-valid-signature` met de handtekening van de uploader (debian-keyring). Elke CI-run controleert dat `patches/debian/*` byte-identiek is aan die bron. | Cryptografisch |
| DirectAdmin-patch en -configuratie | Tijdens build en test opgehaald via TLS van `download.directadmin.com` (vastgezette versie in `directadmin/pin.env`); SHA-256 van het pakket en van elk gebruikt bestand vastgelegd (`directadmin/SHA256SUMS`). Niet in de repository (licentie). DirectAdmin publiceert geen handtekeningen. | Alleen TLS + vastgelegde checksums |

Details en checksums: `docs/herkomst-en-verificatie.md`.

Alleen voor de tests in de tijdelijke VM's (komen niet in het artifact):

| Bron | Controle |
|---|---|
| AlmaLinux 8 GenericCloud-image (`tests/vm/versions.env`) | `CHECKSUM` met OpenPGP-handtekening van de AlmaLinux 8-sleutel (vingerafdruk vastgezet) en daarnaast de vastgezette SHA-256 van het image |
| Exim 4.100.3 (bron) | OpenPGP-handtekening van de Exim-onderhouders (sleutel-ID vastgezet) en vastgezette SHA-256 |
| Roundcube 1.7.7 (complete-tarball) | OpenPGP-handtekening "Roundcube Developers" (sleutel-ID vastgezet) en vastgezette SHA-256 |
| PHP, httpd en overige RPM's in de VM | Officiële AlmaLinux 8-repositories met `gpgcheck=1` (gecontroleerd vóór de installatie) |
| MariaDB 10.6 Community in de VM (DA01 gebruikt 10.6 Enterprise) | Officiële repository van MariaDB met `gpgcheck=1`; de sleutel wordt alleen gebruikt als de vingerafdruk gelijk is aan de vastgezette waarde in `tests/vm/versions.env`. Lukt dat niet, dan valt de test terug op AppStream en meldt dat als afwijking |
| Container-images voor de belastingtest en de ABI-controle | Hetzelfde vastgezette `almalinux`-digest als de build |
| QEMU, libabigail (`abidiff`) en GnuPG op de runner | Ubuntu-archief via `apt` (ondertekende archiefmetadata); bronnen van derden op de runner-image worden niet gebruikt (`scripts/lib/apt.sh`) |

## 2. Bouwomgeving

- Containers vastgezet op digest: `almalinux@sha256:768bedc3…0342` (build,
  test, verpakking) en `debian@sha256:3cda3ca4…fba2` (Debian-verificatie).
- Pakketten alleen uit de officiële AlmaLinux 8-repositories (BaseOS,
  AppStream, PowerTools); geen EPEL of externe repo's. De workflow controleert
  dat `gpgcheck=1` overal aan staat, vóór en na de installatie.
- De toolchain wordt afgedwongen: GCC 8.5.0, PCRE2 10.32, AlmaLinux 8. De
  exacte pakketversies (met RPM-handtekening) staan per build in
  `reports/build/build-packages.tsv`.
- Er wordt geen extern script uitgevoerd (geen `curl | sh`); alleen scripts uit
  deze repository.
- Compileren gebeurt als niet-root-gebruiker. Beveiligingsopties van de
  compiler zijn niet verlaagd (`-fstack-protector-strong`,
  `-D_FORTIFY_SOURCE=2` volgens de configure-uitvoer).
- Patches worden toegepast met `--fuzz=0`; elke afwijking, elk `.rej`- of
  `.orig`-bestand en elke mislukte upstream-test laat de build falen.

## 3. GitHub Actions

| Maatregel | Invulling |
|---|---|
| Alleen tijdelijke GitHub-hosted runners | `ubuntu-24.04`; geen self-hosted runners |
| Minimale rechten | Standaard `contents: read`. De jobs die build-artifacts van een eerdere run kunnen hergebruiken (artifact, VM-tests, ABI, belasting) krijgen daarnaast alleen `actions: read`. Alleen de optionele attestatiejob krijgt `id-token: write` + `attestations: write`; alleen de rapportjob van de Security-watch krijgt `issues: write`. |
| Pull requests van buiten | Draaien met het leestoken van `pull_request`, zonder secrets en zonder schrijfrechten; de attestatiejob draait nooit bij een pull request. Een release voor productie is altijd een handmatige stap van de eigenaar. |
| Geen secrets | Er worden geen secrets gebruikt; `persist-credentials: false` bij elke checkout. |
| Geen onvertrouwde triggers | Geen `pull_request_target`; geen `workflow_run`. |
| Actions vastgezet op commit-SHA | zie tabel hieronder |

| Action | Versie | Commit |
|---|---|---|
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| `actions/attest-build-provenance` | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` (gebruikt intern `actions/attest@508db95d…`, ook vastgezet) |

Bijwerken van een action of image: nieuwe tag opzoeken, de commit-SHA van de
tag verifiëren (`git ls-remote https://github.com/actions/<naam> refs/tags/<tag>`),
de wijzigingen tussen oude en nieuwe versie lezen, en via een pull request
aanpassen. Containerdigests idem (`docker buildx imagetools inspect`).

## 4. Uitvoer en verificatie

Elke geslaagde run van *Build en test* levert het artifact
`dovecot-2.4.1-4-da8-security.1-el8.x86_64` met:

- `SHA256SUMS` over alle bestanden; het manifest `file-sha256sums.txt` per
  geïnstalleerd bestand;
- `sbom.cdx.json`: CycloneDX 1.5 met de upstream-bron (hash, commit), elke
  toegepaste patch met de CVE's die hij oplost, de runtime-RPM's en de toolchain.
  De DirectAdmin-patch staat niet in de repository; de SBOM verwijst daarvoor
  naar het vastgezette DirectAdmin-pakket en vermeldt de SHA-256 van de patch;
- `provenance.intoto.json`: SLSA v1-provenance (in-toto statement),
  **onondertekend**: commit, workflow, run-id, bronnen en hashes;
- de rapporten (build, tests, CVE-regressie, rollback, herkomst).

De checksums staan ook in het CI-log en de job-samenvatting, zodat een later
gedownload artifact daartegen te controleren is.

### Ondertekende attestaties

De job *Artifact-attestatie* maakt met `actions/attest-build-provenance` een
door Sigstore ondertekende SLSA-attestatie van de op te leveren bestanden:
het installatie-artifact, de twee CustomBuild-bronpakketten, de SBOM en
`provenance.intoto.json`. De losse rapporten in `reports/` zitten ook in het
installatie-artifact en vallen daarmee onder dezelfde attestatie.
De eigenaar heeft op 11 december 2026 besloten de repository openbaar te
maken. Zolang de repository openbaar is, draait deze job automatisch bij
builds van `main` en bij handmatige runs, niet bij pull requests. De
attestatie komt met de naam van de repository en de workflow in de openbare
Sigstore-transparantielog (Rekor).

Wordt de repository weer privé, dan slaat de workflow de job vanzelf over:
artifact-attestaties voor private repositories vereisen GitHub Enterprise
Cloud. Met de repository-variabele `ENABLE_ATTESTATION` = `true` (Settings →
Secrets and variables → Actions → Variables) is de job dan toch aan te
zetten. Verifiëren:

```sh
gh attestation verify dovecot-2.4.1-4-da8-security.1-el8.x86_64.tar.gz \
  --repo rvdbee/Dovecot-AlmaLinux8-Security
```

## 5. Aanbevolen repository-instellingen (handmatig in GitHub)

- Settings → Actions → General: *Workflow permissions* op "Read repository
  contents"; *Allow … actions* beperken tot GitHub-eigen actions; en, indien
  beschikbaar, "Require actions to be pinned to a full-length commit SHA".
- Branch-bescherming of een ruleset op `main`: wijzigingen alleen via pull
  request met review, verplichte status *Build en test*, geen force-push.
- Tweestapsverificatie op het GitHub-account.
- Omdat de repository openbaar is: onder Settings → Actions → General bij de
  goedkeuring van workflows uit forks "Require approval for all external
  contributors" kiezen, en in de beveiligingsinstellingen van de repository
  secret scanning en push protection aanzetten (gratis voor openbare
  repositories). Workflows uit forks krijgen hier hoe dan ook een token
  met alleen leesrechten en geen secrets: de workflows gebruiken `pull_request`
  en nooit `pull_request_target`.

## 6. Licenties

| Onderdeel | Licentie | Gevolg voor deze repository |
|---|---|---|
| Dovecot | LGPL-2.1 en MIT (zie `COPYING` in de upstream-tarball) | Build-artifacts van een openbare repository zijn door iedereen met een GitHub-account te downloaden; dat geldt als verspreiding. De LGPL vraagt dan dat bron en wijzigingen beschikbaar zijn: de patches staan in deze repository, de upstream-bron is met commit en hash vastgelegd, en de gepatchte bron zit als CustomBuild-bronpakket in elk artifact. |
| Pigeonhole | LGPL-2.1 | Idem. |
| Debian-patches | Licentie van het upstream-bestand dat ze wijzigen (`debian/copyright` in het Debian-bronpakket) | Ongewijzigd overgenomen, met herkomstbewijs. |
| Upstream-fix 58b051c84 | Dovecot-licentie | Letterlijk de upstream-commit. |
| DirectAdmin (CustomBuild-configuratie, `dovecot-log-pid.patch`) | Eigen licentie van DirectAdmin; geen open licentie | Zie hieronder. |
| Eigen scripts, workflows, tests en documentatie | MIT (`LICENSE`, copyright rvdbee; keuze eigenaar 11 december 2026) | Vrij te hergebruiken met behoud van de copyrightvermelding. |

**DirectAdmin-bestanden.** De licentieovereenkomst van DirectAdmin
(<https://directadmin.com/agreement.php>) zegt dat de gebruiker geen kopieën
van de software maakt of laat maken, behalve waar de overeenkomst of
DirectAdmin dat toestaat, en dat alle rechten bij DirectAdmin blijven. Voor
de CustomBuild-bestanden bestaat geen open licentie. Dat het pakket openbaar
te downloaden is, geeft geen recht om het verder te verspreiden. Daarom:

- staan er sinds 11 december 2026 geen DirectAdmin-bestanden meer in de
  repository; `scripts/directadmin/fetch.sh` haalt ze tijdens build en test
  op uit het officiële pakket en controleert de SHA-256 van het pakket en van
  elk bestand (`directadmin/pin.env`, `directadmin/SHA256SUMS`);
- worden ze nooit als workflow-artifact geüpload en komt hun inhoud niet in
  de logs; de broninventarisatie deelt alleen versieregels en checksums. De
  VM-integratietest gebruikt de Exim-configuratie en de Exim-`Makefile` uit
  hetzelfde pakket binnen de tijdelijke VM en logt alleen bestandsnamen,
  checksums, de afwijkingen die de test bewust maakt en de Exim-logs van de
  testberichten. Exim haalt in foutmeldingen soms een expansie uit
  `exim.conf` aan; zo'n aanhaling wordt vóór het loggen vervangen door
  `<expansie uit exim.conf weggelaten>`. Ook `doveconf -n` met
  de DirectAdmin-configuratie komt niet in logs of artifacts: alleen een
  vingerafdruk met de namen van de instellingen en een hash per waarde
  (`scripts/lib/conf_digest.py`), waarmee een beheerder de eigen server kan
  vergelijken met de geteste configuratie;
- bevat het binaire installatie-artifact wel het effect van
  `dovecot-log-pid.patch` (één regel: `LOG_PID` bij syslog), net als elke
  build die CustomBuild zelf maakt. Het CustomBuild-bronpakket in het
  artifact bevat die patch niet (CustomBuild past hem zelf toe);
- zijn op 11 december 2026, op verzoek van de eigenaar, alle CI-logs en
  -artifacts gewist waarin DirectAdmin-bestanden of een volledige weergave
  van de DirectAdmin-configuratie stonden: de broninventarisaties van vóór
  de verwijdering, de onderzoeksrun, en van de builds de functionele tests
  (`doveconf -n` in het log), de testrapporten, de rollbacktests, de
  ABI-controle en de opleverpakketten. Later die dag ook de logs van drie
  runs met een VM-integratietest en de artifacts van twee daarvan: in één
  haalde een Exim-foutmelding een expansie uit `exim.conf` aan (vóór de
  redactie hierboven), in twee toonde een diagnoseregel een
  lookup-specificatie uit `exim.conf`. Sindsdien
  drukt de diagnose alleen af wat op een witte lijst staat: vaste
  Exim-meldingen, router- en transportnamen, paden, foutcodes en
  bestandsrechten. De runs zelf en hun uitkomst per job zijn nog zichtbaar. Een nieuwe scan van alle overgebleven logs, ook van de
  base64-gecodeerde rapportbundels, vond daarna geen DirectAdmin-bestanden
  of configuratieweergaven meer;
- staan de eerdere kopieën nog in de Git-geschiedenis van vóór 11 december
  2026 (commits tot en met `c7e081a`). De eigenaar heeft ervoor gekozen die
  geschiedenis niet te herschrijven.

Dit is een feitelijke inventarisatie, geen juridisch advies. Wie zekerheid
wil over het gebruik van DirectAdmin-bestanden in een openbare repository,
kan DirectAdmin om toestemming vragen.
