# Bouwketen en supply-chain-maatregelen

Dit project levert software voor een productie-mailserver. Elke schakel van
bron tot artifact is controleerbaar; waar een schakel niet cryptografisch te
controleren is, staat dat hieronder expliciet.

## 1. Bronnen

| Bron | Controle | Sterkte |
|---|---|---|
| Upstream-tarballs Dovecot en Pigeonhole 2.4.1-4 (dovecot.org) | OpenPGP-handtekening (`.sig`) met sleutel `EF0882079FD4ED32BF8B23B2A1B09EF84EDC5219`; het sleutelbestand zelf is vastgezet op SHA-512 (onafhankelijk bevestigd via Gentoo). Daarnaast SHA-512 tegen Alpine aports en SHA-256 tegen `sources/sha256sums.lock`. | Cryptografisch, drie onafhankelijke ankers |
| Debian-beveiligingspatches (`1:2.4.1+dfsg1-6+deb13u7`) | apt met de archiefsleutels uit het vastgezette `debian:trixie`-image → `InRelease` → `Sources` → `.dsc` → `dpkg-source --require-valid-signature` met de handtekening van de uploader (debian-keyring). Elke CI-run controleert dat `patches/debian/*` byte-identiek is aan die bron. | Cryptografisch |
| DirectAdmin-patch en -configuratie | Download via TLS van `download.directadmin.com` (versie via DNS TXT `current-version.directadmin.com`), SHA-256 vastgelegd in `directadmin/custombuild-1.717/`. DirectAdmin publiceert geen handtekeningen. | Alleen TLS + vastgelegde checksum |

Details en checksums: `docs/herkomst-en-verificatie.md`.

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
| Minimale rechten | Standaard `contents: read`. Alleen de optionele attestatiejob krijgt `id-token: write` + `attestations: write`; alleen de rapportjob van de Security-watch krijgt `issues: write`. |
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
  toegepaste patch met de CVE's die hij oplost, de runtime-RPM's en de toolchain;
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

- Dovecot: LGPL-2.1 en MIT (zie `COPYING` in de upstream-tarball);
  Pigeonhole: LGPL-2.1. In een openbare repository zijn de build-artifacts
  door iedereen met een GitHub-account te downloaden; dat geldt als
  verspreiding. De LGPL vraagt dan dat bron en wijzigingen beschikbaar zijn:
  de patches staan in deze repository en de upstream-bron is met commit en
  hash vastgelegd.
- Debian-patches vallen onder de licentie van het upstream-bestand dat ze
  wijzigen (zie `debian/copyright` in het Debian-bronpakket).
- `dovecot-log-pid.patch` komt uit het DirectAdmin-pakket; het is een kleine
  wijziging aan Dovecot-code.
- `directadmin/custombuild-1.717/` bevat ongewijzigde bestanden uit het
  openbaar downloadbare DirectAdmin-pakket, alleen als referentie voor de
  tests. Het auteursrecht daarop ligt bij DirectAdmin.
- De scripts in deze repository hebben (nog) geen licentie. Anderen mogen ze
  daardoor wel bekijken, maar niet hergebruiken.
