#!/usr/bin/env bash
# Stelt het gecontroleerde installatie-artifact samen uit de uitvoer van de
# CI-jobs. Bouwt niets opnieuw: de binaries komen ongewijzigd uit de build-job
# (stage.tar.gz) en worden alleen herverpakt met rapporten en checksums.
#
# Gebruik: package.sh <repo-root> <build-patched> <test-patched> <test-vanilla>
#                     <rollback> <provenance> <uitvoermap>
#
# Uitvoer (<uitvoermap>):
#   <ART>.tar.gz                                    installatie-artifact
#       <ART>/stage/...                             bestanden zoals ze onder / komen
#       <ART>/file-list.txt, file-sha256sums.txt    manifest
#       <ART>/LEESMIJ.md, <ART>/reports/...         rapporten
#   custombuild-dovecot-<v>.tar.gz                  gepatchte bron (integratievariant B)
#   custombuild-dovecot-pigeonhole-<v>.tar.gz
#   sbom.cdx.json                                   CycloneDX 1.5
#   provenance.intoto.json                          SLSA v1-provenance (onondertekend)
#   reports/                                        dezelfde rapporten, los leesbaar
#   SHA256SUMS                                      over alle bovenstaande bestanden
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; BP="$(cd "$2" && pwd)"; TP="$(cd "$3" && pwd)"; TV="$(cd "$4" && pwd)"
RB="$(cd "$5" && pwd)"; PROV="$(cd "$6" && pwd)"; OUT="$7"
. "$ROOT/build/build.env"
. "$ROOT/sources/upstream.env"
. "$ROOT/scripts/lib/annotate.sh"
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH
ART="dovecot-${DOVECOT_VERSION}-${BUILD_REVISION}-el8.x86_64"
rm -rf "$OUT"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

# 1. De build moet de gepatchte build zijn met de verwachte revisie: zowel
#    volgens de build-job als volgens de geïnstalleerde binary in de testjob.
for f in "$BP/dovecot-version.txt" "$TP/dovecot-version.txt"; do
  grep -q "+${BUILD_REVISION}" "$f" 2>/dev/null || {
    annotate error "Artifact" "$(basename "$(dirname "$f")"): versie-uitvoer mist revisie ${BUILD_REVISION}: $(head -c 200 "$f" 2>/dev/null)"
    exit 1; }
done

# 2. Rapporten verzamelen.
R="$OUT/reports"; mkdir -p "$R/build" "$R/tests" "$R/rollback" "$R/herkomst"
python3 -I "$ROOT/scripts/release/report.py" "$ROOT" "$BP" "$TP" "$TV" "$RB" "$PROV" "$R" \
  || { annotate error "Artifact" "niet alle controles zijn geslaagd; geen artifact"; exit 1; }
cp "$ROOT/docs/cve-matrix.md" "$ROOT/docs/patches.md" "$ROOT/security/cves.json" "$R/"
cp "$ROOT/patches/series" "$R/patches-series.txt"
cp "$ROOT/patches/excluded.txt" "$R/patches-uitgesloten.txt"
for f in toolchain.txt build-packages.tsv configure-summary-core.txt revision.diff dovecot-version.txt test-patches.txt \
         flaky-tests.txt known-upstream-failures.txt \
         source-verification.md source-sha256sums.txt upstream-version-files.txt compiler-warnings-core.count; do
  [ -f "$BP/$f" ] && cp "$BP/$f" "$R/build/"
done
[ -f "$BP/patch-logs/applied.tsv" ] && cp "$BP/patch-logs/applied.tsv" "$R/build/patches-toegepast.tsv"
for f in check-core.log check-pigeonhole.log test-pigeonhole-plugins.log; do
  [ -f "$BP/logs/$f" ] && xz -9e -T1 -c "$BP/logs/$f" > "$R/build/$f.xz"
done
for f in functional-results.md functional-results.json cve-results-patched.json runtime-ldd.txt \
         runtime-libs.txt runtime-packages.txt doveconf-n.txt build-options.txt listening.txt; do
  [ -f "$TP/$f" ] && cp "$TP/$f" "$R/tests/"
done
[ -f "$TV/cve-results-vanilla.json" ] && cp "$TV/cve-results-vanilla.json" "$R/tests/"
for f in version-before.txt version-patched.txt version-after.txt doveconf-diff-install.txt errors.txt index-warnings.txt; do
  [ -f "$RB/$f" ] && cp "$RB/$f" "$R/rollback/"
done
for f in verification.md patches.md patch-provenance.txt; do
  [ -f "$PROV/$f" ] && cp "$PROV/$f" "$R/herkomst/debian-$f"
done

# 3. SBOM (CycloneDX 1.5) met pedigree: upstream-bron + elke patch + CVE's.
python3 -I "$ROOT/scripts/release/sbom.py" "$ROOT" "$BP" "$TP" "$OUT/sbom.cdx.json" \
  "urn:dovecot-da8:${DOVECOT_VERSION}+${BUILD_REVISION}:${GITHUB_SHA:-lokaal}"
cp "$OUT/sbom.cdx.json" "$R/"

# 4. Installatie-artifact.
A="$W/$ART"; mkdir -p "$A"
tar -xzf "$BP/stage.tar.gz" -C "$A"
[ -x "$A/stage/usr/sbin/dovecot" ] || { annotate error "Artifact" "stage bevat geen usr/sbin/dovecot"; exit 1; }
( cd "$A/stage" && sha256sum -c --quiet "$BP/file-sha256sums.txt" ) \
  || { annotate error "Artifact" "stage komt niet overeen met het manifest van de build"; exit 1; }
cp "$BP/file-list.txt" "$BP/file-sha256sums.txt" "$A/"
cp -a "$R" "$A/reports"
cat > "$A/LEESMIJ.md" <<EOF
# ${ART}

**Niet-officiële beveiligingsbuild.** Dit is geen release van DirectAdmin of
van Dovecot/Open-Xchange. Het is Dovecot ${DOVECOT_VERSION} en Pigeonhole
${PIGEONHOLE_VERSION}, ongewijzigd gecompileerd met de DirectAdmin-opties, plus
de officiële Debian-beveiligingsbackports uit $(sed -n 's/^DEBIAN_VERSION=//p' "$ROOT/sources/debian.env")
($(sed -n 's/^DEBIAN_ADVISORY=//p' "$ROOT/sources/debian.env")).

Versie-uitvoer: \`$(cat "$BP/dovecot-version.txt")\`

- \`stage/\`: de bestanden zoals ze onder \`/\` komen (geen /etc; de
  DirectAdmin-configuratie blijft ongemoeid).
- \`file-list.txt\`, \`file-sha256sums.txt\`: manifest.
- \`reports/\`: build- en testrapport, CVE-matrix, patchoverzicht, SBOM,
  toolchain, runtime-afhankelijkheden, rollbacktest.

Installeer dit **niet** zonder expliciete toestemming en niet zonder eerdere
validatie op een testserver. Volg \`docs/installatie-concept.md\` en houd
\`docs/rollback.md\` bij de hand.
EOF
tar -C "$W" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" -cf - "$ART" \
  | gzip -n -9 > "$OUT/$ART.tar.gz"

# 5. CustomBuild-bronpakketten (gepatchte bron) ongewijzigd doorgeven.
for t in "dovecot-${DOVECOT_VERSION}" "dovecot-pigeonhole-${PIGEONHOLE_VERSION}"; do
  cp "$BP/custombuild-$t.tar.gz" "$OUT/"
done

# 6. Onondertekende SLSA-provenance; de ondertekende variant is de GitHub-
#    attestatie (optioneel, zie docs/supply-chain.md).
python3 -I - "$ROOT" "$OUT" "$BP" "$PROV" <<'PY'
import hashlib, json, os, re, sys
root, out, bp, prov = sys.argv[1:5]
def env(p):
    d = {}
    for l in open(p, encoding="utf-8"):
        m = re.match(r'^([A-Z0-9_]+)=(.*)$', l.strip())
        if m: d[m.group(1)] = m.group(2).strip('"')
    return d
up = env(os.path.join(root, "sources/upstream.env")); be = env(os.path.join(root, "build/build.env"))
deb = env(os.path.join(root, "sources/debian.env"))
lock = dict((l.split()[1], l.split()[0]) for l in open(os.path.join(root, "sources/sha256sums.lock"), encoding="utf-8") if l.strip())
def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()
subj = [{"name": n, "digest": {"sha256": sha(os.path.join(out, n))}} for n in sorted(os.listdir(out))
        if os.path.isfile(os.path.join(out, n)) and n.endswith((".tar.gz", ".json")) and n != "provenance.intoto.json"]
srv = os.environ.get("GITHUB_SERVER_URL", "https://github.com"); repo = os.environ.get("GITHUB_REPOSITORY", "")
deps = [{"uri": "git+%s/%s@%s" % (srv, repo, os.environ.get("GITHUB_REF", "")), "digest": {"gitCommit": os.environ.get("GITHUB_SHA", "")}},
        {"uri": up["DOVECOT_URL"], "digest": {"sha256": lock[up["DOVECOT_TARBALL"]]}},
        {"uri": up["PIGEONHOLE_URL"], "digest": {"sha256": lock[up["PIGEONHOLE_TARBALL"]]}},
        {"uri": "pkg:docker/almalinux@" + be["BUILD_IMAGE"].split("@", 1)[1], "digest": {"sha256": be["BUILD_IMAGE"].split("sha256:", 1)[1]}},
        {"uri": "patches/SHA256SUMS", "digest": {"sha256": sha(os.path.join(root, "patches/SHA256SUMS"))}},
        {"uri": "debian:%s %s" % (deb["DEBIAN_SOURCE_PACKAGE"], deb["DEBIAN_VERSION"]), "annotations": {"advisory": deb["DEBIAN_ADVISORY"]}}]
stmt = {"_type": "https://in-toto.io/Statement/v1", "subject": subj,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {"buildDefinition": {
            "buildType": "https://actions.github.io/buildtypes/workflow/v1",
            "externalParameters": {"workflow": {"ref": os.environ.get("GITHUB_REF", ""), "repository": "%s/%s" % (srv, repo),
                                                "path": ".github/workflows/build-test.yml"}},
            "internalParameters": {"github": {"event_name": os.environ.get("GITHUB_EVENT_NAME", ""),
                                              "runner_environment": os.environ.get("RUNNER_ENVIRONMENT", "")},
                                   "configure": be["DA_CONFIGURE_ARGS"], "revision": be["BUILD_REVISION"]},
            "resolvedDependencies": deps},
            "runDetails": {"builder": {"id": "%s/%s/.github/workflows/build-test.yml@%s" % (srv, repo, os.environ.get("GITHUB_REF", ""))},
                           "metadata": {"invocationId": "%s/%s/actions/runs/%s/attempts/%s" % (
                               srv, repo, os.environ.get("GITHUB_RUN_ID", ""), os.environ.get("GITHUB_RUN_ATTEMPT", ""))}}}}
json.dump(stmt, open(os.path.join(out, "provenance.intoto.json"), "w", encoding="utf-8"), indent=1)
PY

# 7. Checksums over alles.
( cd "$OUT" && find . -type f -printf '%P\n' | sort | xargs -d '\n' sha256sum > "$W/SHA256SUMS" )
mv "$W/SHA256SUMS" "$OUT/SHA256SUMS"
( cd "$OUT" && sha256sum -c --quiet SHA256SUMS )
echo "Artifact gereed: $OUT/$ART.tar.gz"
grep -E "\.tar\.gz|\.json$" "$OUT/SHA256SUMS" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
