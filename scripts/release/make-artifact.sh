#!/usr/bin/env bash
# Stelt het installatie-artifact samen direct na de build, zodat alle tests
# (ook de VM-tests met de installatiescripts) precies dit bestand gebruiken
# en het opgeleverde artifact byte-identiek is aan het geteste.
#
#   <ART>.tar.gz
#     <ART>/stage/...                  bestanden zoals ze onder / komen (uit de build)
#     <ART>/file-list.txt, file-sha256sums.txt
#     <ART>/artifact.json              versie, eisen, inhoud
#     <ART>/deploy/...                 preflight-, installatie-, rollback- en bewakingsscripts
#     <ART>/LEESMIJ.md
#   <ART>.tar.gz.sha256
#
# Gebruik: make-artifact.sh <repo-root> <build-patched> <uitvoermap>
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; BP="$(cd "$2" && pwd)"; OUT="$3"
. "$ROOT/build/build.env"
. "$ROOT/sources/upstream.env"
. "$ROOT/directadmin/pin.env"
. "$ROOT/tests/vm/versions.env"
. "$ROOT/scripts/lib/annotate.sh"
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH
ART="dovecot-${DOVECOT_VERSION}-${BUILD_REVISION}-el8.x86_64"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
A="$W/$ART"; mkdir -p "$A"

grep -q "+${BUILD_REVISION}" "$BP/dovecot-version.txt" \
  || { annotate error "Artifact" "build-uitvoer heeft niet revisie ${BUILD_REVISION}"; exit 1; }
tar -xzf "$BP/stage.tar.gz" -C "$A"
[ -x "$A/stage/usr/sbin/dovecot" ] || { annotate error "Artifact" "stage bevat geen usr/sbin/dovecot"; exit 1; }
( cd "$A/stage" && sha256sum -c --quiet "$BP/file-sha256sums.txt" ) \
  || { annotate error "Artifact" "stage komt niet overeen met het manifest van de build"; exit 1; }
cp "$BP/file-list.txt" "$BP/file-sha256sums.txt" "$A/"
mkdir -p "$A/deploy"
cp -a "$ROOT/deploy/." "$A/deploy/"
find "$A/deploy" \( -name '__pycache__' -o -name '*.pyc' \) -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$A/deploy"
chmod 755 "$A"/deploy/*.sh

# Externe sonames (niet uit de build zelf) en de hoogste glibc-symboolversie.
python3 -I - "$A/stage" "$A/artifact.json" "$BP" "$ROOT" <<'PY'
import json, os, re, subprocess, sys
stage, out, bp, root = sys.argv[1:5]
def env(p):
    d = {}
    for l in open(p, encoding="utf-8"):
        m = re.match(r'^([A-Z0-9_]+)=(.*)$', l.strip())
        if m: d[m.group(1)] = m.group(2).strip('"')
    return d
be = env(os.path.join(root, "build/build.env")); da = env(os.path.join(root, "directadmin/pin.env"))
vm = env(os.path.join(root, "tests/vm/versions.env"))
needed, provided, glibc = set(), set(), []
for dp, dns, fns in os.walk(stage):
    for fn in fns:
        p = os.path.join(dp, fn)
        if os.path.islink(p): continue
        with open(p, "rb") as f:
            if f.read(4) != b"\x7fELF": continue
        d = subprocess.run(["readelf", "-dW", p], stdout=subprocess.PIPE, universal_newlines=True).stdout
        needed.update(re.findall(r'\(NEEDED\)\s+Shared library: \[([^\]]+)\]', d))
        provided.update(re.findall(r'\(SONAME\)\s+Library soname: \[([^\]]+)\]', d))
        provided.add(fn)
        v = subprocess.run(["readelf", "-VW", p], stdout=subprocess.PIPE, universal_newlines=True).stdout
        glibc += re.findall(r'GLIBC_(\d+(?:\.\d+)+)', v)
version = open(os.path.join(bp, "dovecot-version.txt")).read().strip()
ref = version.replace("+" + be["BUILD_REVISION"], "")
bo = {}
for l in open(os.path.join(bp, "build-options.txt"), encoding="utf-8"):
    if ":" in l:
        k, v = l.split(":", 1); bo[k.strip()] = sorted(v.split())
libs = [os.path.relpath(dp, stage) for dp, _, fs in os.walk(stage) if "libdovecot.so.0" in fs]
if len(libs) != 1:
    sys.exit("libdovecot.so.0 niet precies één keer in de stage: %s" % libs)
libdir = libs[0]
mods = sorted(os.path.relpath(os.path.join(dp, f), os.path.join(stage, libdir))
              for dp, _, fs in os.walk(os.path.join(stage, libdir)) for f in fs if f.endswith(".so"))
# De bronarchieven waaruit deze build is gemaakt (ondertekende releases;
# scripts/fetch-upstream.sh). De preflight vergelijkt ze met de archieven in
# de cache van CustomBuild: de invoer voor herstelstap 3 in docs/rollback.md.
lock = dict((l.split()[1], l.split()[0]) for l in open(os.path.join(root, "sources/sha256sums.lock"), encoding="utf-8") if len(l.split()) == 2)
src = dict((os.path.basename(l.split()[1].lstrip("*")), l.split()[0])
           for l in open(os.path.join(bp, "source-sha256sums.txt"), encoding="utf-8") if len(l.split()) == 2)
if len(src) != 2 or any(lock.get(k) != v for k, v in src.items()):
    sys.exit("source-sha256sums.txt van de build komt niet overeen met sources/sha256sums.lock: %s" % sorted(src))
key = lambda s: tuple(int(x) for x in s.split("."))
meta = {
  "naam": os.path.basename(os.path.dirname(stage)),
  "versie": version, "revisie": be["BUILD_REVISION"], "referentieversies": [ref],
  "build_options": bo, "libdir": libdir, "modules": mods,
  "systeembibliotheken": sorted(needed - provided),
  "eisen": {"os": "AlmaLinux 8 x86_64", "glibc_min": max(glibc, key=key) if glibc else None, "openssl": "1.1.1"},
  "getest_met": {"directadmin": da["DA_VERSION"], "exim": vm["EXIM_VERSION"], "roundcube": vm["ROUNDCUBE_VERSION"]},
  "fts": any("fts_flatcurve" in m for m in mods),
  "bronarchieven": src,
  "bron": {"repository": os.environ.get("GITHUB_REPOSITORY", ""), "commit": os.environ.get("GITHUB_SHA", ""),
           "run": os.environ.get("GITHUB_RUN_ID", "")},
}
ts = os.path.join(root, "deploy/tested-settings.txt")
if os.path.exists(ts):
    meta["geteste_instellingen"] = sorted(l.strip() for l in open(ts, encoding="utf-8") if l.strip() and not l.startswith("#"))
json.dump(meta, open(out, "w", encoding="utf-8"), indent=1, sort_keys=True, ensure_ascii=False)
print(json.dumps({k: meta[k] for k in ("versie", "referentieversies", "systeembibliotheken", "eisen", "fts", "bronarchieven")}, indent=1, ensure_ascii=False))
PY

cat > "$A/LEESMIJ.md" <<LEES
# ${ART}

**Niet-officiële beveiligingsbuild.** Geen release van DirectAdmin of van
Dovecot/Open-Xchange: Dovecot ${DOVECOT_VERSION} en Pigeonhole
${PIGEONHOLE_VERSION}, gecompileerd met de DirectAdmin-opties, plus de
Debian-beveiligingsbackports. Versie-uitvoer: \`$(cat "$BP/dovecot-version.txt")\`.

- \`stage/\`: de bestanden zoals ze onder \`/\` komen (geen /etc).
- \`file-list.txt\`, \`file-sha256sums.txt\`, \`artifact.json\`: inhoud en eisen.
- \`deploy/\`: \`preflight-da8.sh\` (alleen lezen), \`install-da8-security.sh\`
  (standaard dry-run), \`rollback-da8-security.sh\`, \`monitor-da8-security.sh\`.
  Gebruik: \`deploy/LEESMIJ.md\`.

Installeer dit alleen met expliciete toestemming van de eigenaar en na de
controles in docs/productie-gereedheid.md van de repository.
LEES
tar -C "$W" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" -cf - "$ART" \
  | gzip -n -9 > "$OUT/$ART.tar.gz"
( cd "$OUT" && sha256sum "$ART.tar.gz" > "$ART.tar.gz.sha256" )
cat "$OUT/$ART.tar.gz.sha256"
echo "artifact=$ART" >> "${GITHUB_OUTPUT:-/dev/null}"
echo "sha256=$(cut -d' ' -f1 "$OUT/$ART.tar.gz.sha256")" >> "${GITHUB_OUTPUT:-/dev/null}"
