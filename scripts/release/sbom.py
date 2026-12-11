#!/usr/bin/env python3
"""Maakt een CycloneDX 1.5 SBOM (JSON) voor de gepatchte build.

Bevat: Dovecot en Pigeonhole met herkomst (upstream-tarball, SHA-256) en
pedigree (elke toegepaste patch met de CVE's die hij oplost), de runtime-
afhankelijkheden (RPM's uit de testcontainer) en de bouwtoolchain.
Gebruik: sbom.py <repo-root> <build-uitvoer> <test-uitvoer> <uitvoerbestand> <bom-serial-seed>
"""
import hashlib
import json
import os
import re
import sys
import uuid

root, build, test, outfile, seed = sys.argv[1:6]


def envfile(p):
    d = {}
    for l in open(p, encoding="utf-8"):
        m = re.match(r'^([A-Z0-9_]+)=(.*)$', l.strip())
        if m:
            d[m.group(1)] = m.group(2).strip('"')
    return d


up = envfile(os.path.join(root, "sources/upstream.env"))
deb = envfile(os.path.join(root, "sources/debian.env"))
be = envfile(os.path.join(root, "build/build.env"))
cves = json.load(open(os.path.join(root, "security/cves.json"), encoding="utf-8"))
lock = dict((l.split()[1], l.split()[0]) for l in open(os.path.join(root, "sources/sha256sums.lock"), encoding="utf-8") if l.strip())
series = [l.strip() for l in open(os.path.join(root, "patches/series"), encoding="utf-8") if l.strip() and not l.startswith("#")]
psums = dict((l.split()[1], l.split()[0]) for l in open(os.path.join(root, "patches/SHA256SUMS"), encoding="utf-8") if l.strip())
patch_cves = {}
for c in cves["opgelost"]:
    for p in c["patches"]:
        patch_cves.setdefault(p, []).append(c["cve"])


# Patches die niet in deze repository staan: de licentie van DirectAdmin staat
# geen kopieën toe, dus de build haalt ze uit het vastgezette DirectAdmin-pakket
# (directadmin/pin.env; inhoud gecontroleerd tegen patches/SHA256SUMS). Per
# patch staat hier welk onderdeel ze wijzigt en waar ze in het pakket staat.
# Een nieuwe externe patch zonder vermelding laat deze stap falen.
EXTERNAL = {"directadmin/dovecot-log-pid.patch": ("dovecot", "custombuild/patches/dovecot-log-pid.patch")}
da = envfile(os.path.join(root, "directadmin/pin.env"))


def touches_pigeonhole(p):
    if p in EXTERNAL:
        return EXTERNAL[p][0] == "dovecot-pigeonhole"
    txt = open(os.path.join(root, "patches", p), errors="replace", encoding="utf-8").read()
    return bool(re.search(r'^\+\+\+ [^/\s]+/pigeonhole/', txt, re.M))


def patch_url(p):
    if p in EXTERNAL:
        return "%s/directadmin_%s_linux_amd64.tar.gz#%s" % (da["DA_DOWNLOAD_BASE"], da["DA_COMMIT"], EXTERNAL[p][1])
    return "patches/" + p


def patch_entry(p):
    e = {"type": "backport" if p.startswith(("debian/", "upstream/")) else "unofficial",
         "diff": {"url": patch_url(p), "text": {"content": psums[p], "contentType": "text/plain"}}}
    r = [{"type": "security", "id": c, "source": {"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/" + c}}
         for c in patch_cves.get(p, [])]
    if r:
        e["resolves"] = r
    return e


rev = be["BUILD_REVISION"]
core_patches = [patch_entry(p) for p in series if not touches_pigeonhole(p)]
pig_patches = [patch_entry(p) for p in series if touches_pigeonhole(p)]

comps = [
    {"type": "application", "bom-ref": "dovecot", "name": "dovecot", "version": "%s+%s" % (up["DOVECOT_VERSION"], rev),
     "supplier": {"name": "Eigen build (niet officieel)"},
     "licenses": [{"license": {"id": "LGPL-2.1-only"}}, {"license": {"id": "MIT"}}],
     "pedigree": {"ancestors": [{"type": "application", "name": "dovecot", "version": up["DOVECOT_VERSION"],
                                 "purl": "pkg:generic/dovecot@%s?download_url=%s" % (up["DOVECOT_VERSION"], up["DOVECOT_URL"]),
                                 "hashes": [{"alg": "SHA-256", "content": lock[up["DOVECOT_TARBALL"]]}],
                                 "externalReferences": [{"type": "vcs", "url": "https://github.com/dovecot/core/commit/" + up["DOVECOT_GIT_COMMIT"]}]}],
                  "patches": core_patches,
                  "notes": "Beveiligingsbackports uit Debian %s (%s)" % (deb["DEBIAN_VERSION"], deb["DEBIAN_ADVISORY"])}},
    {"type": "application", "bom-ref": "dovecot-pigeonhole", "name": "dovecot-pigeonhole", "version": "%s+%s" % (up["PIGEONHOLE_VERSION"], rev),
     "supplier": {"name": "Eigen build (niet officieel)"},
     "licenses": [{"license": {"id": "LGPL-2.1-only"}}],
     "pedigree": {"ancestors": [{"type": "application", "name": "dovecot-pigeonhole", "version": up["PIGEONHOLE_VERSION"],
                                 "purl": "pkg:generic/dovecot-pigeonhole@%s?download_url=%s" % (up["PIGEONHOLE_VERSION"], up["PIGEONHOLE_URL"]),
                                 "hashes": [{"alg": "SHA-256", "content": lock[up["PIGEONHOLE_TARBALL"]]}],
                                 "externalReferences": [{"type": "vcs", "url": "https://github.com/dovecot/pigeonhole/commit/" + up["PIGEONHOLE_GIT_COMMIT"]}]}],
                  "patches": pig_patches}},
]
deps = []
rp = os.path.join(test, "runtime-packages.txt")
if os.path.exists(rp):
    for l in open(rp, encoding="utf-8"):
        nevra = l.strip()
        m = re.match(r'^(.+)-([^-]+)-([^-]+)\.([^.]+)$', nevra)
        if not m:
            continue
        n, v, r, a = m.groups()
        ref = "rpm:" + nevra
        comps.append({"type": "library", "bom-ref": ref, "name": n, "version": "%s-%s" % (v, r),
                      "purl": "pkg:rpm/almalinux/%s@%s-%s?arch=%s&distro=almalinux-8" % (n, v, r, a), "scope": "required"})
        deps.append(ref)
tools = []
for l in open(os.path.join(build, "toolchain.txt"), encoding="utf-8"):
    k, _, v = l.partition(":")
    tools.append({"type": "application", "name": k.strip(), "version": v.strip()})

stage_sha = hashlib.sha256(open(os.path.join(build, "stage.tar.gz"), "rb").read()).hexdigest()
bom = {
    "bomFormat": "CycloneDX", "specVersion": "1.5",
    "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, seed)),
    "version": 1,
    "metadata": {
        "component": {"type": "application", "bom-ref": "artifact", "name": "dovecot-da8-security",
                      "version": "%s-%s" % (up["DOVECOT_VERSION"], rev),
                      "hashes": [{"alg": "SHA-256", "content": stage_sha}],
                      "description": "Niet-officiële beveiligingsbuild van Dovecot/Pigeonhole 2.4.1-4 voor DirectAdmin op AlmaLinux 8"},
        "tools": {"components": tools},
        "properties": [{"name": "build:image", "value": be["BUILD_IMAGE"]},
                       {"name": "build:configure", "value": be["DA_CONFIGURE_ARGS"]},
                       {"name": "debian:version", "value": deb["DEBIAN_VERSION"]}],
    },
    "components": comps,
    "dependencies": [{"ref": "artifact", "dependsOn": ["dovecot", "dovecot-pigeonhole"]},
                     {"ref": "dovecot", "dependsOn": deps},
                     {"ref": "dovecot-pigeonhole", "dependsOn": ["dovecot"]}],
}
json.dump(bom, open(outfile, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print("SBOM: %d componenten, %d core-patches, %d pigeonhole-patches" % (len(comps), len(core_patches), len(pig_patches)))
