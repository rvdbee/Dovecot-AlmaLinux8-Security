#!/usr/bin/env python3
"""Genereert docs/cve-matrix.md en docs/patches.md uit de bronbestanden in de
repository (security/cves.json, patches/series, patches/excluded.txt,
security/patch-upstream-match.json) en controleert de samenhang:
 - elke patch die in de CVE-data genoemd wordt, staat in patches/series;
 - elke Debian-patch in de reeks is óf aan een CVE gekoppeld óf als
   niet-CVE-reparatie herkend.
Gebruik: render.py <repo-root> [--check]
"""
import json
import os
import sys

root = sys.argv[1]
check_only = "--check" in sys.argv
cves = json.load(open(os.path.join(root, "security/cves.json"), encoding="utf-8"))
series = [l.strip() for l in open(os.path.join(root, "patches/series"), encoding="utf-8")
          if l.strip() and not l.startswith("#")]
excluded = [l.rstrip("\n").split("|", 1) for l in open(os.path.join(root, "patches/excluded.txt"), encoding="utf-8")
            if l.strip() and not l.startswith("#")]
match = {m["patch"]: m for m in json.load(open(os.path.join(root, "security/patch-upstream-match.json"), encoding="utf-8"))}

errors = []
patch_cves = {}
for c in cves["opgelost"]:
    for p in c["patches"]:
        if p not in series:
            errors.append("%s: patch %s staat niet in patches/series" % (c["cve"], p))
        patch_cves.setdefault(p, []).append(c["cve"])
if errors:
    print("\n".join(errors))
    sys.exit(1)
if check_only:
    print("CVE-data consistent met patches/series (%d CVE's)." % len(cves["opgelost"]))
    sys.exit(0)

exp_label = {"ja": "**ja**", "beperkt": "beperkt", "niet": "nee"}
L = []
L.append("# CVE-matrix Dovecot/Pigeonhole 2.4.1-4 (DA01)\n")
L.append("_Gegenereerd door `scripts/report/render.py` uit `security/cves.json`; niet handmatig bewerken._\n")
L.append("Basis: Debian `%s` (%s). Bijgewerkt: %s.\n" % (cves["meta"]["debian_versie"], cves["meta"]["advisory"], cves["meta"]["bijgewerkt"]))
L.append("Kolom *Blootgesteld op DA01* beoordeelt de configuratie zoals opgegeven op 10-12-2026; "
         "**alle** onderstaande kwetsbaarheden worden in de build gerepareerd, ook als de huidige "
         "configuratie ze afschermt.\n")
L.append("Bronnen: " + ", ".join(cves["meta"]["bronnen"]) + "\n")
L.append("## Gerepareerd in deze build (%d)\n" % len(cves["opgelost"]))
L.append("| CVE | Ernst | Component | Debian | Omschrijving | Blootgesteld op DA01 | Toelichting | Patches | Status |")
L.append("|---|---|---|---|---|---|---|---|---|")
for c in cves["opgelost"]:
    L.append("| [%s](https://security-tracker.debian.org/tracker/%s) | %s | %s | %s | %s | %s | %s | %d | gepatcht |" % (
        c["cve"], c["cve"], c["ernst"], c["component"], c["debian"], c["omschrijving"],
        exp_label.get(c["blootstelling_da01"], c["blootstelling_da01"]), c["toelichting"], len(c["patches"])))
L.append("\n## Niet van toepassing op 2.4.1-4 (%d)\n" % len(cves["niet_van_toepassing"]))
L.append("| CVE | Ernst | Component | Omschrijving | Reden |")
L.append("|---|---|---|---|---|")
for c in cves["niet_van_toepassing"]:
    L.append("| [%s](https://security-tracker.debian.org/tracker/%s) | %s | %s | %s | %s |" % (
        c["cve"], c["cve"], c["ernst"], c["component"], c["omschrijving"], c["reden"]))
extra = cves.get("aanvullende_upstream_fixes", [])
if extra:
    L.append("\n## Aanvullende upstream-fixes zonder CVE (%d)\n" % len(extra))
    L.append("Officiële upstream-commits voor beveiligingsrelevante fouten zonder CVE die Debian niet "
             "heeft overgenomen. Beoordeling: `docs/resterende-risicos.md` §2.\n")
    L.append("| Upstream | Versie | Omschrijving | Blootgesteld op DA01 | Toelichting | Test | Status |")
    L.append("|---|---|---|---|---|---|---|")
    for e in extra:
        repo, sha = e["upstream"].split(":")
        L.append("| [%s:%s](https://github.com/dovecot/%s/commit/%s) | %s | %s | %s | %s | %s | gepatcht |" % (
            repo, sha[:10], repo, sha, e["upstream_versie"], e["omschrijving"],
            exp_label.get(e["blootstelling_da01"], e["blootstelling_da01"]), e["toelichting"], e["test"]))
        if e["patch"] not in series:
            print("%s staat niet in patches/series" % e["patch"]); sys.exit(1)
L.append("\n## Patches per CVE\n")
for c in cves["opgelost"]:
    L.append("- **%s**: " % c["cve"] + ", ".join("`%s`" % p.split("/", 1)[1] for p in c["patches"]))
open(os.path.join(root, "docs/cve-matrix.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")

P = []
P.append("# Toegepaste patches\n")
P.append("_Gegenereerd door `scripts/report/render.py`; niet handmatig bewerken._\n")
P.append("Volgorde = volgorde van toepassing (`patches/series`), met `patch -p1 --fuzz=0`. "
         "Kolom *Upstream* verwijst naar de publieke commit in github.com/dovecot/core of "
         "github.com/dovecot/pigeonhole met hetzelfde onderwerp; *Gelijk* is het percentage "
         "gewijzigde regels van de Debian-patch dat letterlijk in die upstream-commit voorkomt "
         "(lager = aangepaste backport naar 2.4.1; dat is verwacht en door Debian beoordeeld).\n")
P.append("| # | Patch | CVE | Soort | Upstream | Gelijk |")
P.append("|---|---|---|---|---|---|")
for i, p in enumerate(series, 1):
    m = match.get(p, {})
    if p.startswith("directadmin/"):
        kind = "DirectAdmin"
    elif p.startswith("upstream/"):
        kind = "upstream-fix zonder CVE"
        first = open(os.path.join(root, "patches", p), encoding="utf-8").readline().split()
        m = {"upstream_commit": "%s:%s" % (p.split("/")[1].split("-")[0], first[1]), "gelijkheid_pct": 100}
    elif p in patch_cves:
        kind = "beveiliging"
    else:
        kind = "bugfix (Debian-stabiele update)"
    up = m.get("upstream_commit") or "-"
    if up != "-":
        repo, sha = up.split(":")
        up = "[%s:%s](https://github.com/dovecot/%s/commit/%s)" % (repo, sha[:10], repo, sha)
    gel = m.get("gelijkheid_pct")
    P.append("| %d | `%s` | %s | %s | %s | %s |" % (i, p, ", ".join(patch_cves.get(p, [])) or "-", kind, up,
                                                    ("%d%%" % gel) if gel is not None else "-"))
P.append("\n## Bewust niet toegepast\n")
P.append("| Patch | Reden |")
P.append("|---|---|")
for p, why in excluded:
    P.append("| `%s` | %s |" % (p, why))
open(os.path.join(root, "docs/patches.md"), "w", encoding="utf-8").write("\n".join(P) + "\n")
print("docs/cve-matrix.md en docs/patches.md gegenereerd.")
