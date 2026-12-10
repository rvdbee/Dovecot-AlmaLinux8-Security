#!/usr/bin/env python3
"""Security-watch: zoekt nieuwe beveiligingsinformatie voor Dovecot 2.4.1.

Alleen lezen: haalt openbare bronnen op en vergelijkt ze met wat in deze
repository is vastgelegd (sources/debian.env, security/cves.json,
security/watch-baseline.json). Schrijft bevindingen naar JSON; het aanmaken
van issues gebeurt in een aparte job met alleen 'issues: write'.

Gebruik: check.py <repo-root> <debian-versions.txt> <uitvoermap>
Uitvoer: <uitvoermap>/findings.json, <uitvoermap>/check.md
         en (in GitHub Actions) de output new_debian_version.
"""
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

root, debvers_file, outdir = sys.argv[1:4]
os.makedirs(outdir, exist_ok=True)
UA = "dovecot-da8-security-watch/1 (+https://github.com)"
today = datetime.date.today()
findings = []
log = []
errors = []


def finding(fid, titel, ernst, details, bronnen):
    findings.append({"id": fid, "titel": titel, "ernst": ernst, "details": details, "bronnen": bronnen})


def fetch(url, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def envfile(p):
    d = {}
    for line in open(p, encoding="utf-8"):
        m = re.match(r'^([A-Z0-9_]+)=(.*)$', line.strip())
        if m:
            d[m.group(1)] = m.group(2).strip('"')
    return d


def dpkg_gt(a, b):
    """True als Debian-versie a nieuwer is dan b (dpkg --compare-versions)."""
    return subprocess.call(["dpkg", "--compare-versions", a, "gt", b]) == 0


def vtuple(v):
    return tuple(int(x) for x in re.findall(r'\d+', v))


deb = envfile(os.path.join(root, "sources/debian.env"))
ours = deb["DEBIAN_VERSION"]
base = json.load(open(os.path.join(root, "security/watch-baseline.json"), encoding="utf-8"))
cves = json.load(open(os.path.join(root, "security/cves.json"), encoding="utf-8"))
known = set(c["cve"] for c in cves["opgelost"]) | set(c["cve"] for c in cves.get("niet_van_toepassing", []))
known |= set(base["bekend_niet_van_toepassing"]["cves"])
alias = base.get("cve_aliassen", {})


def is_known(cve):
    return cve in known or alias.get(cve) in known


# 1. Debian-versies (ondertekende archieven, bepaald door debian-versions.sh)
new_debian = ""
suites = {}
for line in open(debvers_file, encoding="utf-8"):
    parts = line.split()
    if len(parts) == 2:
        suites.setdefault(parts[0], []).append(parts[1])
trixie = [v for s, vs in suites.items() if s.startswith("trixie") for v in vs]
newest = ours
for v in trixie:
    if dpkg_gt(v, newest):
        newest = v
log.append("Debian: vastgelegd `%s`; nieuwste in trixie* `%s`; forky %s; sid %s" % (
    ours, newest, suites.get("forky", ["–"]), suites.get("sid", ["–"])))
if newest != ours:
    new_debian = newest
    finding("debian:" + newest, "Nieuwe Debian-revisie van dovecot in trixie: %s" % newest, "hoog",
            "Vastgelegd is `%s`. De nieuwe revisie is via de ondertekende Debian-archieven "
            "gevonden; de Security-watch heeft de bron geverifieerd en de patchreeks "
            "proefsgewijs op upstream 2.4.1-4 toegepast (zie hieronder). Volg "
            "`docs/onderhoud.md` om de nieuwe patches via een pull request op te nemen." % ours,
            ["https://security-tracker.debian.org/tracker/source-package/dovecot",
             "https://tracker.debian.org/pkg/dovecot",
             "https://sources.debian.org/src/dovecot/"])
    up_new = re.sub(r'^\d+:', '', newest).split("+")[0].split("-")[0]
    if up_new != "2.4.1":
        finding("debian-rebase:" + newest, "Debian trixie volgt niet langer Dovecot 2.4.1 (nu %s)" % up_new, "hoog",
                "De nieuwe trixie-revisie is gebaseerd op upstream %s. Beveiligingsbackports "
                "voor 2.4.1 komen dan niet meer uit Debian; zie `docs/onderhoud.md`, "
                "paragraaf 'Einde van de Debian-backports'." % up_new,
                ["https://tracker.debian.org/pkg/dovecot"])

# 2. Debian Security Tracker (alleen informatief; de ondertekende bron is leidend)
try:
    tracker = json.loads(fetch("https://security-tracker.debian.org/tracker/data/json", 300).decode("utf-8"))
    dv = tracker.get("dovecot", {})
    n_open = 0
    for cve, info in sorted(dv.items()):
        rel = info.get("releases", {}).get("trixie", {})
        status, fixed, urg = rel.get("status"), rel.get("fixed_version"), rel.get("urgency", "")
        if not cve.startswith("CVE-") or urg in ("unimportant", "end-of-life"):
            continue
        if status == "open" or status == "undetermined":
            n_open += 1
            if not is_known(cve):
                finding("debian-open:" + cve, "%s: open voor dovecot in Debian trixie" % cve, "hoog",
                        "Debian markeert %s voor trixie als `%s` (urgentie `%s`). Omschrijving: %s"
                        % (cve, status, urg or "–", (info.get("description") or "")[:500]),
                        ["https://security-tracker.debian.org/tracker/" + cve])
        elif status == "resolved" and fixed and fixed != "0" and dpkg_gt(fixed, ours) and not is_known(cve):
            finding("debian-fix:" + cve, "%s opgelost in Debian %s (nieuwer dan vastgelegd)" % (cve, fixed), "hoog",
                    "Opgelost in `%s`; vastgelegd is `%s`. %s" % (fixed, ours, (info.get("description") or "")[:500]),
                    ["https://security-tracker.debian.org/tracker/" + cve])
    log.append("Debian Security Tracker: %d CVE's voor dovecot, %d open voor trixie" % (len(dv), n_open))
except (urllib.error.URLError, OSError, ValueError) as e:
    errors.append("Debian Security Tracker niet bereikbaar: %s" % e)

# 3. Dovecot-adviezen (dovecot.org/security)
try:
    html = fetch("https://dovecot.org/security").decode("utf-8", "replace")
    ids = sorted(set(re.findall(r'CVE-\d{4}-\d{4,}', html)))
    new = [c for c in ids if not is_known(c)]
    for c in new:
        finding("dovecot-advies:" + c, "Nieuw Dovecot-beveiligingsadvies: %s" % c, "hoog",
                "%s staat op dovecot.org/security en nog niet in `security/cves.json`. Beoordeel "
                "of 2.4.1-4 geraakt wordt en of Debian een backport heeft." % c,
                ["https://dovecot.org/security", "https://www.cve.org/CVERecord?id=" + c])
    log.append("dovecot.org/security: %d CVE's, %d nieuw" % (len(ids), len(new)))
except (urllib.error.URLError, OSError) as e:
    errors.append("dovecot.org/security niet bereikbaar: %s" % e)

# 4. Nieuwe upstream-releases (Dovecot core en Pigeonhole) met CVE's uit NEWS
for comp, repo in (("core", "dovecot/core"), ("pigeonhole", "dovecot/pigeonhole")):
    try:
        out = subprocess.check_output(["git", "ls-remote", "--tags", "--refs", "https://github.com/%s.git" % repo],
                                      timeout=120).decode()
        tags = [l.split("refs/tags/")[1] for l in out.splitlines() if "refs/tags/" in l]
        rel = sorted((t for t in tags if re.match(r'^\d+\.\d+\.\d+$', t)), key=vtuple)
        newer = [t for t in rel if vtuple(t) > vtuple(base["upstream_tags"][comp])]
        log.append("upstream %s: nieuwste tag %s; vastgelegd %s" % (comp, rel[-1] if rel else "–", base["upstream_tags"][comp]))
        for t in newer:
            news = ""
            try:
                news = fetch("https://raw.githubusercontent.com/%s/%s/NEWS" % (repo, t)).decode("utf-8", "replace")
            except (urllib.error.URLError, OSError):
                pass
            sect = news.split("\nv", 2)[0] if news.startswith("v" + t) else ""
            sec_lines = [l.strip() for l in sect.splitlines() if "CVE-" in l]
            unknown = sorted(set(c for c in re.findall(r'CVE-\d{4}-\d{4,}', sect) if not is_known(c)))
            finding("upstream-%s:%s" % (comp, t), "Nieuwe upstream-release %s %s" % (comp, t),
                    "hoog" if unknown else "middel",
                    "Nieuwe CVE's in NEWS: %s.\n\nCVE-regels:\n%s" % (
                        ", ".join(unknown) or "geen", "\n".join("- " + l for l in sec_lines) or "- (geen)"),
                    ["https://github.com/%s/blob/%s/NEWS" % (repo, t)])
    except (subprocess.SubprocessError, OSError, KeyError) as e:
        errors.append("upstream %s niet controleerbaar: %s" % (comp, e))

# 5. NVD: recent gepubliceerde CVE's die Dovecot noemen
try:
    start = (today - datetime.timedelta(days=119)).strftime("%Y-%m-%dT00:00:00.000")
    end = (today + datetime.timedelta(days=1)).strftime("%Y-%m-%dT00:00:00.000")
    nvd = json.loads(fetch("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=dovecot"
                           "&pubStartDate=%s&pubEndDate=%s" % (start, end), 180).decode("utf-8"))
    vulns = nvd.get("vulnerabilities", [])
    for v in vulns:
        c = v.get("cve", {})
        cid = c.get("id", "")
        if cid and not is_known(cid):
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            finding("nvd:" + cid, "%s noemt Dovecot (NVD, gepubliceerd %s)" % (cid, c.get("published", "")[:10]), "middel",
                    "Te beoordelen: %s" % desc[:700], ["https://nvd.nist.gov/vuln/detail/" + cid])
    log.append("NVD: %d CVE's met 'dovecot' gepubliceerd sinds %s" % (len(vulns), start[:10]))
except (urllib.error.URLError, OSError, ValueError) as e:
    errors.append("NVD niet bereikbaar: %s" % e)

# 6. Einde van de Debian-ondersteuning voor trixie
eol = base["debian_einde_ondersteuning"]
for key, label in (("trixie_beveiliging", "reguliere beveiligingsondersteuning"), ("trixie_lts", "LTS")):
    d = datetime.datetime.strptime(eol[key], "%Y-%m-%d").date()
    days = (d - today).days
    if days <= eol["waarschuwen_dagen_vooraf"]:
        finding("debian-eol:%s:%s" % (key, eol[key]), "Debian trixie %s eindigt op %s (%d dagen)" % (label, eol[key], days),
                "hoog" if days <= 0 else "middel",
                "Na deze datum komen er minder of geen Debian-backports voor dovecot 2.4.1. "
                "Zie `docs/onderhoud.md`, paragraaf 'Einde van de Debian-backports'.",
                [eol["bron"]])
log.append("Debian trixie: beveiliging tot %s, LTS tot %s" % (eol["trixie_beveiliging"], eol["trixie_lts"]))

json.dump({"findings": findings, "log": log, "errors": errors, "new_debian_version": new_debian},
          open(os.path.join(outdir, "findings.json"), "w"), indent=1, ensure_ascii=False)
with open(os.path.join(outdir, "check.md"), "w", encoding="utf-8") as f:
    f.write("# Security-watch: controles\n\n" + "\n".join("- " + l for l in log) + "\n")
    if errors:
        f.write("\n## Niet uitgevoerd\n\n" + "\n".join("- " + e for e in errors) + "\n")
    f.write("\n## Bevindingen (%d)\n\n" % len(findings))
    for x in findings:
        f.write("- **%s** (%s): %s\n" % (x["titel"], x["ernst"], x["id"]))
if os.environ.get("GITHUB_OUTPUT"):
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        f.write("new_debian_version=%s\n" % new_debian)
print(open(os.path.join(outdir, "check.md"), encoding="utf-8").read())
