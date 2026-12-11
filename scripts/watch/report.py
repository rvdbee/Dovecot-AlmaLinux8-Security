#!/usr/bin/env python3
"""Security-watch: bevindingen samenvoegen en (optioneel) issues aanmaken.

Combineert de bevindingen van check.py met de uitkomst van de
broninventarisatie (proefsgewijze toepassing van de Debian-reeks en de
DirectAdmin-inventaris) en maakt per nieuwe bevinding één GitHub-issue.
Bestaande issues (open of gesloten) met dezelfde watch-id worden niet
opnieuw aangemaakt. Verandert niets aan code, patches of releases.

Gebruik: report.py <repo-root> <check-map> <inventaris-map> <uitvoermap> [--create-issues]
Voor --create-issues: GITHUB_TOKEN (alleen issues: write) en GITHUB_REPOSITORY.
"""
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request

root, checkdir, invdir, outdir = sys.argv[1:5]
create = "--create-issues" in sys.argv[5:]
os.makedirs(outdir, exist_ok=True)
LABEL = "security-watch"


def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def sha256(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


data = json.loads(read(os.path.join(checkdir, "findings.json")) or '{"findings": [], "log": [], "errors": ["check.py leverde geen uitvoer"]}')
findings, log, errors = data["findings"], data["log"], data["errors"]
base = json.loads(read(os.path.join(root, "security/watch-baseline.json")))


def add(fid, titel, ernst, details, bronnen):
    findings.append({"id": fid, "titel": titel, "ernst": ernst, "details": details, "bronnen": bronnen})


# 1. Proefsgewijze toepassing van de (nieuwe) Debian-reeks op upstream 2.4.1-4
apply_md = read(os.path.join(invdir, "inventory-compare", "apply.md"))
m = re.search(r'Totaal: (\d+) patches, (\d+) mislukt', apply_md)
if data.get("new_debian_version"):
    res = ("%s patches, %s mislukt (zonder fuzz)" % m.groups()) if m else "niet uitgevoerd of mislukt"
    for x in findings:
        if x["id"] == "debian:" + data["new_debian_version"]:
            x["details"] += "\n\n**Proefsgewijze toepassing op upstream 2.4.1-4:** %s." % res
            if m and m.group(2) != "0":
                x["details"] += " Mislukte patches vragen een menselijke beoordeling (patchconflict)."
elif m and m.group(2) != "0":
    add("inventaris-apply:" + hashlib.sha256(apply_md.encode()).hexdigest()[:12],
        "Vastgelegde Debian-reeks past niet meer schoon op upstream", "hoog",
        "Resultaat van de broninventarisatie: %s patches, %s mislukt." % m.groups(), [])
elif not m:
    errors.append("Broninventarisatie: geen resultaat van de proefsgewijze toepassing")

# 2. DirectAdmin: aangeboden versie, configuratie en patches
cb = os.path.join(invdir, "inventory-directadmin", "custombuild")
if os.path.isdir(cb):
    vlines = sorted(set(l.strip() for l in read(os.path.join(cb, "versions.txt")).splitlines()
                        if re.match(r'^(dovecot|pigeonhole)[^:]*:', l.strip())))
    if vlines and vlines != sorted(base["directadmin"]["versions_regels"]):
        add("da-versies:" + ",".join(vlines), "DirectAdmin CustomBuild biedt andere Dovecot-versies aan: %s" % ", ".join(vlines),
            "hoog", "Vastgelegd: %s. Controleer of DirectAdmin hiermee een officiële, op AlmaLinux 8 "
            "bouwbare en beveiligde versie levert (zie `docs/directadmin-integratie.md`, 'Terug naar "
            "een officiële DirectAdmin-versie')." % ", ".join(base["directadmin"]["versions_regels"]),
            ["https://docs.directadmin.com/custombuild/upgrading-services.html"])
    rec = os.path.join(root, base["directadmin"]["configuratie"])
    changed = []
    for line in read(os.path.join(rec, "SHA256SUMS")).splitlines():
        h, p = line.split(None, 1)
        p = p[2:] if p.startswith("./") else p
        if p.startswith("versions-"):
            continue
        cur = os.path.join(cb, "configure", p)
        if not os.path.exists(cur):
            changed.append("%s (verdwenen)" % p)
        elif sha256(cur) != h:
            changed.append("%s (gewijzigd)" % p)
    dovedir = os.path.join(cb, "configure", "dovecot")
    recorded = set(l.split(None, 1)[1].replace("./", "", 1) for l in read(os.path.join(rec, "SHA256SUMS")).splitlines() if l.strip())
    for dp, _, fs in os.walk(dovedir):
        for fn in fs:
            rel = os.path.relpath(os.path.join(dp, fn), os.path.join(cb, "configure"))
            if rel not in recorded:
                changed.append("%s (nieuw)" % rel)
    for p in sorted(os.listdir(os.path.join(root, "patches", "directadmin"))):
        cur = os.path.join(cb, "patches", p)
        if not os.path.exists(cur):
            changed.append("patches/%s (verdwenen)" % p)
        elif sha256(cur) != sha256(os.path.join(root, "patches", "directadmin", p)):
            changed.append("patches/%s (gewijzigd)" % p)
    if changed:
        key = hashlib.sha256("\n".join(sorted(changed)).encode()).hexdigest()[:12]
        add("da-config:" + key, "DirectAdmin heeft Dovecot-configuratie of -patches gewijzigd (%d bestanden)" % len(changed),
            "middel", "Ten opzichte van `%s`:\n\n%s\n\nBeoordeel of de testconfiguratie moet worden "
            "bijgewerkt en of de functionele tests nog representatief zijn." % (rec.replace(root + "/", ""),
                                                                                "\n".join("- " + c for c in sorted(changed))),
            ["https://docs.directadmin.com/custombuild/customize-everything.html"])
    log.append("DirectAdmin: versies %s; %d afwijkingen in configuratie/patches" % (", ".join(vlines) or "–", len(changed)))
else:
    errors.append("DirectAdmin-inventaris niet beschikbaar")

# 3. Rapport
run = ""
if os.environ.get("GITHUB_RUN_ID"):
    run = "%s/%s/actions/runs/%s" % (os.environ.get("GITHUB_SERVER_URL", "https://github.com"),
                                     os.environ.get("GITHUB_REPOSITORY", ""), os.environ["GITHUB_RUN_ID"])
order = {"hoog": 0, "middel": 1, "info": 2}
findings.sort(key=lambda x: (order.get(x["ernst"], 3), x["id"]))
md = ["# Security-watch", "", "Run: %s" % (run or "lokaal"), "", "## Controles", ""]
md += ["- " + l for l in log]
if errors:
    md += ["", "## Niet uitgevoerd (controleer handmatig)", ""] + ["- " + e for e in errors]
md += ["", "## Bevindingen (%d)" % len(findings), ""]
md += ["- [%s] %s (`%s`)" % (x["ernst"], x["titel"], x["id"]) for x in findings] or ["Geen nieuwe bevindingen."]
with open(os.path.join(outdir, "watch-report.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(md) + "\n")
json.dump(findings, open(os.path.join(outdir, "findings-all.json"), "w"), indent=1, ensure_ascii=False)
print("\n".join(md))


# 4. Issues (alleen met --create-issues; de workflow doet dit alleen op main)
def api(method, path, body=None):
    req = urllib.request.Request("https://api.github.com" + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
                                          "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28",
                                          "User-Agent": "security-watch"})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read()
        return json.loads(raw.decode()) if raw else None


def body_for(x):
    b = ["%s" % x["details"], "", "**Bronnen**", ""]
    b += ["- " + u for u in x["bronnen"]] or ["- (zie run)"]
    b += ["", "---", "Automatisch gemeld door de workflow *Security-watch*%s. Er is niets aan de build of"
          " een release veranderd. Nieuwe patches worden alleen via een gereviewde pull request en met"
          " expliciete menselijke goedkeuring opgenomen (zie `docs/onderhoud.md`)." % ((" (" + run + ")") if run else ""),
          "", "<!-- watch-id: %s -->" % x["id"]]
    return "\n".join(b)


if not create:
    for x in findings:
        print("\n[droog] issue: [%s] %s\n%s" % (x["ernst"], x["titel"], body_for(x)))
    sys.exit(0)

repo = os.environ["GITHUB_REPOSITORY"]
seen = set()
page = 1
while True:
    items = api("GET", "/repos/%s/issues?state=all&labels=%s&per_page=100&page=%d" % (repo, LABEL, page))
    for it in items:
        for wid in re.findall(r'<!-- watch-id: (.+?) -->', it.get("body") or ""):
            seen.add(wid)
    if len(items) < 100:
        break
    page += 1
try:
    api("GET", "/repos/%s/labels/%s" % (repo, LABEL))
except urllib.error.HTTPError as e:
    if e.code != 404:
        raise
    api("POST", "/repos/%s/labels" % repo, {"name": LABEL, "color": "b60205",
                                            "description": "Automatische melding van de Security-watch"})
made = 0
for x in findings:
    if x["id"] in seen:
        continue
    it = api("POST", "/repos/%s/issues" % repo, {"title": "[%s] %s" % (x["ernst"], x["titel"])[:250],
                                                  "body": body_for(x), "labels": [LABEL]})
    made += 1
    print("issue aangemaakt: %s" % it.get("html_url"))
print("%d nieuwe issues, %d al bekend" % (made, len(findings) - made))
