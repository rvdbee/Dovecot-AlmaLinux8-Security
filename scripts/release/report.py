#!/usr/bin/env python3
"""Stelt het build- en testrapport en de CVE-regressietabel samen.

Leest uitsluitend de uitvoer van de CI-jobs (build, tests, rollbacktest,
herkomst) en schrijft Markdown. Verandert niets aan de build zelf.

Gebruik: report.py <repo-root> <build-patched> <test-patched> <test-vanilla>
                   <rollback> <provenance> <uitvoermap>
"""
import json
import os
import re
import sys

root, bp, tp, tv, rb, prov, outdir = sys.argv[1:8]
# Aanvullende testjobs (VM-installatie, integratie, belasting, ABI): mappen
# met resultaat.json ({"ok": ..}) en resultaat.md.
extra_dirs = sys.argv[8:]
os.makedirs(outdir, exist_ok=True)


def read(p, default=""):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def envfile(p):
    d = {}
    for line in read(p).splitlines():
        m = re.match(r'^([A-Z0-9_]+)=(.*)$', line.strip())
        if m:
            d[m.group(1)] = m.group(2).strip('"')
    return d


def load_json(p, default):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def esc(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


up = envfile(os.path.join(root, "sources/upstream.env"))
deb = envfile(os.path.join(root, "sources/debian.env"))
be = envfile(os.path.join(root, "build/build.env"))
cves = load_json(os.path.join(root, "security/cves.json"), {"opgelost": [], "niet_van_toepassing": []})

# --- upstream-tests uit de buildlogs ---------------------------------------
core_log = read(os.path.join(bp, "logs/check-core.log"))
core_total = core_failed = 0
for m in re.finditer(r'^(\d+) / (\d+) tests failed', core_log, re.M):
    core_failed += int(m.group(1))
    core_total += int(m.group(2))
pig_log = read(os.path.join(bp, "logs/check-pigeonhole.log"))
pig_ok = len(re.findall(r'^PASS: ', pig_log, re.M))
pig_fail = len(re.findall(r'^FAIL: ', pig_log, re.M))
plug_log = read(os.path.join(bp, "logs/test-pigeonhole-plugins.log"))
plug_ok = len(re.findall(r'^PASS: ', plug_log, re.M))
plug_fail = len(re.findall(r'^FAIL: ', plug_log, re.M))

applied = [l for l in read(os.path.join(bp, "patch-logs/applied.tsv")).splitlines() if l.strip()]
excluded = [l for l in read(os.path.join(root, "patches/excluded.txt")).splitlines()
            if l.strip() and not l.startswith("#")]

func = load_json(os.path.join(tp, "functional-results.json"), [])
func_fail = [r for r in func if r.get("status") != "PASS"]
func_v = load_json(os.path.join(tv, "functional-results.json"), [])
func_v_fail = [r for r in func_v if r.get("status") != "PASS"]
cve_p = load_json(os.path.join(tp, "cve-results-patched.json"), [])
cve_v = load_json(os.path.join(tv, "cve-results-vanilla.json"), [])
vmap = dict((",".join(r["cve"]) + "|" + r["test"], r) for r in cve_v)

# --- CVE-regressietabel ------------------------------------------------------
rows = []
for r in cve_p:
    key = ",".join(r["cve"]) + "|" + r["test"]
    v = vmap.get(key, {})
    rows.append("| %s | %s | %s | %s | %s |" % (
        ", ".join(r["cve"]), esc(r["test"]), v.get("resultaat", "–"), r["resultaat"],
        esc(r.get("detail", ""))[:200]))
cve_md = ["# CVE-regressietests (gedrag)", "",
          "Dezelfde aanvalspatronen tegen de referentiebuild (zoals DA01 nu draait:",
          "2.4.1-4 met alleen de DirectAdmin-patch) en tegen de gepatchte build, in",
          "een geïsoleerde container met synthetische accounts. Een test bewijst",
          "alleen het geteste aanvalspad; zie de CVE-matrix voor de volledige",
          "patchstatus. De gepatchte build moet overal *niet kwetsbaar* zijn.", "",
          "| CVE | Test | Referentie (vanilla) | Gepatcht | Detail (gepatcht) |",
          "|---|---|---|---|---|"] + rows + [""]
with open(os.path.join(outdir, "cve-regressietests.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(cve_md))

# --- rollbacktest ------------------------------------------------------------
rb_before = read(os.path.join(rb, "version-before.txt")).strip()
rb_patched = read(os.path.join(rb, "version-patched.txt")).strip()
rb_after = read(os.path.join(rb, "version-after.txt")).strip()
rb_errors = read(os.path.join(rb, "errors.txt")).strip()
rb_ok = bool(rb_before) and rb_before == rb_after and "da8-security" in rb_patched and not rb_errors
rb_conf = read(os.path.join(rb, "doveconf-vergelijking.txt"))
# Alleen namen van instellingen, nooit waarden (DirectAdmin-configuratie).
rb_conf_install = rb_conf.split("referentie -> na rollback:")[0]
rb_conf_same = "gelijk:" in rb_conf_install and "VERSCHIL" not in rb_conf_install

extra = []
for d in extra_dirs:
    j = load_json(os.path.join(d, "resultaat.json"), None)
    md = read(os.path.join(d, "resultaat.md")).strip()
    m = re.match(r'^# (.*)$', md, re.M)
    extra.append({"map": os.path.basename(d.rstrip("/")), "ok": bool(j and j.get("ok")),
                  "titel": m.group(1) if m else os.path.basename(d.rstrip("/")),
                  "md": re.sub(r'^# .*\n', '', md) if md else "_Geen resultaat (job mislukt of niet uitgevoerd)._"})

run_url = ""
if os.environ.get("GITHUB_RUN_ID"):
    run_url = "%s/%s/actions/runs/%s" % (os.environ.get("GITHUB_SERVER_URL", "https://github.com"),
                                         os.environ.get("GITHUB_REPOSITORY", ""), os.environ["GITHUB_RUN_ID"])

L = []
w = L.append
w("# Build- en testrapport: Dovecot %s + Pigeonhole %s (+%s)" % (up["DOVECOT_VERSION"], up["PIGEONHOLE_VERSION"], be["BUILD_REVISION"]))
w("")
w("> Niet-officiële beveiligingsbuild voor DirectAdmin op AlmaLinux 8. Geen")
w("> DirectAdmin- of Dovecot-release. Installatie alleen na expliciete")
w("> toestemming, volgens `docs/installatie-concept.md`.")
w("")
w("## Identiteit")
w("")
w("| | |")
w("|---|---|")
w("| Versie-uitvoer | `%s` |" % read(os.path.join(bp, "dovecot-version.txt")).strip())
# Bij een pull request is GITHUB_SHA de merge-commit; noem dan ook de branch-commit.
pr_head = load_json(os.environ.get("GITHUB_EVENT_PATH", ""), {}).get("pull_request", {}).get("head", {}).get("sha", "")
w("| Repository-commit | `%s`%s |" % (os.environ.get("GITHUB_SHA", "lokaal"),
                                     (" (merge-commit van de PR; branch-commit `%s`)" % pr_head) if pr_head else ""))
if run_url:
    w("| CI-run | %s |" % run_url)
w("| Buildimage | `%s` |" % be["BUILD_IMAGE"])
w("| Debian-bron | `%s` (%s, %s) |" % (deb["DEBIAN_VERSION"], deb["DEBIAN_SUITE"], deb["DEBIAN_ADVISORY"]))
w("| Upstream | dovecot `%s` (`%s`), pigeonhole `%s` (`%s`) |" % (
    up["DOVECOT_VERSION"], up["DOVECOT_GIT_COMMIT"][:10], up["PIGEONHOLE_VERSION"], up["PIGEONHOLE_GIT_COMMIT"][:8]))
w("| Configure (DirectAdmin) | `%s` |" % be["DA_CONFIGURE_ARGS"])
w("")
w("## Samenvatting")
w("")
w("| Controle | Resultaat |")
w("|---|---|")
# fetch-upstream.sh en verify-patch-provenance.sh laten hun job falen bij elke
# afwijking; dit rapport wordt alleen gemaakt als die jobs geslaagd zijn.
w("| Bronnen (OpenPGP-handtekening + SHA-512/SHA-256) | %s |" % (
    "geverifieerd" if os.path.exists(os.path.join(bp, "source-verification.md")) else "ONBEKEND"))
w("| Debian-bron (InRelease + .dsc-handtekening) | %s |" % (
    "geverifieerd" if os.path.exists(os.path.join(prov, "verification.md")) else "ONBEKEND"))
w("| Patches byte-identiek aan Debian | %s |" % (
    read(os.path.join(prov, "patch-provenance.txt")).strip() or "ONBEKEND"))
w("| Patches toegepast (fuzz 0) | %d (uitgesloten: %d, gedocumenteerd) |" % (len(applied), len(excluded)))
w("| Upstream unit-tests Dovecot (`make check`) | %d tests, %d mislukt |" % (core_total, core_failed))
w("| Pigeonhole `make check` (incl. Sieve-testsuite) | %d geslaagd, %d mislukt |" % (pig_ok, pig_fail))
flaky = [l for l in read(os.path.join(bp, "flaky-tests.txt")).splitlines() if l.strip()]
known = [l for l in read(os.path.join(bp, "known-upstream-failures.txt")).splitlines() if l.strip()]
notes = []
if flaky:
    notes.append("%d geslaagd bij herhaling: %s" % (len(flaky), ", ".join("`%s`" % x for x in flaky)))
if known:
    notes.append("%d bekende upstream-testfout: %s, zie `tests/known-upstream-failures.txt`" % (
        len(known), ", ".join("`%s`" % x for x in known)))
w("| Pigeonhole plugin-tests | %d geslaagd, %d mislukt%s |" % (plug_ok, plug_fail, (" (" + "; ".join(notes) + ")") if notes else ""))
tpatches = [l for l in read(os.path.join(bp, "test-patches.txt")).splitlines() if l.strip()]
if tpatches:
    w("| Upstream-fixes voor de testsuite (geen productcode) | %s |" % ", ".join("`%s`" % t for t in tpatches))
w("| Functionele tests (DirectAdmin-configuratie) | %d tests, %d mislukt |" % (len(func), len(func_fail)))
if func_v:
    w("| Dezelfde functionele tests tegen de referentiebuild (ter vergelijking) | %d tests, %d mislukt%s |" % (
        len(func_v), len(func_v_fail),
        (": " + ", ".join(esc(r["test"]) for r in func_v_fail)) if func_v_fail else ""))
cve_p_bad = len([r for r in cve_p if r["resultaat"] != "niet kwetsbaar"])
w("| CVE-regressietests gepatcht | %d tests, %s |" % (
    len(cve_p), "alle niet kwetsbaar" if not cve_p_bad else "%d NIET in orde" % cve_p_bad))
w("| CVE-regressietests referentie | %d van %d aantoonbaar kwetsbaar |" % (
    len([r for r in cve_v if r["resultaat"] == "KWETSBAAR"]), len(cve_v)))
w("| Installatie- en rollbacktest | %s |" % ("OK" if rb_ok else "MISLUKT of niet uitgevoerd"))
for e in extra:
    w("| %s | %s |" % (esc(e["titel"]), "geslaagd" if e["ok"] else "MISLUKT of niet uitgevoerd"))
w("| CVE's opgelost volgens patchstatus | %d (niet van toepassing: %d) |" % (
    len(cves.get("opgelost", [])), len(cves.get("niet_van_toepassing", []))))
w("| Aanvullende upstream-fixes zonder CVE | %d |" % len(cves.get("aanvullende_upstream_fixes", [])))
w("")
w("Een geslaagde build en geslaagde tests bewijzen niet dat alle")
w("kwetsbaarheden zijn opgelost. De patchstatus per CVE staat in")
w("`cve-matrix.md`; resterende risico's in `docs/resterende-risicos.md`.")
w("")
w("## Toolchain")
w("")
w("```")
w(read(os.path.join(bp, "toolchain.txt")).strip())
w("```")
w("")
w("## Configure-samenvatting (Dovecot)")
w("")
w("```")
w(read(os.path.join(bp, "configure-summary-core.txt")).strip())
w("```")
w("")
w("## Revisie-aanduiding (enige afwijking buiten de patches)")
w("")
w("```diff")
w(read(os.path.join(bp, "revision.diff")).strip())
w("```")
w("")
w("## Functionele tests")
w("")
ft = read(os.path.join(tp, "functional-results.md")).strip()
w(re.sub(r'^# .*\n', '', ft) if ft else "_Niet uitgevoerd._")
w("")
w("## CVE-regressietests")
w("")
w("\n".join(cve_md[8:]))
w("## Installatie- en rollbacktest")
w("")
w("| Fase | `dovecot --version` |")
w("|---|---|")
w("| Voor (referentie) | `%s` |" % rb_before)
w("| Na installatie | `%s` |" % rb_patched)
w("| Na rollback | `%s` |" % rb_after)
w("")
w("Verschil in `doveconf -n` na installatie: %s." % (
    "geen" if rb_conf_same else ("onbekend (geen vergelijking)" if not rb_conf_install.strip()
                                 else "zie `rollback/doveconf-vergelijking.txt` (alleen namen van instellingen)")))
w("Panic/Fatal in logs: %s." % ("geen" if not rb_errors else "JA, zie `rollback/errors.txt`"))
w("")
for e in extra:
    w("## %s" % e["titel"])
    w("")
    w(e["md"])
    w("")
w("## Runtime-afhankelijkheden (RPM's uit AlmaLinux 8)")
w("")
w("```")
w(read(os.path.join(tp, "runtime-packages.txt")).strip())
w("```")
w("")
with open(os.path.join(outdir, "build-en-testrapport.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")

ok = (core_failed == 0 and core_total > 0 and pig_fail == 0 and plug_fail <= len(flaky) + len(known) and func and not func_fail
      and cve_p and all(r["resultaat"] == "niet kwetsbaar" for r in cve_p) and rb_ok
      and all(e["ok"] for e in extra))
print("rapport: %s" % ("alle controles geslaagd" if ok else "NIET alle controles geslaagd"))
sys.exit(0 if ok else 1)
