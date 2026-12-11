# -*- coding: utf-8 -*-
"""ABI-vergelijking van de referentiebuild en de gepatchte build.

  abi.py diff <stage-referentie> <stage-gepatcht> <uitvoermap>
      abidiff (libabigail) per gedeelde bibliotheek en plugin, met de
      DWARF-typeinformatie uit de builds (niet gestript). Vergelijkt ook de
      ABI-versie die Dovecot bij het laden van plugins controleert.
  abi.py rapport <uitvoermap>
      resultaat.json en resultaat.md, inclusief de test 'oude plugins met
      nieuwe bibliotheken' (tests/abi/mixed.sh, uitvoer in <uitvoermap>/gemengd).

Gelijke versienummers en sonames zeggen niets over de ABI; abidiff vergelijkt
de geëxporteerde functies en variabelen en de typen die daarbij horen
(structuren, groottes, offsets)."""
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

# Dovecot 2.4: "2.4.ABIv1" (2.3 voegde nog "(2.3.x)" toe).
ABI_RE = re.compile(rb'[0-9]+\.[0-9]+\.ABIv[0-9]+(?:\([^)]*\))?')
TYPE_RE = re.compile(r"'((?:struct|union|enum) [A-Za-z_][A-Za-z0-9_]*)'")


def struct_changes(text):
    """Per type (struct/union/enum) de gewijzigde grootte, verschoven leden
    en toegevoegde of verwijderde leden, uit de uitvoer van abidiff."""
    res, ctx, mode = {}, [], None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        ind = len(raw) - len(raw.lstrip())
        line = raw.strip()
        while ctx and ctx[-1][0] >= ind:
            ctx.pop()
        if mode and ind <= mode[1]:
            mode = None
        m = TYPE_RE.search(line)
        if m and line.endswith(":") and not line.startswith("'"):
            ctx.append((ind, m.group(1)))
            continue
        if not ctx:
            continue
        cur = ctx[-1][1]
        if mode and line.startswith("'"):
            res.setdefault(cur, set()).add(("lid toegevoegd: " if mode[0] == "ins" else "lid verwijderd: ") +
                                           line.split("', at offset")[0].strip("'"))
            continue
        mm = re.match(r"\d+ data members? (insertion|deletion)s?:", line)
        if mm:
            mode = ("ins" if mm.group(1) == "insertion" else "del", ind)
            continue
        if re.search(r"type size changed from \d+ to \d+", line):
            res.setdefault(cur, set()).add(re.sub(r"type size changed from (\d+) to (\d+) \(in bits\)",
                                                  lambda x: "grootte %d -> %d bytes" % (int(x.group(1)) // 8,
                                                                                        int(x.group(2)) // 8), line))
        elif "offset changed from" in line:
            res.setdefault(cur, set()).add("verschoven: " + line.split("' offset")[0].strip("'"))
        elif "type name changed from" in line or "underlying type" in line and "changed" in line:
            res.setdefault(cur, set()).add(line[:160])
    return dict((k, sorted(v)) for k, v in res.items())


def is_elf_so(p):
    if os.path.islink(p) or not os.path.isfile(p) or ".so" not in os.path.basename(p):
        return False
    with open(p, "rb") as f:
        return f.read(4) == b"\x7fELF"


def libdir(stage):
    for dp, dns, fns in os.walk(stage):
        if "libdovecot.so.0" in fns:
            return os.path.relpath(dp, stage)
    raise SystemExit("libdovecot.so.0 niet gevonden in %s" % stage)


def files(stage, ld):
    res = []
    for dp, dns, fns in os.walk(os.path.join(stage, ld)):
        for n in fns:
            p = os.path.join(dp, n)
            if is_elf_so(p):
                res.append(os.path.relpath(p, stage))
    return sorted(res)


def abi_version(stage, ld):
    for n in ("libdovecot.so.0",):
        p = os.path.realpath(os.path.join(stage, ld, n))
        with open(p, "rb") as f:
            m = ABI_RE.search(f.read())
        return m.group(0).decode() if m else None


def summary_counts(text):
    res = {}
    for kind, pat in (("functies", r'Functions changes summary: (\d+) Removed, (\d+) Changed.*?, (\d+) Added'),
                      ("variabelen", r'Variables changes summary: (\d+) Removed, (\d+) Changed.*?, (\d+) Added'),
                      ("functiesymbolen", r'Function symbols changes summary: (\d+) Removed, (\d+) Added'),
                      ("variabelesymbolen", r'Variable symbols changes summary: (\d+) Removed, (\d+) Added')):
        m = re.search(pat, text)
        if m:
            res[kind] = [int(x) for x in m.groups()]
    return res


def has_dwarf(p):
    r = subprocess.run(["readelf", "-S", "-W", p], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return b".debug_info" in r.stdout


def one(args):
    ref, pat, rel, out = args
    a, b = os.path.join(ref, rel), os.path.join(pat, rel)
    dwarf = has_dwarf(a) and has_dwarf(b)
    cmd = ["abidiff", "--no-show-locs", "--fail-no-debug-info", a, b]
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
        rc, text = p.returncode, p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        rc, text = 1, "time-out"
    if rc & 3:
        status = "fout"
    elif rc & 8:
        status = "incompatibel"
    elif rc & 4:
        status = "gewijzigd"
    else:
        status = "identiek"
    risky = sorted(set(l.strip()[:200] for l in text.splitlines()
                       if re.search(r'size changed from|offset changed from|type size hasn\'t changed|'
                                    r'data member .* (?:insertion|deletion)|\[D\] |\[C\] .*\'struct', l)))
    if status != "identiek":
        d = os.path.join(out, "abidiff")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, rel.replace("/", "_") + ".txt"), "w", encoding="utf-8") as f:
            f.write(text)
    return {"bestand": rel, "status": status, "exitcode": rc, "dwarf": dwarf, "samenvatting": summary_counts(text),
            "aandachtspunten": risky[:40], "structuren": struct_changes(text),
            "fragment": text[:3000] if status in ("fout", "incompatibel") else ""}


def cmd_diff(ref, pat, out):
    os.makedirs(out, exist_ok=True)
    ld = libdir(ref)
    ld_p = libdir(pat)
    fr, fp = files(ref, ld), files(pat, ld_p)
    common = sorted(set(fr) & set(fp))
    v = subprocess.run(["abidiff", "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    res = {"libdir": "/" + ld, "libdir_gepatcht": "/" + ld_p, "abidiff": v.stdout.decode().strip(),
           "abi_versie": {"referentie": abi_version(ref, ld), "gepatcht": abi_version(pat, ld_p)},
           "alleen_referentie": sorted(set(fr) - set(fp)), "alleen_gepatcht": sorted(set(fp) - set(fr))}
    with ThreadPoolExecutor(max_workers=4) as ex:
        res["bestanden"] = list(ex.map(one, [(ref, pat, rel, out) for rel in common]))
    with open(os.path.join(out, "abi.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    counts = {}
    for r in res["bestanden"]:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("abidiff: %d bestanden vergeleken: %s; ABI-versie %s" % (len(common), counts, res["abi_versie"]))


def cmd_rapport(out):
    with open(os.path.join(out, "abi.json"), encoding="utf-8") as f:
        a = json.load(f)
    tests = []
    gp = os.path.join(out, "gemengd", "functional-results.json")
    if os.path.exists(gp):
        with open(gp, encoding="utf-8") as f:
            tests = json.load(f)
    passed = [t for t in tests if t.get("status") == "PASS"]
    failed = [t for t in tests if t.get("status") != "PASS"]
    try:
        logm = open(os.path.join(out, "gemengd", "abi-logmeldingen.txt"), encoding="utf-8").read().strip()
    except (IOError, OSError):
        logm = "(niet beschikbaar)"
    try:
        replaced = [l.strip() for l in open(os.path.join(out, "gemengd", "vervangen.txt")) if l.strip()]
    except (IOError, OSError):
        replaced = []

    by = {}
    for r in a["bestanden"]:
        by.setdefault(r["status"], []).append(r)
    checks = []

    def check(title, status, detail):
        checks.append({"titel": title, "status": status, "details": detail})

    av = a["abi_versie"]
    check("ABI-versie die Dovecot bij het laden van plugins controleert",
          "PASS" if av["referentie"] and av["referentie"] == av["gepatcht"] else "FAIL",
          "referentie %s, gepatcht %s" % (av["referentie"], av["gepatcht"]))
    check("Zelfde bibliotheken en plugins in beide builds",
          "PASS" if not a["alleen_referentie"] else "FAIL",
          "alleen in referentie: %s; alleen in gepatcht: %s" % (a["alleen_referentie"] or "geen",
                                                               a["alleen_gepatcht"] or "geen"))
    nodw = [r["bestand"] for r in a["bestanden"] if not r.get("dwarf")]
    check("Typeinformatie (DWARF) aanwezig, dus vergelijking van typen en niet alleen van symbolen",
          "WARNING" if nodw else "PASS", ["zonder DWARF: " + ", ".join(nodw[:20])] if nodw else
          "alle %d bestanden" % len(a["bestanden"]))
    fouten = by.get("fout", [])
    check("abidiff kon alle bestanden met typeinformatie vergelijken", "FAIL" if fouten else "PASS",
          ["%s: %s" % (r["bestand"], r["fragment"][:300]) for r in fouten] or
          "%d bestanden vergeleken (%s)" % (len(a["bestanden"]), a["abidiff"]))
    inc = by.get("incompatibel", [])
    check("Geen verwijderde functies of variabelen (incompatibel volgens abidiff)", "FAIL" if inc else "PASS",
          ["%s: %s" % (r["bestand"], r["samenvatting"]) for r in inc] or "geen")
    ch = by.get("gewijzigd", [])
    risky = [r for r in ch if r["aandachtspunten"]]
    det = []
    for r in ch:
        det.append("%s: %s" % (r["bestand"], r["samenvatting"]))
        det += ["  " + x for x in r["aandachtspunten"][:6]]
    check("Gewijzigde, wel compatibel gemarkeerde ABI (typen, toegevoegde symbolen)",
          "WARNING" if risky else ("INFO" if ch else "PASS"), det or "geen enkele wijziging")
    structs = {}
    for r in a["bestanden"]:
        for t, chg in (r.get("structuren") or {}).items():
            e = structs.setdefault(t, {"wijzigingen": set(), "bestanden": set()})
            e["wijzigingen"].update(chg)
            e["bestanden"].add(os.path.basename(r["bestand"]))
    layout = sorted(t for t, e in structs.items() if any(w.startswith(("grootte", "lid ", "verschoven"))
                                                         for w in e["wijzigingen"]))
    check("Struct-indeling gelijk (belangrijk voor plugins die niet uit deze build komen)",
          "WARNING" if layout else "PASS",
          ["%d typen met een andere indeling; plugins van buiten het artifact die tegen de referentie-headers "
           "zijn gebouwd en deze typen gebruiken, kunnen geheugen verkeerd lezen. Dovecot merkt dat niet: de "
           "ABI-versie is gelijk." % len(layout)] + layout[:40] if layout else "geen")
    if tests:
        check("Oude plugins (referentiebuild) met de gepatchte bibliotheken: functionele tests",
              "PASS" if not failed and not logm else "FAIL",
              ["%d van %d tests geslaagd met %d plugins/modules uit de referentiebuild" % (
                  len(passed), len(tests), len(replaced))] +
              ["mislukt: %s: %s" % (t.get("test"), str(t.get("detail"))[:200]) for t in failed[:10]] +
              (["logmeldingen: " + logm[:500]] if logm else []))
    else:
        check("Oude plugins (referentiebuild) met de gepatchte bibliotheken: functionele tests", "FAIL",
              "geen resultaten (test niet uitgevoerd of mislukt)")
    order = {"PASS": 0, "INFO": 0, "WARNING": 1, "FAIL": 2}
    worst = max((c["status"] for c in checks), key=lambda s: order[s])
    res = {"ok": worst != "FAIL", "oordeel": worst, "controles": checks, "abi": {
        "abi_versie": av, "aantal": len(a["bestanden"]),
        "per_status": dict((k, [r["bestand"] for r in v]) for k, v in by.items()),
        "structuren": dict((t, {"wijzigingen": sorted(e["wijzigingen"]), "bestanden": sorted(e["bestanden"])})
                           for t, e in structs.items())}}
    with open(os.path.join(out, "resultaat.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    icon = {"PASS": "✅", "WARNING": "⚠️", "FAIL": "❌", "INFO": "ℹ️"}
    L = ["# ABI-vergelijking: gepatcht tegen referentie", "",
         "Resultaat: **%s**" % {"PASS": "GESLAAGD", "INFO": "GESLAAGD", "WARNING": "GESLAAGD MET AANDACHTSPUNTEN",
                                "FAIL": "MISLUKT"}[worst], "",
         "abidiff (libabigail) per bibliotheek en plugin in `%s`, met DWARF-typeinformatie; daarnaast de "
         "functionele tests met de gepatchte bibliotheken en alle plugins uit de referentiebuild." % a["libdir"], "",
         "| Controle | Status | Details |", "|---|---|---|"]
    for c in checks:
        d = c["details"]
        d = "<br>".join(d) if isinstance(d, list) else str(d)
        L.append("| %s | %s | %s |" % (c["titel"], icon[c["status"]], d.replace("|", "\\|")))
    L += ["", "## Per bestand", "", "| Bestand | abidiff | Samenvatting |", "|---|---|---|"]
    for r in a["bestanden"]:
        if r["status"] != "identiek":
            L.append("| `%s` | %s | %s |" % (r["bestand"], r["status"], r["samenvatting"]))
    L.append("")
    L.append("%d bestanden zonder enig ABI-verschil." % len(by.get("identiek", [])))
    if structs:
        L += ["", "## Gewijzigde typen", "",
              "Uit de abidiff-uitvoer: typen die via geëxporteerde functies of variabelen zichtbaar zijn en een "
              "andere indeling hebben. Plugins uit dit artifact zijn tegen de nieuwe indeling gebouwd.", "",
              "| Type | Wijzigingen | Gezien in |", "|---|---|---|"]
        for t in sorted(structs):
            e = structs[t]
            L.append("| `%s` | %s | %s |" % (t, "<br>".join(sorted(e["wijzigingen"])[:12]).replace("|", "\\|"),
                                            ", ".join(sorted(e["bestanden"])[:6])))
    L += ["", "Betekenis: 'identiek' = geen verschil in geëxporteerde functies, variabelen of de typen daarvan. "
          "'gewijzigd' = verschil dat abidiff niet als onverenigbaar aanmerkt (bijvoorbeeld een toegevoegde functie); "
          "aandachtspunten (gewijzigde grootte of offset van een structuur) worden afzonderlijk vermeld. "
          "'incompatibel' = een geëxporteerde functie of variabele is verdwenen."]
    with open(os.path.join(out, "resultaat.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "diff":
        cmd_diff(sys.argv[2], sys.argv[3], sys.argv[4])
    elif len(sys.argv) >= 3 and sys.argv[1] == "rapport":
        sys.exit(cmd_rapport(sys.argv[2]))
    else:
        print(__doc__)
        sys.exit(2)
