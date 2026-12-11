# -*- coding: utf-8 -*-
"""Vergelijkt de belasting- en stabiliteitsmetingen van de gepatchte build
met die van de referentiebuild (tests/load/load.py) en schrijft
resultaat.json en resultaat.md.

Gebruik: compare.py <uitvoermap met vanilla/ en patched/>

Beoordeling (gepatcht tegen referentie, op dezelfde runner, afwisselende
rondes):
  FAIL    crash (panic, signaal, segfault) in de gepatchte build; meer
          clientfouten dan de referentie (> 1 procentpunt); een herstart
          die mislukt waar de referentie slaagt; valgrind: meer
          geheugenfouten of meer 'definitely lost' dan de referentie, of
          een sessie die niet afloopt; geheugengroei in een lang-levend
          proces van meer dan 2 MB per 1000 sessies boven de referentie.
  WARNING doorvoer < 85% of CPU per bewerking > 120% van de referentie;
          p95-latentie van een bewerking > 150%; piekgeheugen > 125% + 20 MB;
          geheugengroei > 256 KB per 1000 sessies boven de referentie;
          meer fatale logmeldingen dan de referentie.
Meetruis op gedeelde runners is reëel; daarom twee afwisselende rondes per
build en ruime marges. Een WARNING is een signaal om te herhalen, geen
bewijs van een regressie."""
import json
import os
import sys

OUT = sys.argv[1]
MODES = ("vanilla", "patched")
NAMES = {"vanilla": "referentie", "patched": "gepatcht"}
CHECKS = []
ORDER = {"PASS": 0, "INFO": 0, "WARNING": 1, "FAIL": 2}


def load(mode, prefix):
    d = os.path.join(OUT, mode)
    res = []
    if os.path.isdir(d):
        for n in sorted(os.listdir(d)):
            if n.startswith(prefix) and n.endswith(".json"):
                with open(os.path.join(d, n), encoding="utf-8") as f:
                    res.append(json.load(f))
    return res


def check(cid, title, status, detail):
    CHECKS.append({"id": cid, "titel": title, "status": status, "details": detail})


def rounds_summary(rounds):
    ops, cpu_s, dur, rss, procs, crashes, fatal = {}, 0.0, 0.0, 0, 0, [], []
    for r in rounds:
        for k, v in r["bewerkingen"].items():
            o = ops.setdefault(k, {"aantal": 0, "fouten": 0, "per_seconde": [], "p95_ms": [], "p99_ms": []})
            o["aantal"] += v["aantal"]
            o["fouten"] += v["fouten"]
            o["per_seconde"].append(v["per_seconde"] or 0)
            if v["p95_ms"] is not None:
                o["p95_ms"].append(v["p95_ms"])
            if v["p99_ms"] is not None:
                o["p99_ms"].append(v["p99_ms"])
        m = r.get("middelen", {})
        cpu_s += m.get("cpu_seconden") or 0
        dur += r.get("duur_s") or 0
        rss = max(rss, m.get("rss_kb_max") or 0)
        procs = max(procs, m.get("processen_max") or 0)
        crashes += r.get("logmeldingen", {}).get("crashes", [])
        fatal += r.get("logmeldingen", {}).get("fataal", [])
    for o in ops.values():
        o["per_seconde"] = round(sum(o["per_seconde"]) / max(1, len(o["per_seconde"])), 2)
        o["p95_ms"] = round(sum(o["p95_ms"]) / len(o["p95_ms"]), 1) if o["p95_ms"] else None
        o["p99_ms"] = max(o["p99_ms"]) if o["p99_ms"] else None
    total = sum(o["aantal"] for o in ops.values())
    errors = sum(o["fouten"] for o in ops.values())
    return {"rondes": len(rounds), "bewerkingen": ops, "totaal": total, "fouten": errors,
            "per_seconde": round(total / dur, 1) if dur else 0, "cpu_kernen": round(cpu_s / dur, 2) if dur else 0,
            "cpu_ms_per_bewerking": round(cpu_s * 1000.0 / total, 3) if total else None, "rss_kb_max": rss,
            "processen_max": procs, "crashes": crashes, "fataal": fatal}


def stop_details(H):
    """Stoptijden per pad: 'doveadm stop' (master stopt, kindprocessen met
    actieve clients mogen tot 30 s afronden) en SIGTERM aan alle processen
    (zoals 'systemctl stop' met de DirectAdmin-unit)."""
    out = []
    for wijze, titel in (("doveadm", "'doveadm stop'"), ("systemd", "SIGTERM aan alle processen (zoals systemctl stop)")):
        parts = []
        for m, naam in (("vanilla", "referentie"), ("patched", "gepatcht")):
            st = [e["stop"] for e in H[m]["gebeurtenissen"]
                  if e.get("soort") == "herstart" and e.get("wijze") == wijze and isinstance(e.get("stop"), dict)]
            ms = [x["master_s"] for x in st if x.get("master_s") is not None]
            al = [x["alle_s"] for x in st if x.get("alle_s") is not None]
            if st:
                parts.append("%s master max. %.1f s, alle processen max. %.1f s (%d keer)"
                             % (naam, max(ms) if ms else -1, max(al) if al else -1, len(st)))
        if parts:
            out.append("%s: %s" % (titel, "; ".join(parts)))
    nm = {}
    for e in H["patched"]["gebeurtenissen"]:
        if e.get("wijze") == "doveadm" and isinstance(e.get("stop"), dict):
            for k, v in e["stop"].get("na_master", {}).items():
                nm[k] = max(nm.get(k, 0), v)
    if nm:
        out.append("gepatcht, na het stoppen van de master nog actief (max. per soort): "
                   + ", ".join("%s x%d" % kv for kv in sorted(nm.items())))
    return out


def pctchg(a, b):
    return "%+.0f%%" % ((b - a) * 100.0 / a) if a else "n.v.t."


def main():
    R = dict((m, rounds_summary(load(m, "ronde-"))) for m in MODES)
    S = dict((m, (load(m, "soak-") or [None])[0]) for m in MODES)
    H = dict((m, (load(m, "herstarts-") or [None])[0]) for m in MODES)
    V = dict((m, (load(m, "valgrind-") or [None])[0]) for m in MODES)
    ref, pat = R["vanilla"], R["patched"]

    if not ref["rondes"] or not pat["rondes"]:
        check("rondes", "Belastingrondes uitgevoerd", "FAIL",
              "rondes: referentie %d, gepatcht %d" % (ref["rondes"], pat["rondes"]))
    else:
        check("rondes", "Belastingrondes uitgevoerd", "PASS",
              "%d rondes per build, afwisselend; %d en %d bewerkingen" % (ref["rondes"], ref["totaal"], pat["totaal"]))

    # Crashes in alle onderdelen
    crash = {}
    for m in MODES:
        c = list(R[m]["crashes"])
        for part in (S[m], H[m]):
            if part:
                c += part.get("logmeldingen", {}).get("crashes", [])
        crash[m] = c
    if crash["patched"]:
        check("crashes", "Geen procescrashes (panic, signaal, segfault)", "FAIL",
              ["gepatcht: %d meldingen%s" % (len(crash["patched"]), "; referentie ook: %d" % len(crash["vanilla"])
                                              if crash["vanilla"] else "")] + crash["patched"][:5])
    else:
        check("crashes", "Geen procescrashes (panic, signaal, segfault)", "PASS",
              "geen in de gepatchte build" + ("; referentie: %d" % len(crash["vanilla"]) if crash["vanilla"] else
                                              "; ook niet in de referentie"))
    fat = dict((m, len(R[m]["fataal"]) + sum(len((p or {}).get("logmeldingen", {}).get("fataal", []))
                                             for p in (S[m], H[m]))) for m in MODES)
    check("fataal", "Fatale logmeldingen niet vaker dan in de referentie",
          "WARNING" if fat["patched"] > fat["vanilla"] else "PASS",
          "referentie %d, gepatcht %d" % (fat["vanilla"], fat["patched"]))

    # Clientfouten
    def rate(x):
        return x["fouten"] * 100.0 / max(1, x["totaal"] + x["fouten"])
    rv, rp = rate(ref), rate(pat)
    st = "FAIL" if rp > rv + 1.0 and pat["fouten"] >= 5 else ("WARNING" if rp > rv + 0.2 and pat["fouten"] >= 5 else "PASS")
    det = ["foutpercentage referentie %.3f%% (%d), gepatcht %.3f%% (%d)" % (rv, ref["fouten"], rp, pat["fouten"])]
    for k, o in sorted(pat["bewerkingen"].items()):
        if o["fouten"]:
            det.append("%s: %d fouten (referentie %d)" % (k, o["fouten"],
                                                         ref["bewerkingen"].get(k, {}).get("fouten", 0)))
    check("clientfouten", "Clientfouten onder belasting", st, det)

    # Doorvoer en CPU
    if ref["per_seconde"]:
        ratio = pat["per_seconde"] / ref["per_seconde"]
        check("doorvoer", "Doorvoer (bewerkingen per seconde)", "WARNING" if ratio < 0.85 else "PASS",
              "referentie %.1f/s, gepatcht %.1f/s (%s)" % (ref["per_seconde"], pat["per_seconde"],
                                                          pctchg(ref["per_seconde"], pat["per_seconde"])))
    if ref["cpu_ms_per_bewerking"] and pat["cpu_ms_per_bewerking"]:
        ratio = pat["cpu_ms_per_bewerking"] / ref["cpu_ms_per_bewerking"]
        check("cpu", "CPU-gebruik van Dovecot per bewerking", "WARNING" if ratio > 1.2 else "PASS",
              "referentie %.3f ms, gepatcht %.3f ms (%s); gemiddeld %.2f en %.2f kernen" % (
                  ref["cpu_ms_per_bewerking"], pat["cpu_ms_per_bewerking"],
                  pctchg(ref["cpu_ms_per_bewerking"], pat["cpu_ms_per_bewerking"]), ref["cpu_kernen"],
                  pat["cpu_kernen"]))
    slow = []
    for k, o in sorted(pat["bewerkingen"].items()):
        r = ref["bewerkingen"].get(k)
        if r and r["p95_ms"] and o["p95_ms"] and o["aantal"] >= 20 and o["p95_ms"] > 1.5 * r["p95_ms"] \
                and o["p95_ms"] - r["p95_ms"] > 5:
            slow.append("%s: p95 %.1f ms tegen %.1f ms" % (k, o["p95_ms"], r["p95_ms"]))
    check("latentie", "p95-latentie per bewerking", "WARNING" if slow else "PASS",
          slow or "geen bewerking meer dan 50% trager")
    if ref["rss_kb_max"]:
        st = "WARNING" if pat["rss_kb_max"] > 1.25 * ref["rss_kb_max"] + 20480 else "PASS"
        check("geheugen", "Piekgeheugen van alle Dovecot-processen samen", st,
              "referentie %d MB, gepatcht %d MB; max. %d en %d processen" % (
                  ref["rss_kb_max"] // 1024, pat["rss_kb_max"] // 1024, ref["processen_max"], pat["processen_max"]))

    # Soak: geheugengroei lang-levende processen
    if S["vanilla"] and S["patched"]:
        gv, gp = S["vanilla"]["groei_kb_per_1000_sessies"], S["patched"]["groei_kb_per_1000_sessies"]
        st, det = "PASS", []
        for c in sorted(set(gv) | set(gp)):
            a, b = gv.get(c, 0), gp.get(c, 0)
            det.append("%s: referentie %.0f KB, gepatcht %.0f KB per 1000 sessies" % (c, a, b))
            if b > a + 2048:
                st = "FAIL"
            elif b > a + 256 and st == "PASS":
                st = "WARNING"
        det.append("sessies: referentie %d, gepatcht %d" % (S["vanilla"]["sessies"], S["patched"]["sessies"]))
        fs = sum(o["fouten"] for o in S["patched"]["bewerkingen"].values())
        if fs:
            det.append("gepatcht: %d mislukte sessies" % fs)
            st = "FAIL" if fs > sum(o["fouten"] for o in S["vanilla"]["bewerkingen"].values()) + 5 else st
        check("lekken", "Geheugengroei bij herhaald in- en uitloggen (master, auth, anvil, stats, log, config)",
              st, det)
    else:
        check("lekken", "Geheugengroei bij herhaald in- en uitloggen", "FAIL", "soak-resultaten ontbreken")

    # Herstarts
    if H["vanilla"] and H["patched"]:
        fv, fp = len(H["vanilla"]["mislukt"]), len(H["patched"]["mislukt"])
        st = "FAIL" if fp > fv else ("WARNING" if fp else "PASS")
        n = len(H["patched"]["gebeurtenissen"])
        det = ["gepatcht: %d van %d reloads/herstarts mislukt; referentie: %d" % (fp, n, fv)]
        det += stop_details(H)
        det += [json.dumps(e, ensure_ascii=False, sort_keys=True) for e in H["patched"]["mislukt"][:3]]
        if H["patched"].get("achtergebleven_processen"):
            det += H["patched"]["achtergebleven_processen"]
            st = "WARNING" if st == "PASS" else st
        check("herstarts", "Herhaalde reloads en herstarts onder belasting", st, det)
    else:
        check("herstarts", "Herhaalde reloads en herstarts onder belasting", "FAIL", "resultaten ontbreken")

    # valgrind
    if V["vanilla"] and V["patched"]:
        st, det = "PASS", []
        for case in sorted(V["patched"]["gevallen"]):
            p = V["patched"]["gevallen"][case]
            r = V["vanilla"]["gevallen"].get(case, {})
            line = "%s: fouten %d/%d, definitely lost %d/%d bytes (referentie/gepatcht)%s" % (
                case, r.get("fouten", -1), p["fouten"], r.get("definitely_lost_bytes", -1),
                p["definitely_lost_bytes"], "" if p["sessie_compleet"] else "; sessie NIET compleet")
            det.append(line)
            if not p["sessie_compleet"]:
                st = "FAIL" if r.get("sessie_compleet") else ("WARNING" if st == "PASS" else st)
            elif p["fouten"] > r.get("fouten", 0) or p["definitely_lost_bytes"] > r.get("definitely_lost_bytes", 0):
                st = "FAIL"
            if p.get("antwoorden") and r.get("antwoorden") and p["antwoorden"] != r["antwoorden"]:
                det.append("%s: andere IMAP-antwoorden: referentie %s, gepatcht %s" % (case, r["antwoorden"],
                                                                                       p["antwoorden"]))
                st = "FAIL"
        check("valgrind", "valgrind (memcheck): IMAP, POP3, LMTP met Sieve, ManageSieve, doveadm", st, det)
    else:
        check("valgrind", "valgrind (memcheck)", "FAIL", "resultaten ontbreken")

    worst = max((c["status"] for c in CHECKS), key=lambda s: ORDER[s]) if CHECKS else "FAIL"
    res = {"ok": worst != "FAIL", "oordeel": worst, "controles": CHECKS,
           "samenvatting": dict((NAMES[m], dict((k, v) for k, v in R[m].items() if k != "bewerkingen"))
                                for m in MODES),
           "bewerkingen": dict((NAMES[m], R[m]["bewerkingen"]) for m in MODES)}
    with open(os.path.join(OUT, "resultaat.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)

    icon = {"PASS": "✅", "WARNING": "⚠️", "FAIL": "❌", "INFO": "ℹ️"}
    L = ["# Belasting- en stabiliteitstest: gepatcht tegen referentie", "",
         "Resultaat: **%s**" % {"PASS": "GESLAAGD", "WARNING": "GESLAAGD MET WAARSCHUWINGEN", "FAIL": "MISLUKT"}[worst],
         "", "Zelfde runner, afwisselende rondes (referentie, gepatcht, referentie, gepatcht), dezelfde "
         "synthetische belasting en dezelfde berichten. Container zonder netwerk; alleen 127.0.0.1.", "",
         "| Controle | Status | Details |", "|---|---|---|"]
    for c in CHECKS:
        d = c["details"]
        d = "<br>".join(d) if isinstance(d, list) else str(d)
        L.append("| %s | %s | %s |" % (c["titel"], icon[c["status"]], d.replace("|", "\\|")))
    L += ["", "## Bewerkingen (gemiddeld per ronde)", "",
          "| Bewerking | Referentie per s | Gepatcht per s | Referentie p95 ms | Gepatcht p95 ms | Fouten ref/gepatcht |",
          "|---|---|---|---|---|---|"]
    for k in sorted(set(ref["bewerkingen"]) | set(pat["bewerkingen"])):
        a, b = ref["bewerkingen"].get(k, {}), pat["bewerkingen"].get(k, {})
        L.append("| %s | %s | %s | %s | %s | %s/%s |" % (k, a.get("per_seconde", "-"), b.get("per_seconde", "-"),
                                                         a.get("p95_ms", "-"), b.get("p95_ms", "-"),
                                                         a.get("fouten", "-"), b.get("fouten", "-")))
    L += ["", "## Middelen", "", "| | Referentie | Gepatcht |", "|---|---|---|"]
    for k, t in (("per_seconde", "bewerkingen per seconde"), ("cpu_kernen", "CPU (gemiddeld aantal kernen)"),
                 ("cpu_ms_per_bewerking", "CPU-ms per bewerking"), ("rss_kb_max", "piekgeheugen (KB)"),
                 ("processen_max", "max. aantal processen")):
        L.append("| %s | %s | %s |" % (t, ref.get(k), pat.get(k)))
    L += ["", "Wat de test omvat: gelijktijdige IMAP-sessies (fetch, search, store, append, status), "
          "THREAD/SORT/SEARCH op een mailbox van ruim 10.000 berichten (met draden en grote berichten), herhaald "
          "inloggen en uitloggen (IMAPS en STARTTLS), POP3-sessies, gelijktijdige LMTP-aflevering met Sieve "
          "(fileinto, body, imap4flags, variables, regex) en zstd-compressie, berichten tot 5 MB, ManageSieve, "
          "herhaalde reloads en herstarts onder belasting, geheugengroei van lang-levende processen en valgrind-"
          "memcheck van complete sessies.", "",
          "Niet gemeten: langdurige belasting over dagen, echte clientmixen en -aantallen zoals op DA01, "
          "Exim en Roundcube onder belasting (zie de integratietest voor de functionele keten)."]
    with open(os.path.join(OUT, "resultaat.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
