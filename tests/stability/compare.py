# -*- coding: utf-8 -*-
"""Beoordeelt de langdurige stabiliteitstest (tests/stability/soak.py).

Gebruik:
  compare.py een <resultaat.json> <resultaat.md>
      Samenvatting van één build: de harde controles van soak.py en de
      kerncijfers.
  compare.py vergelijk <referentie.json> <gepatcht.json> <uitvoermap>
      Vergelijkt de gepatchte build met de referentiebuild en schrijft
      vergelijking.json en vergelijking.md. Exitcode 1 bij FAIL.

Beoordeling van de vergelijking (gepatcht tegen referentie):
  FAIL    de gepatchte build voldoet niet aan de harde controles van de test
          (crash, verloren bericht, beschadigde index, vastloper, herstart
          zonder herstel, wachtrij niet leeg, doordraaiend proces, meer dan
          0,5% fouten buiten herstarts); de referentie voldoet zelf niet (de
          vergelijking is dan niet betrouwbaar); de twee runs zijn niet
          dezelfde test; foutpercentage buiten herstarts meer dan 0,2
          procentpunt boven de referentie; geheugen van een lang-levend
          proces groeit meer dan 5 MB én meer dan 1 MB per uur boven de
          referentie; meer achtergebleven sessieprocessen dan de referentie;
          herstel na een herstart duurt meer dan twee keer zo lang plus 15 s.
  WARNING kleinere verschillen in dezelfde richting; CPU per bewerking boven
          130% van de referentie; p95-latentie boven 150% plus 50 ms; minder
          dan 90% van de bewerkingen; nieuwe soorten logmeldingen; meer
          dubbele berichten; langere Exim-wachtrij.
De twee builds draaien gelijktijdig op twee afzonderlijke GitHub-hosted
runners. Die kunnen verschillen in processor en drukte; CPU- en
latentieverschillen zijn daarom een signaal om te herhalen, geen bewijs van
een regressie. Geheugengroei, fouten, verloren berichten en indexen hangen
daar niet van af."""
import json
import os
import re
import sys

ORDER = {"PASS": 0, "INFO": 0, "WARNING": 1, "FAIL": 2}
ICON = {"PASS": "✅", "WARNING": "⚠️", "FAIL": "❌", "INFO": "ℹ️"}
NAMES = ("referentie", "gepatcht")


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (IOError, OSError, ValueError):
        return {"oordeel": {"ok": False, "controles": [{"wat": "resultaat ontbreekt of is onleesbaar", "ok": False}]}}


def g(d, *keys, **kw):
    """Geneste waarde; ontbrekend geeft de standaardwaarde (default=None)."""
    for k in keys:
        if not isinstance(d, dict) or k not in d:
            return kw.get("default")
        d = d[k]
    return kw.get("default") if d is None else d


def num(v, fmt="%s"):
    return "-" if v is None else fmt % v


def mf_safe(text):
    return str(text)[:300].replace("`", "'").replace("|", "/")


def complete(res):
    return isinstance(res.get("bewerkingen"), dict) and isinstance(res.get("metingen"), dict)


def totals(res):
    """Afgeleide kerncijfers van één build."""
    ops = res.get("bewerkingen") or {}
    total = sum(o.get("aantal", 0) for o in ops.values())
    out = g(res, "fouten", "buiten_herstart", default=0)
    during = g(res, "fouten", "tijdens_herstart", default=0)
    cpu = (g(res, "metingen", "fase_a", "cpu_seconden", default=0.0)
           + g(res, "metingen", "fase_b", "cpu_seconden", default=0.0))
    wins = res.get("vensters") or []
    durs = [w["eind"] - w["begin"] for w in wins if w.get("eind") and w.get("begin")]
    rec = [w["herstel_s"] for w in wins if w.get("herstel_s") is not None]
    return {
        "bewerkingen": total,
        "fouten_buiten_herstart": out,
        "fouten_tijdens_herstart": during,
        "foutpercentage_buiten_herstart": round(out * 100.0 / total, 4) if total else None,
        "cpu_seconden": round(cpu, 1),
        "cpu_ms_per_bewerking": round(cpu * 1000.0 / total, 3) if total else None,
        "rss_mb_max": max(g(res, "metingen", "fase_a", "rss_mb_max", default=0),
                          g(res, "metingen", "fase_b", "rss_mb_max", default=0)),
        "processen_max": max(g(res, "metingen", "fase_a", "processen_max", default=0),
                             g(res, "metingen", "fase_b", "processen_max", default=0)),
        "rss_helling_mb_per_uur": g(res, "metingen", "rss_totaal_helling_mb_per_uur"),
        "geheugen_vrij_mb_min": min(g(res, "metingen", "fase_a", "geheugen_vrij_mb_min", default=0),
                                    g(res, "metingen", "fase_b", "geheugen_vrij_mb_min", default=0)),
        "exim_wachtrij_max": max(g(res, "metingen", "fase_a", "exim_wachtrij_max", default=0),
                                 g(res, "metingen", "fase_b", "exim_wachtrij_max", default=0)),
        "cycli": len(wins),
        "herstarts": len([w for w in wins if w.get("soort") == "herstart"]),
        "reloads": len([w for w in wins if w.get("soort") == "reload"]),
        "herstarts_exim": len([w for w in wins if w.get("soort") == "herstart-exim"]),
        "cyclus_max_s": round(max(durs), 1) if durs else None,
        "herstel_max_s": max(rec) if rec else None,
        "aangenomen": g(res, "berichten", "aangenomen"),
        "aanwezig": g(res, "berichten", "aanwezig"),
        "verloren": g(res, "berichten", "verloren_aantal"),
        "dubbel": g(res, "berichten", "dubbel_aantal"),
        "geweigerd": g(res, "berichten", "geweigerd"),
        "verwijderd": g(res, "berichten", "verwijderd"),
        "berichten_in_mailboxen": g(res, "indexen", "berichten_totaal"),
        "mappen": g(res, "indexen", "mappen"),
        "crashes": g(res, "logs", "crashes_aantal"),
        "fataal": g(res, "logs", "fataal_aantal"),
        "index_meldingen": g(res, "logs", "index_meldingen_aantal"),
        "sessieprocessen_na_afloop": len(g(res, "na_afloop", "sessieprocessen_na_210s", default=[])),
        "mail_op_schijf_mb": g(res, "getest", "mail_op_schijf_mb"),
    }


KEY_ROWS = (
    ("bewerkingen", "bewerkingen totaal"),
    ("fouten_buiten_herstart", "fouten buiten herstarts"),
    ("foutpercentage_buiten_herstart", "foutpercentage buiten herstarts (%)"),
    ("fouten_tijdens_herstart", "fouten tijdens herstarts (verwacht: clients verbinden opnieuw)"),
    ("aangenomen", "berichten aangenomen (LMTP, SMTP, APPEND)"),
    ("aanwezig", "daarvan aanwezig bij de ontvanger"),
    ("verloren", "verloren berichten"),
    ("dubbel", "dubbel afgeleverd (opnieuw aangeboden na een herstart)"),
    ("verwijderd", "verwijderd (EXPUNGE) en niet teruggekomen"),
    ("berichten_in_mailboxen", "berichten in alle mailboxen na afloop"),
    ("mappen", "mappen gecontroleerd (index tegen Maildir, hersynchronisatie)"),
    ("cycli", "cycli in fase B"),
    ("herstarts", "waarvan herstart van Dovecot"),
    ("reloads", "waarvan reload van Dovecot"),
    ("herstarts_exim", "waarvan herstart van Exim"),
    ("cyclus_max_s", "langste cyclus (opdracht plus herstel, s)"),
    ("herstel_max_s", "langste herstel na de opdracht (s)"),
    ("cpu_seconden", "CPU-seconden van Dovecot"),
    ("cpu_ms_per_bewerking", "CPU-ms per bewerking"),
    ("rss_mb_max", "piekgeheugen van alle Dovecot-processen (MB)"),
    ("rss_helling_mb_per_uur", "helling van het totale geheugen in fase A (MB per uur)"),
    ("processen_max", "max. aantal Dovecot-processen"),
    ("geheugen_vrij_mb_min", "minimaal beschikbaar geheugen in de VM (MB)"),
    ("exim_wachtrij_max", "langste Exim-wachtrij tijdens de test"),
    ("crashes", "crashmeldingen in de logs"),
    ("fataal", "fatale meldingen in de logs"),
    ("index_meldingen", "meldingen over beschadigde indexen"),
    ("sessieprocessen_na_afloop", "sessieprocessen 210 s na afloop nog actief"),
    ("mail_op_schijf_mb", "mail op schijf na afloop (MB)"),
)


def tested_lines(builds):
    L = []
    res = builds[0][1]
    t = res.get("getest") or {}
    if t.get("artifact_sha256"):
        L.append("- Gepatcht artifact: `%s`, SHA-256 `%s`" % (t.get("artifact", "?"), t["artifact_sha256"]))
    if t.get("referentie_stage_sha256"):
        L.append("- Referentiebuild (stage.tar.gz), SHA-256 `%s`" % t["referentie_stage_sha256"])
    if t.get("bron_run"):
        L.append("- Beide builds komen uit workflow-run %s (commit `%s`); de testcode is van commit `%s`"
                 % (t["bron_run"], t.get("bron_commit", "?"), t.get("commit_tests", "?")))
    for name, r in builds:
        tt = r.get("getest") or {}
        if r.get("versie") or tt:
            L.append("- %s: Dovecot %s; VM met %s vCPU's en %s MB geheugen, kernel %s, processor van de runner: %s"
                     % (name, r.get("versie", "?"), tt.get("cpus", "?"), tt.get("geheugen_mb", "?"),
                        tt.get("kernel", "?"), tt.get("cpu_model", "?")))
    return L


def verdict_table(builds):
    names = []
    for _, r in builds:
        for c in g(r, "oordeel", "controles", default=[]):
            if c["wat"] not in names:
                names.append(c["wat"])
    L = ["| Harde controle | %s |" % " | ".join(n.capitalize() for n, _ in builds),
         "|---|%s" % ("---|" * len(builds))]
    for w in names:
        cells = []
        for _, r in builds:
            st = [c["ok"] for c in g(r, "oordeel", "controles", default=[]) if c["wat"] == w]
            cells.append("-" if not st else (ICON["PASS"] if st[0] else ICON["FAIL"]))
        L.append("| %s | %s |" % (w.replace("|", "\\|"), " | ".join(cells)))
    return L


def key_table(builds, T):
    L = ["| | %s |" % " | ".join(n.capitalize() for n, _ in builds), "|---|%s" % ("---|" * len(builds))]
    for k, title in KEY_ROWS:
        L.append("| %s | %s |" % (title, " | ".join(num(T[n].get(k)) for n, _ in builds)))
    return L


def ops_table(builds):
    names = sorted(set(k for _, r in builds for k in (r.get("bewerkingen") or {})))
    head = ["Bewerking"]
    for n, _ in builds:
        head += ["%s aantal" % n, "fouten", "p50 ms", "p95 ms", "p99 ms", "max ms"]
    L = ["| %s |" % " | ".join(head), "|%s" % ("---|" * len(head))]
    for k in names:
        row = [k]
        for _, r in builds:
            o = (r.get("bewerkingen") or {}).get(k, {})
            row += [num(o.get("aantal")), num(o.get("fouten")), num(o.get("p50_ms")), num(o.get("p95_ms")),
                    num(o.get("p99_ms")), num(o.get("max_ms"))]
        L.append("| %s |" % " | ".join(row))
    return L


def growth_table(builds):
    comms = sorted(set(k for _, r in builds for k in g(r, "metingen", "lang_levend_fase_a", default={})))
    head = ["Proces"]
    for n, _ in builds:
        head += ["%s groei kB" % n, "helling kB/uur", "geheugen eind kB", "groei open bestanden"]
    L = ["| %s |" % " | ".join(head), "|%s" % ("---|" * len(head))]
    for c in comms:
        row = [c]
        for _, r in builds:
            x = g(r, "metingen", "lang_levend_fase_a", c, default={})
            row += [num(x.get("groei_kb")), num(x.get("helling_kb_per_uur")), num(x.get("rss_kb_eind")),
                    num(x.get("fd_groei"))]
        L.append("| %s |" % " | ".join(row))
    return L


def windows_table(builds):
    n = max([len(r.get("vensters") or []) for _, r in builds] or [0])
    head = ["#", "Soort"]
    for name, _ in builds:
        head += ["%s cyclus s" % name, "herstel s", "exitcode"]
    L = ["| %s |" % " | ".join(head), "|%s" % ("---|" * len(head))]
    for i in range(n):
        kind, row = "-", []
        for _, r in builds:
            ws = r.get("vensters") or []
            if i < len(ws):
                w = ws[i]
                kind = w.get("soort", kind)
                row += ["%.1f" % (w["eind"] - w["begin"]), num(w.get("herstel_s")), num(w.get("rc"))]
            else:
                row += ["-", "-", "-"]
        L.append("| %d | %s | %s |" % (i + 1, kind, " | ".join(row)))
    return L


def series_lines(builds):
    L = []
    for name, r in builds:
        s = g(r, "metingen", "reeks_minuut_rssmb_processen", default=[])
        if s:
            L.append("- %s, geheugen in MB per 5 minuten (totaal van alle Dovecot-processen): %s"
                     % (name, " ".join(str(x[1]) for x in s)))
    return L


def kind_context(k):
    """Bij een soort logmelding: hoeveel ervan tijdens een herstart of reload
    vielen en welke diensten haar schreven (als de test dat heeft vastgelegd)."""
    if "tijdens_herstart" not in k:
        return ""
    return " (%d tijdens een herstart of reload; dienst: %s)" % (
        k["tijdens_herstart"], ", ".join(k.get("diensten") or []) or "onbekend")


def log_lines(builds):
    L = []
    for name, r in builds:
        kinds = g(r, "logs", "meldingen_per_soort", default=[])
        L.append("")
        L.append("%s: %d soort(en) Error/Warning-regels in de Dovecot-logs%s" % (
            name.capitalize(), len(kinds), ":" if kinds else "."))
        for k in kinds[:12]:
            L.append("- %d x `%s`%s" % (k["aantal"], k["voorbeeld"][:200].replace("`", "'"), kind_context(k)))
        for note in g(r, "fouten", "opmerkingen", default=[]):
            L.append("")
            L.append("%s: opmerking van de test: %s" % (name.capitalize(), mf_safe(note)))
        ex = g(r, "fouten", "voorbeelden", default=[])
        if ex:
            L.append("")
            L.append("%s: voorbeelden van clientfouten buiten herstarts:" % name.capitalize())
            for e in ex[:8]:
                L.append("- `%s`" % e[:200].replace("`", "'"))
        for key, title in (("verloren", "verloren berichten"), ("dubbel", "dubbel afgeleverd"),
                           ("verwijderd_nog_aanwezig", "verwijderd maar nog aanwezig"),
                           ("geweigerd_toch_aanwezig", "geweigerd maar toch aanwezig")):
            items = g(r, "berichten", key, default=[])
            if items:
                L.append("")
                L.append("%s: %s (eerste %d): %s" % (name.capitalize(), title, len(items), ", ".join(items[:10])))
        for key, title in (("index_ongelijk_aan_maildir", "index ongelijk aan de Maildir"),
                           ("gewijzigd_door_resync", "gewijzigd door hersynchronisatie"),
                           ("resync_fouten", "fouten bij hersynchronisatie")):
            items = g(r, "indexen", key, default=[])
            if items:
                L.append("")
                L.append("%s: %s: %s" % (name.capitalize(), title, "; ".join(items[:10])))
        for key, title in (("crashes", "crashmeldingen"), ("index_meldingen", "meldingen over indexen")):
            items = g(r, "logs", key, default=[])
            if items:
                L.append("")
                L.append("%s: %s:" % (name.capitalize(), title))
                for e in items[:8]:
                    L.append("- `%s`" % str(e)[-220:].replace("`", "'"))
        na = r.get("na_afloop") or {}
        if na.get("doordraaiende_processen") or na.get("wachtrij_rest"):
            L.append("")
            L.append("%s: na afloop: %s %s" % (name.capitalize(), "; ".join(na.get("doordraaiende_processen") or []),
                                              ("wachtrij: " + na["wachtrij_rest"][:400]) if na.get("wachtrij_rest") else ""))
    return L


SCOPE = [
    "Wat de test omvat: gelijktijdige IMAP-sessies (lezen, zoeken, vlaggen, APPEND, EXPUNGE, SORT en THREAD), "
    "een grote mailbox (THREAD, SORT, SEARCH), herhaald in- en uitloggen via IMAPS en STARTTLS (ook met een fout "
    "wachtwoord), POP3, LMTP-aflevering met Sieve en zstd-compressie, SMTP via Exim (poort 25 en aangemeld via "
    "587), ManageSieve en Roundcube (inloggen, berichtenlijst, versturen), eerst doorlopend en daarna met "
    "herhaalde herstarts en reloads van Dovecot en herstarts van Exim terwijl de aflevering doorloopt. Na afloop "
    "wordt elk aangenomen bericht teruggezocht en wordt elke index met de Maildir vergeleken en geforceerd "
    "gehersynchroniseerd.",
    "",
    "Wat de test niet aantoont: gedrag over dagen of weken, de werkelijke clientmix en aantallen van DA01, de "
    "eigen configuratie en gegevens van DA01 (de VM gebruikt de standaardconfiguratie van DirectAdmin 1.717 en "
    "synthetische mailboxen), MariaDB Enterprise (de VM gebruikt 10.6 Community) en hardware- of opslagfouten.",
]


def render_one(name, res):
    T = {name: totals(res)}
    builds = [(name, res)]
    ok = bool(g(res, "oordeel", "ok", default=False))
    L = ["# Langdurige stabiliteitstest (%s)" % name, "",
         "Resultaat van deze build op zich: **%s**" % ("GESLAAGD" if ok else "MISLUKT"), ""]
    if res.get("uren") is not None:
        L += ["Duur: %s uur gecombineerde belasting (fase A doorlopend, fase B met herstarts en reloads elke %s s), "
              "%s werkers." % (res.get("uren"), num(res.get("herstart_interval_s"), "%.0f"), res.get("werkers")), ""]
    L += tested_lines(builds) + [""] + verdict_table(builds)
    if complete(res):
        L += ["", "## Kerncijfers", ""] + key_table(builds, T)
        L += ["", "## Bewerkingen", ""] + ops_table(builds)
        L += ["", "## Lang-levende processen in fase A (zonder herstarts)", ""] + growth_table(builds)
        L += [""] + series_lines(builds)
        L += ["", "## Herstarts en reloads in fase B", ""] + windows_table(builds)
        L += ["", "## Meldingen"] + log_lines(builds)
    return L


def compare(ref, pat):
    C = []

    def check(cid, title, status, detail):
        C.append({"id": cid, "titel": title, "status": status, "details": detail})

    builds = [("referentie", ref), ("gepatcht", pat)]
    T = {"referentie": totals(ref), "gepatcht": totals(pat)}
    tr, tp = T["referentie"], T["gepatcht"]

    # 1. Harde controles van elke build
    bad = dict((n, [c["wat"] for c in g(r, "oordeel", "controles", default=[]) if not c["ok"]]) for n, r in builds)
    okr, okp = bool(g(ref, "oordeel", "ok", default=False)), bool(g(pat, "oordeel", "ok", default=False))
    if not okp:
        check("hard", "Gepatchte build voldoet aan alle harde controles", "FAIL",
              ["gepatcht niet geslaagd: " + "; ".join(bad["gepatcht"] or ["geen resultaat"])]
              + (["referentie ook niet geslaagd: " + "; ".join(bad["referentie"] or ["geen resultaat"])] if not okr else []))
    elif not okr:
        check("hard", "Beide builds voldoen aan alle harde controles", "FAIL",
              ["de referentiebuild voldoet zelf niet (%s); de vergelijking is dan niet betrouwbaar. De gepatchte "
               "build voldoet wel." % "; ".join(bad["referentie"] or ["geen resultaat"])])
    else:
        check("hard", "Beide builds voldoen aan alle harde controles", "PASS",
              "%d controles per build: geen crashes, geen verloren berichten, indexen in orde, geen vastlopers, "
              "elke herstart hersteld, wachtrij leeg, geen doordraaiende processen"
              % len(g(pat, "oordeel", "controles", default=[])))

    if not (complete(ref) and complete(pat)):
        check("volledig", "Beide runs hebben metingen opgeleverd", "FAIL",
              "referentie: %s; gepatcht: %s" % ("ja" if complete(ref) else "nee", "ja" if complete(pat) else "nee"))
        return C, T

    # 2. Dezelfde test
    diff = []
    for k, title in (("uren", "duur"), ("werkers", "aantal werkers"), ("herstart_interval_s", "herstartinterval")):
        if ref.get(k) != pat.get(k):
            diff.append("%s: %s tegen %s" % (title, ref.get(k), pat.get(k)))
    for k, title in (("artifact_sha256", "artifact"), ("referentie_stage_sha256", "referentiebuild"),
                     ("bron_run", "bron-run"), ("commit_tests", "commit van de tests")):
        a, b = g(ref, "getest", k), g(pat, "getest", k)
        if a != b:
            diff.append("%s: %s tegen %s" % (title, a, b))
    vr, vp = ref.get("versie", ""), pat.get("versie", "")
    if "da8-security" in vr or "da8-security" not in vp:
        diff.append("versies: referentie '%s', gepatcht '%s'" % (vr, vp))
    cm = (g(ref, "getest", "cpu_model"), g(pat, "getest", "cpu_model"))
    same_cpu = cm[0] == cm[1]
    if diff:
        check("zelfde", "Beide runs zijn dezelfde test op dezelfde invoer", "FAIL", diff)
    else:
        check("zelfde", "Beide runs zijn dezelfde test op dezelfde invoer", "PASS",
              "%s uur, %s werkers, zelfde artifact en referentiebuild; referentie %s, gepatcht %s%s"
              % (ref.get("uren"), ref.get("werkers"), vr, vp,
                 "" if same_cpu else "; de runners hebben een verschillende processor (%s tegen %s)" % cm))

    # 3. Berichten
    det = ["referentie: %s aangenomen, %s aanwezig, %s verloren, %s dubbel" % (
        num(tr["aangenomen"]), num(tr["aanwezig"]), num(tr["verloren"]), num(tr["dubbel"])),
        "gepatcht: %s aangenomen, %s aanwezig, %s verloren, %s dubbel" % (
        num(tp["aangenomen"]), num(tp["aanwezig"]), num(tp["verloren"]), num(tp["dubbel"]))]
    st = "PASS"
    if (tp["verloren"] or 0) > 0:
        st = "FAIL"
    elif (tp["dubbel"] or 0) > max(3, 1.5 * (tr["dubbel"] or 0)):
        st = "WARNING"
        det.append("meer dubbele berichten dan de referentie (een bericht dat tijdens een herstart is aangeboden, "
                   "kan opnieuw worden aangeboden; dat is geen verlies)")
    if not tp["aangenomen"] or (tr["aangenomen"] and tp["aangenomen"] < 0.9 * tr["aangenomen"]):
        st = "WARNING" if st == "PASS" else st
        det.append("de gepatchte run heeft minder dan 90% van het aantal berichten van de referentie verwerkt")
    check("berichten", "Geen verloren berichten; elk aangenomen bericht staat bij de ontvanger", st, det)

    # 4. Fouten buiten herstarts
    pr, pp = tr["foutpercentage_buiten_herstart"] or 0.0, tp["foutpercentage_buiten_herstart"] or 0.0
    det = ["buiten herstarts: referentie %d van %d (%.3f%%), gepatcht %d van %d (%.3f%%)" % (
        tr["fouten_buiten_herstart"], tr["bewerkingen"], pr, tp["fouten_buiten_herstart"], tp["bewerkingen"], pp),
        "tijdens herstarts (verwacht): referentie %d, gepatcht %d" % (
        tr["fouten_tijdens_herstart"], tp["fouten_tijdens_herstart"])]
    st = "PASS"
    if pp > pr + 0.2:
        st = "FAIL"
    elif pp > pr + 0.05 and tp["fouten_buiten_herstart"] >= tr["fouten_buiten_herstart"] + 5:
        st = "WARNING"
    if st == "PASS" and tp["fouten_tijdens_herstart"] > 2 * tr["fouten_tijdens_herstart"] + 20:
        st = "WARNING"
        det.append("meer fouten tijdens herstarts dan de referentie")
    worse = []
    for k in sorted(set(g(ref, "fouten", "per_bewerking", default={})) | set(g(pat, "fouten", "per_bewerking", default={}))):
        a = g(ref, "fouten", "per_bewerking", k, default=[0, 0])
        b = g(pat, "fouten", "per_bewerking", k, default=[0, 0])
        if a[0] or b[0]:
            worse.append("%s %d/%d" % (k, a[0], b[0]))
    if worse:
        det.append("per bewerking buiten herstarts (referentie/gepatcht): " + ", ".join(worse))
    check("fouten", "Niet meer clientfouten dan de referentie", st, det)

    # 5. Geheugen van lang-levende processen
    gr, gp = g(ref, "metingen", "lang_levend_fase_a", default={}), g(pat, "metingen", "lang_levend_fase_a", default={})
    st, det = "PASS", []
    for c in sorted(set(gr) | set(gp)):
        a, b = gr.get(c), gp.get(c)
        if not a or not b:
            det.append("%s: alleen gemeten in %s" % (c, "de referentie" if a else "de gepatchte build"))
            continue
        line = "%s: groei %+d kB tegen %+d kB, helling %+.0f tegen %+.0f kB per uur, open bestanden %+d tegen %+d" % (
            c, a["groei_kb"], b["groei_kb"], a["helling_kb_per_uur"], b["helling_kb_per_uur"], a["fd_groei"], b["fd_groei"])
        if b["groei_kb"] > a["groei_kb"] + 5120 and b["helling_kb_per_uur"] > a["helling_kb_per_uur"] + 1024:
            st = "FAIL"
            line += " (GROEIT MEER)"
        elif (b["groei_kb"] > a["groei_kb"] + 1024 or b["fd_groei"] > a["fd_groei"] + 20) and st == "PASS":
            st = "WARNING"
            line += " (meer dan de referentie)"
        det.append(line)
    if not gp:
        st, det = "WARNING", ["geen lang-levende processen gemeten (fase A te kort)"]
    det.insert(0, "processen die heel fase A blijven leven, gemeten over %s uur (referentie tegen gepatcht)"
               % num(g(pat, "metingen", "lang_levend_uren")))
    check("geheugen", "Geen geheugengroei van lang-levende processen boven de referentie", st, det)

    # 6. Totaal geheugen
    st, det = "PASS", ["piek: %d MB tegen %d MB; helling in fase A: %s tegen %s MB per uur; max. processen %d tegen %d" % (
        tr["rss_mb_max"], tp["rss_mb_max"], num(tr["rss_helling_mb_per_uur"]), num(tp["rss_helling_mb_per_uur"]),
        tr["processen_max"], tp["processen_max"])]
    if tp["rss_mb_max"] > tr["rss_mb_max"] * 1.25 + 20:
        st = "WARNING"
    if (tp["rss_helling_mb_per_uur"] or 0) > (tr["rss_helling_mb_per_uur"] or 0) + 30:
        st = "WARNING"
    check("rss", "Totaal geheugen van Dovecot vergelijkbaar met de referentie", st, det)

    # 7. CPU
    a, b = tr["cpu_ms_per_bewerking"], tp["cpu_ms_per_bewerking"]
    st = "PASS"
    det = ["CPU-ms per bewerking: %s tegen %s; CPU-seconden %s tegen %s" % (num(a), num(b), tr["cpu_seconden"],
                                                                         tp["cpu_seconden"])]
    if a and b and b > a * 1.3:
        st = "WARNING"
    if not same_cpu:
        det.append("de runners hebben een verschillende processor; dit cijfer is dan alleen een indicatie")
    check("cpu", "CPU-gebruik per bewerking vergelijkbaar met de referentie", st, det)

    # 8. Doorvoer en latentie
    st, det = "PASS", ["bewerkingen: %d tegen %d" % (tr["bewerkingen"], tp["bewerkingen"])]
    if tr["bewerkingen"] and tp["bewerkingen"] < 0.9 * tr["bewerkingen"]:
        st = "WARNING"
    slow = []
    for k in sorted(set(ref["bewerkingen"]) & set(pat["bewerkingen"])):
        x, y = ref["bewerkingen"][k], pat["bewerkingen"][k]
        if x.get("p95_ms") is None or y.get("p95_ms") is None or min(x["aantal"], y["aantal"]) < 50:
            continue
        if y["p95_ms"] > max(1.5 * x["p95_ms"], x["p95_ms"] + 50):
            slow.append("%s p95 %.0f ms tegen %.0f ms" % (k, x["p95_ms"], y["p95_ms"]))
    if slow:
        st = "WARNING"
        det.append("trager dan de referentie: " + "; ".join(slow))
    missing = sorted(set(ref["bewerkingen"]) ^ set(pat["bewerkingen"]))
    if missing:
        st = "WARNING"
        det.append("bewerkingen die maar in één van beide runs voorkomen: " + ", ".join(missing))
    check("doorvoer", "Doorvoer en latentie vergelijkbaar met de referentie", st, det)

    # 9. Herstarts
    st = "PASS"
    det = ["%d cycli (%d herstarts, %d reloads, %d herstarts van Exim); langste cyclus %s s tegen %s s; langste "
           "herstel %s s tegen %s s" % (tp["cycli"], tp["herstarts"], tp["reloads"], tp["herstarts_exim"],
                                        num(tr["cyclus_max_s"]), num(tp["cyclus_max_s"]), num(tr["herstel_max_s"]),
                                        num(tp["herstel_max_s"]))]
    if tr["cyclus_max_s"] is not None and tp["cyclus_max_s"] is not None:
        if tp["cyclus_max_s"] > 2 * tr["cyclus_max_s"] + 15:
            st = "FAIL"
        elif tp["cyclus_max_s"] > 1.5 * tr["cyclus_max_s"] + 5:
            st = "WARNING"
    if tp["cycli"] != tr["cycli"]:
        st = "WARNING" if st == "PASS" else st
        det.append("aantal cycli verschilt: %d tegen %d" % (tr["cycli"], tp["cycli"]))
    check("herstarts", "Herstel na herstarts en reloads niet trager dan de referentie", st, det)

    # 10. Achtergebleven processen
    a, b = tr["sessieprocessen_na_afloop"], tp["sessieprocessen_na_afloop"]
    det = ["sessieprocessen die 210 s na het einde van de belasting nog bestaan: %d tegen %d" % (a, b),
           "processen na afloop: referentie %s; gepatcht %s" % (
               json.dumps(g(ref, "na_afloop", "processen_na_afloop", default={}), sort_keys=True),
               json.dumps(g(pat, "na_afloop", "processen_na_afloop", default={}), sort_keys=True))]
    check("processen", "Geen achtergebleven of vastgelopen processen boven de referentie",
          "FAIL" if b > a else "PASS", det)

    # 11. Logmeldingen
    def kinds(res):
        out = {}
        for k in g(res, "logs", "meldingen_per_soort", default=[]):
            key = re.sub(r'<[^>]*>|\b[0-9a-f]{8,}\b|\d+|/[^\s:]+', '#', k["voorbeeld"])[:90]
            out[key] = k
        return out
    kr, kp = kinds(ref), kinds(pat)
    new = [kp[k] for k in sorted(kp) if k not in kr]
    st = "PASS"
    det = ["soorten Error/Warning-regels: %d tegen %d; fatale meldingen %s tegen %s" % (
        len(kr), len(kp), num(tr["fataal"]), num(tp["fataal"]))]
    if new:
        st = "WARNING"
        det.append("alleen in de gepatchte build:")
        det += ["%d x %s%s" % (k["aantal"], k["voorbeeld"][:180], kind_context(k)) for k in new[:8]]
        if all("tijdens_herstart" in k and k["tijdens_herstart"] == k["aantal"] for k in new):
            det.append("alle nieuwe soorten komen alleen voor tijdens een herstart of reload: bij het stoppen van "
                       "alle processen tegelijk bepaalt de volgorde welke meldingen verschijnen")
    only_ref = [kr[k] for k in sorted(kr) if k not in kp]
    if only_ref:
        det.append("alleen in de referentiebuild:")
        det += ["%d x %s%s" % (k["aantal"], k["voorbeeld"][:180], kind_context(k)) for k in only_ref[:8]]
    if (tp["fataal"] or 0) > (tr["fataal"] or 0) + 5:
        st = "WARNING"
    check("logs", "Geen nieuwe soorten foutmeldingen in de Dovecot-logs", st, det)

    # 12. Exim-wachtrij
    st = "PASS"
    if tp["exim_wachtrij_max"] > 2 * tr["exim_wachtrij_max"] + 20:
        st = "WARNING"
    check("wachtrij", "Exim-wachtrij loopt niet verder op dan bij de referentie", st,
          "langste wachtrij tijdens de test: %d tegen %d; na afloop leeg in beide (harde controle)"
          % (tr["exim_wachtrij_max"], tp["exim_wachtrij_max"]))
    return C, T


def render_compare(ref, pat, C, T):
    builds = [("referentie", ref), ("gepatcht", pat)]
    worst = max((c["status"] for c in C), key=lambda s: ORDER[s]) if C else "FAIL"
    L = ["# Langdurige stabiliteitstest: gepatcht tegen referentie", "",
         "Resultaat: **%s**" % {"PASS": "GESLAAGD", "WARNING": "GESLAAGD MET WAARSCHUWINGEN", "FAIL": "MISLUKT"}[worst],
         ""]
    if pat.get("uren") is not None:
        a = g(pat, "metingen", "fase_a", "duur_s", default=0) / 60.0
        b = g(pat, "metingen", "fase_b", "duur_s", default=0) / 60.0
        L += ["Per build %s uur dezelfde gecombineerde mailbelasting met dezelfde zaadwaarden: fase A %.0f minuten "
              "doorlopend, fase B %.0f minuten met een herstart of reload elke %s s. Elke build draait in een "
              "eigen tijdelijke AlmaLinux 8-VM (Dovecot onder systemd met de DirectAdmin-configuratie, Exim "
              "4.100.3, Roundcube, PHP-FPM, MariaDB 10.6 Community) op een eigen GitHub-hosted runner."
              % (pat.get("uren"), a, b, num(pat.get("herstart_interval_s"), "%.0f")), ""]
    L += tested_lines(builds)
    L += ["", "| Controle | Status | Details |", "|---|---|---|"]
    for c in C:
        d = c["details"]
        d = "<br>".join(d) if isinstance(d, list) else str(d)
        L.append("| %s | %s | %s |" % (c["titel"], ICON[c["status"]], d.replace("|", "\\|")))
    L += ["", "In de details staat steeds eerst de referentie en dan de gepatchte build.", "",
          "## Harde controles per build", ""] + verdict_table(builds)
    if complete(ref) or complete(pat):
        L += ["", "## Kerncijfers", ""] + key_table(builds, T)
        L += ["", "## Bewerkingen", ""] + ops_table(builds)
        L += ["", "## Lang-levende processen in fase A (zonder herstarts)", ""] + growth_table(builds)
        L += [""] + series_lines(builds)
        L += ["", "## Herstarts en reloads in fase B", ""] + windows_table(builds)
        L += ["", "## Meldingen"] + log_lines(builds)
    L += ["", "## Wat deze test wel en niet aantoont", ""] + SCOPE
    return worst, L


def main(argv):
    if len(argv) == 4 and argv[1] == "een":
        res = load(argv[2])
        name = res.get("label") or "build"
        L = render_one(name, res)
        with open(argv[3], "w", encoding="utf-8") as f:
            f.write("\n".join(L) + "\n")
        return 0
    if len(argv) == 5 and argv[1] == "vergelijk":
        ref, pat, out = load(argv[2]), load(argv[3]), argv[4]
        os.makedirs(out, exist_ok=True)
        C, T = compare(ref, pat)
        worst, L = render_compare(ref, pat, C, T)
        res = {"ok": worst != "FAIL", "oordeel": worst, "controles": C, "kerncijfers": T,
               "getest": {"referentie": ref.get("getest"), "gepatcht": pat.get("getest")},
               "uren": pat.get("uren")}
        with open(os.path.join(out, "vergelijking.json"), "w", encoding="utf-8") as f:
            json.dump(res, f, indent=1, ensure_ascii=False, sort_keys=True)
        with open(os.path.join(out, "vergelijking.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(L) + "\n")
        print("\n".join(L))
        return 0 if res["ok"] else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
