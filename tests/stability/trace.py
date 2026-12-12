#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Trekt na wat er met een verloren of ten onrechte geweigerd bericht is
gebeurd, uit de opgeslagen resultaten van een stabiliteitsrun (de artifacts
stabiliteit-referentie en stabiliteit-gepatcht).

Gebruik: trace.py <map met de uitgepakte artifacts>

Alleen lezen en afdrukken. De gegevens zijn synthetisch (testaccounts in een
tijdelijke VM); expansies uit exim.conf zijn bij het opslaan al weggelaten.
De VM's draaien op UTC, dus alle tijden hieronder zijn UTC."""
import calendar
import json
import os
import re
import sys
import time

B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
EXIM_ID = re.compile(r'\b([0-9A-Za-z]{6})-([0-9A-Za-z]{6,11})-([0-9A-Za-z]{2,4})\b')
T_EXIM = re.compile(r'^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)')
T_SYSLOG = re.compile(r'^([A-Z][a-z]{2}) +(\d+) (\d\d):(\d\d):(\d\d)')
MONTHS = dict((m, i + 1) for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()))
ODD = re.compile(r' \*\* | == |[Ff]rozen|discard|[Ee]rror|[Ff]ailed|rejected|[Pp]anic|[Ss]pool|SIGKILL|timed out|'
                 r'left-over|Killing')


def utc(t):
    return time.strftime("%H:%M:%S", time.gmtime(t))


def line_time(line, year):
    """Tijdstip van een logregel (epoch), of None."""
    m = T_EXIM.match(line)
    if m:
        return calendar.timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0))
    m = T_SYSLOG.match(line)
    if m and m.group(1) in MONTHS:
        return calendar.timegm((year, MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                                int(m.group(5)), 0, 0, 0))
    return None


def exim_time(mid):
    """Ontvangsttijd uit een bericht-id van Exim (eerste zes tekens, base 62)."""
    n = 0
    for ch in mid[:6]:
        n = n * 62 + B62.index(ch)
    return n


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except (IOError, OSError):
        return []


def show(lines, cap):
    for l in lines[:cap]:
        print("      | " + l[:420])
    if len(lines) > cap:
        print("      | ... (%d regels meer)" % (len(lines) - cap))


def journal(d):
    """{bestand: [(tijd, id, gebruiker, status)]}"""
    res = {}
    jd = os.path.join(d, "journaal")
    for n in sorted(os.listdir(jd)) if os.path.isdir(jd) else []:
        rows = []
        for line in read(os.path.join(jd, n)):
            p = line.split("\t")
            if len(p) == 4:
                try:
                    rows.append((float(p[0]), p[1], p[2], p[3]))
                except ValueError:
                    pass
        res[n] = rows
    return res


def nearest_window(t, windows):
    best = None
    for i, w in enumerate(windows):
        if w["begin"] <= t <= w["eind"]:
            dist = 0.0
        else:
            dist = min(abs(t - w["begin"]), abs(t - w["eind"]))
        if best is None or dist < best[0]:
            best = (dist, i, w)
    return best


def trace(d, label):
    res = json.load(open(os.path.join(d, "resultaat.json"), encoding="utf-8"))
    b = res.get("berichten", {})
    windows = res.get("vensters", [])
    year = time.gmtime(res.get("begin", time.time())).tm_year
    print("\n==== %s: %s; begin van de belasting %s, %d cycli in fase B" % (
        label, res.get("versie"), utc(res.get("begin", 0)), len(windows)))
    for i, w in enumerate(windows):
        if w["eind"] - w["begin"] > 3:
            print("  lange cyclus %d: %s, begin %s, duur %.1f s, exitcode %s" % (
                i + 1, w.get("soort"), utc(w["begin"]), w["eind"] - w["begin"], w.get("rc")))
    jr = journal(d)
    logs = {}
    ld = os.path.join(d, "logs")
    for n in sorted(os.listdir(ld)) if os.path.isdir(ld) else []:
        logs[n] = read(os.path.join(ld, n))
    print("  bewaarde logs (alleen het einde van elk bestand):")
    for n, lines in logs.items():
        times = [t for t in (line_time(l, year) for l in lines) if t]
        print("    %-40s %4d regels, %s tot %s" % (n, len(lines), utc(times[0]) if times else "-",
                                                    utc(times[-1]) if times else "-"))
    for kind, key in (("VERLOREN", "verloren"), ("GEWEIGERD MAAR AANWEZIG", "geweigerd_toch_aanwezig")):
        for item in b.get(key, []):
            mid, user = [x.strip() for x in item.split("->")][:2]
            user = user.split()[0]
            print("\n  -- %s: %s voor %s" % (kind, mid, user))
            t_ev = None
            for n, rows in jr.items():
                for k, (t, m, u, status) in enumerate(rows):
                    if m != mid:
                        continue
                    t_ev = t if t_ev is None else t_ev
                    print("    journaal %s: %s (%.1f) status %s" % (n, utc(t), t, status))
                    for t2, m2, u2, s2 in rows[max(0, k - 3):k] + rows[k + 1:k + 4]:
                        print("      buur: %s %s -> %s: %s (%+.1f s)" % (utc(t2), m2, u2, s2, t2 - t))
            if t_ev is None:
                print("    niet in het journaal gevonden")
                continue
            nw = nearest_window(t_ev, windows)
            if nw:
                dist, i, w = nw
                print("    dichtstbijzijnde cyclus: %d (%s), begin %s, duur %.1f s; het journaal schreef %+.1f s "
                      "na het begin%s" % (i + 1, w.get("soort"), utc(w["begin"]), w["eind"] - w["begin"],
                                           t_ev - w["begin"], "" if dist else " (binnen de cyclus)"))
            for n, lines in logs.items():
                near, ids = [], []
                for l in lines:
                    t = line_time(l, year)
                    if user in l and t is not None and t_ev - 30 <= t <= t_ev + 180:
                        near.append(l)
                    if user in l and "mainlog" in n:
                        for m in EXIM_ID.finditer(l):
                            try:
                                rt = exim_time(m.group(1))
                            except ValueError:
                                continue
                            if abs(rt - t_ev) <= 4:
                                ids.append(m.group(0))
                if near:
                    print("    %s: regels met %s van 30 s voor tot 180 s na het journaal:" % (n, user))
                    show(near, 30)
                for mid_exim in sorted(set(ids)):
                    hits = [l for l in lines if mid_exim in l]
                    print("    %s: bericht %s is door Exim ontvangen om %s (binnen 4 s van het journaal):" % (
                        n, mid_exim, utc(exim_time(mid_exim))))
                    show(hits, 12)
                if "mainlog" in n and not ids:
                    times = [t for t in (line_time(l, year) for l in lines) if t]
                    covered = bool(times) and times[0] <= t_ev <= times[-1]
                    print("    %s: geen bericht voor %s dat Exim binnen 4 s van het journaal ontving; het bewaarde "
                          "deel van het log %s dat tijdstip" % (n, user, "omvat" if covered else "omvat NIET"))
            for n, lines in logs.items():
                if not n.startswith("journal-exim") or not nw:
                    continue
                w = nw[2]
                around = [l for l in lines if (line_time(l, year) or 0) and w["begin"] - 20 <= line_time(l, year)
                          <= w["eind"] + 60]
                if around:
                    print("    %s rond die cyclus:" % n)
                    show(around, 40)
    for n, lines in logs.items():
        if "exim" not in n:
            continue
        odd = [l for l in lines if ODD.search(l)]
        if odd:
            print("\n  %s: opvallende regels (%d):" % (n, len(odd)))
            show(odd, 40)


def main():
    root = sys.argv[1]
    found = False
    for label in ("referentie", "gepatcht"):
        d = os.path.join(root, "stabiliteit-" + label)
        if os.path.isfile(os.path.join(d, "resultaat.json")):
            found = True
            trace(d, label)
        else:
            print("\n==== %s: geen resultaat.json in %s" % (label, d))
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
