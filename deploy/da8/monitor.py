# -*- coding: utf-8 -*-
"""Lokale bewaking (bijvoorbeeld dagelijks via cron). Alleen lezen.

Waarschuwt als:
 - de gepatchte versie niet meer actief is (bijv. overschreven door CustomBuild);
 - geïnstalleerde bestanden afwijken van het artifact (hashes);
 - DirectAdmin/CustomBuild een nieuwe officiële Dovecot-versie aanbiedt;
 - CustomBuild een andere versie ziet dan geïnstalleerd (en dus wil bijwerken),
   of Dovecot is vastgezet op de ongepatchte 2.4.1-4.
Blokkeert niets en wijzigt de CustomBuild-configuratie niet.
"""
import os

from . import files as fl
from . import inventory as inv
from .common import (EXIT_CRITICAL, EXIT_OK, EXIT_WARN, FAIL, INFO, PASS, STATE_DIR, WARN, Report, Sanitizer,
                     load_state, run, say)


CODE_PATHS = ("usr/sbin/", "usr/bin/", "usr/lib64/dovecot/", "usr/lib/dovecot/", "usr/libexec/dovecot/")


def _base(v):
    """'2.4.1-4' en '2.4.1' gelden als dezelfde upstreamversie."""
    return (v or "").split("-")[0]


def monitor(args):
    rep = Report("Bewaking da8-security")
    st = load_state()
    v = inv.dovecot_version()
    if not st:
        rep.add("status", "Installatiestatus", INFO, "geen da8-installatie bekend; Dovecot %s" % v)
        return _finish(rep, args)
    status = st.get("status")
    want = st.get("artifact", {}).get("versie")
    if status == "geïnstalleerd":
        if v == want:
            rep.add("versie", "Gepatchte versie actief", PASS, v)
        elif v and "+da8-security" in v:
            rep.add("versie", "Gepatchte versie actief", WARN, "%s actief, verwacht %s" % (v, want))
        else:
            rep.add("versie", "Gepatchte versie actief", FAIL,
                    "%s actief in plaats van %s: de gepatchte build is overschreven (bijvoorbeeld door "
                    "CustomBuild). Controleer of dat een officiële, beveiligde versie is." % (v, want))
        mf = os.path.join(STATE_DIR, "installed-manifest.json")
        if os.path.exists(mf):
            want_m = fl.load_json(mf)
            bad, code = [], False
            for rel, w in sorted(want_m.items()):
                m = fl.meta("/" + rel)
                if m is None:
                    bad.append("%s ontbreekt" % rel)
                elif w.get("sha256") and m.get("sha256") != w["sha256"]:
                    bad.append("%s gewijzigd" % rel)
                elif w.get("target") and m.get("target") != w["target"]:
                    bad.append("%s (symlink) gewijzigd" % rel)
                else:
                    continue
                code = code or rel.startswith(CODE_PATHS)
            # Afwijkende programma's of bibliotheken: niet meer zeker dat de
            # geattesteerde, gepatchte code draait. Documentatie: waarschuwing.
            rep.add("hashes", "Geïnstalleerde bestanden gelijk aan het artifact",
                    (FAIL if code else WARN) if bad else PASS,
                    (["%d afwijkingen:" % len(bad)] + bad[:15]) if bad else "%d bestanden" % len(want_m))
    elif status == "teruggezet":
        rep.add("versie", "Gepatchte versie actief", WARN,
                "na een rollback draait %s; de bekende kwetsbaarheden zijn aanwezig" % v)
    else:
        rep.add("versie", "Gepatchte versie actief", FAIL,
                "installatiestatus '%s': vorige installatie of rollback niet afgerond" % status)
    vt = inv.da_versions("versions.txt")
    cv = inv.da_versions("custom_versions.txt")
    then = st.get("custombuild", {}).get("aangeboden", {})
    if vt.get("dovecot") and then.get("dovecot") and vt["dovecot"] != then["dovecot"]:
        rep.add("aanbod", "Officiële Dovecot-versie van DirectAdmin", WARN,
                "CustomBuild biedt nu %s aan (bij installatie: %s). Beoordeel of die versie op AlmaLinux 8 bouwt "
                "en alle CVE's dekt (docs/directadmin-integratie.md)." % (vt["dovecot"], then["dovecot"]))
    else:
        rep.add("aanbod", "Officiële Dovecot-versie van DirectAdmin", INFO, "aangeboden: %s" % (vt.get("dovecot") or "?"))
    dav = inv.da_version()
    if dav and st.get("custombuild", {}).get("directadmin") and dav != st["custombuild"]["directadmin"]:
        rep.add("directadmin", "DirectAdmin-versie", INFO, "nu %s (bij installatie %s)" % (dav, st["custombuild"]["directadmin"]))
    inst = (v or "").split(" ")[0]
    target = cv.get("dovecot") or vt.get("dovecot")
    opts = inv.da_options()
    if target and inst and _base(target) != _base(inst):
        auto = opts.get("updates") == "yes" and opts.get("cron", "yes") == "yes"
        rep.add("custombuild", "Wat CustomBuild ziet", WARN if auto else INFO,
                "CustomBuild ziet %s geïnstalleerd en %s als doel%s" % (
                    inst, target, "; automatische updates staan aan, CustomBuild kan deze build vervangen"
                    if auto else "; 'da build dovecot' of 'da build update_versions' zou deze build vervangen"))
    if cv.get("dovecot", "").startswith("2.4.1"):
        rep.add("pin", "Vastzetting in custom_versions.txt", WARN,
                "dovecot is vastgezet op %s: een CustomBuild-build installeert dan de ONGEPATCHTE versie" % cv["dovecot"])
    act = inv.custombuild_activity()
    if act:
        rep.add("custombuild-actief", "Lopende CustomBuild-build", WARN, act[:3])
    return _finish(rep, args)


def _finish(rep, args):
    san = Sanitizer()
    san.collect()
    worst = rep.worst()
    text = san(rep.render())
    if not (args.quiet and worst in (PASS, INFO)):
        say(text)
    if args.syslog and worst in (WARN, FAIL):
        for c in rep.checks:
            if c.status in (WARN, FAIL):
                run(["logger", "-t", "da8-security", "-p", "mail.warning",
                     san("%s: %s %s" % (c.status, c.title, " ".join(c.detail)))], timeout=10)
    return EXIT_CRITICAL if worst == FAIL else (EXIT_WARN if worst == WARN else EXIT_OK)
