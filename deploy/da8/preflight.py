# -*- coding: utf-8 -*-
"""Preflight: inventariseert de server en vergelijkt die met de eisen van
het artifact. Alleen lezen: installeert niets, wijzigt geen bestanden of
configuratie en herstart geen services. Alle uitvoer wordt geanonimiseerd.

Een geslaagde preflight is GEEN bewijs van volledige productie-
compatibiliteit; zie docs/productie-gereedheid.md."""
import os
import re

from . import inventory as inv
from .common import FAIL, INFO, PASS, WARN, Report, human, load_state, lock_held, run

DISCLAIMER = ("Let op: een geslaagde preflight is geen bewijs van volledige productiecompatibiliteit. "
              "Hij toont alleen dat de gecontroleerde voorwaarden kloppen; zie docs/productie-gereedheid.md "
              "voor wat wel en niet getest is.")

# Plugins die Dovecot/Pigeonhole zelf meebrengt maar niet als losse module
# (ingebouwd) bestaan; die hoeven niet als bestand aanwezig te zijn.
BUILTIN_PLUGINS = set()


def _ver_tuple(s):
    return tuple(int(x) for x in re.findall(r'\d+', s or "")[:4])


def run_preflight(art=None, sanitizer=None):
    """Geeft (rapport, feiten). 'art' is een gecontroleerd Artifact of None."""
    rep = Report("Preflight da8-security (alleen lezen)")
    facts = {}
    meta = art.meta if art else {}

    # 1. Rechten en besturingssysteem
    if os.geteuid() != 0:
        rep.add("rechten", "Uitgevoerd als root", WARN,
                "Niet als root: sommige controles (configuratie, processen, sockets) zijn onvolledig.")
    else:
        rep.add("rechten", "Uitgevoerd als root", PASS)
    o = inv.os_info()
    facts["os"] = o
    el8 = o["version_id"].split(".")[0] == "8" and ("rhel" in o["id_like"] or o["id"] in ("rhel", "almalinux"))
    if o["arch"] != "x86_64":
        rep.add("os", "Besturingssysteem en architectuur", FAIL, "%s %s: artifact is alleen voor x86_64" % (o["pretty"], o["arch"]))
    elif o["id"] == "almalinux" and o["version_id"].startswith("8"):
        rep.add("os", "Besturingssysteem en architectuur", PASS, "%s, %s, kernel %s" % (o["pretty"], o["arch"], o["kernel"]))
    elif el8:
        rep.add("os", "Besturingssysteem en architectuur", WARN,
                "%s: compatibel met RHEL 8, maar alleen AlmaLinux 8 is getest" % o["pretty"])
    else:
        rep.add("os", "Besturingssysteem en architectuur", FAIL, "%s: artifact is alleen voor AlmaLinux 8" % o["pretty"])

    pk = inv.rpm_q(["glibc", "openssl-libs", "pcre2", "libicu", "zlib", "libzstd", "lz4-libs", "bzip2-libs",
                    "pam", "openldap", "libxcrypt", "libcap", "glibc-gconv-extra"])
    facts["rpm"] = pk
    lines = ["%s: %s" % (k, ", ".join(v) or "niet geïnstalleerd") for k, v in sorted(pk.items())]
    st = PASS
    need = meta.get("eisen", {})
    glibc = pk.get("glibc") or []
    if not glibc:
        st = FAIL
        lines.insert(0, "glibc niet gevonden via rpm")
    elif need.get("glibc_min") and _ver_tuple(glibc[0]) < _ver_tuple(need["glibc_min"]):
        st = FAIL
        lines.insert(0, "glibc %s is ouder dan vereist (%s)" % (glibc[0], need["glibc_min"]))
    ossl = pk.get("openssl-libs") or []
    if not ossl or not ossl[0].startswith("1.1.1"):
        st = FAIL
        lines.insert(0, "openssl-libs 1.1.1 vereist (gebouwd tegen 1.1.1k)")
    if not pk.get("glibc-gconv-extra") and st == PASS:
        st = WARN
        lines.insert(0, "glibc-gconv-extra ontbreekt: tekensets zoals ISO-2022-JP niet beschikbaar (zoals bij de huidige build)")
    rep.add("bibliotheken", "Systeembibliotheken (glibc, OpenSSL, PCRE2, ICU, compressie)", st, lines)

    # 2. DirectAdmin en CustomBuild
    dav = inv.da_version()
    facts["directadmin"] = dav
    if dav is None:
        rep.add("directadmin", "DirectAdmin", WARN, "DirectAdmin niet gevonden (/usr/local/directadmin/directadmin)")
    else:
        tested = meta.get("getest_met", {}).get("directadmin")
        rep.add("directadmin", "DirectAdmin", PASS if not tested or dav == tested else INFO,
                "versie %s%s" % (dav, "" if not tested or dav == tested else
                                 " (tests gebruiken de configuratie van DirectAdmin %s)" % tested))
    opts = inv.da_options()
    facts["custombuild_opties"] = opts
    if opts:
        rep.add("custombuild-opties", "CustomBuild-instellingen (options.conf)", INFO,
                ["%s=%s" % (k, opts[k]) for k in sorted(opts)])
    else:
        rep.add("custombuild-opties", "CustomBuild-instellingen (options.conf)", WARN, "options.conf niet gevonden of leeg")
    vt, cv = inv.da_versions("versions.txt"), inv.da_versions("custom_versions.txt")
    facts["custombuild_versies"] = {"versions": vt, "custom": cv}
    det = ["aangeboden door CustomBuild: %s" % ", ".join("%s %s" % kv for kv in sorted(vt.items())) or "-"]
    stv = INFO
    if cv:
        det.append("vastgezet in custom_versions.txt: %s" % ", ".join("%s %s" % kv for kv in sorted(cv.items())))
        if cv.get("dovecot", "").startswith("2.4.1"):
            stv = WARN
            det.append("dovecot is vastgezet op %s: 'da build dovecot' bouwt dan de ONGEPATCHTE versie uit de "
                       "CustomBuild-cache en overschrijft deze build" % cv["dovecot"])
    ov = inv.custom_overrides()
    if ov:
        det.append("eigen Dovecot-bestanden in custombuild/custom: %s" % ", ".join(ov[:10]))
    cache = inv.custombuild_cache()
    if cache:
        det.append("CustomBuild-cache: %s" % ", ".join(cache))
    rep.add("custombuild-versies", "CustomBuild-versies en eigen aanpassingen", stv, det)
    # De originele bronarchieven in de cache zijn de invoer voor herstelstap 3
    # (docs/rollback.md). Ze worden alleen gelezen.
    src = meta.get("bronarchieven") or {}
    if src:
        found = inv.source_archives(src)
        facts["bronarchieven"] = dict((n, s) for n, s, _ in found)
        det, sts = [], PASS
        for name, state, got in found:
            if state == "gelijk":
                det.append("%s: aanwezig in de cache van CustomBuild; SHA-256 gelijk aan de ondertekende release "
                           "waaruit dit artifact is gebouwd" % name)
                continue
            sts = WARN
            if state == "afwijkend":
                det.append("%s: WIJKT AF van de ondertekende release (SHA-256 %s, verwacht %s)" % (name, got, src[name]))
            elif state == "onleesbaar":
                det.append("%s: aanwezig in de cache van CustomBuild maar niet leesbaar" % name)
            else:
                det.append("%s: ONTBREEKT in de cache van CustomBuild" % name)
        if len(found) != len(src):
            sts = WARN
            det.append("artifact.json noemt een bronarchief met een onverwachte naam; niet gecontroleerd")
        if sts != PASS:
            det.append("Herstelstap 3 (de originele Dovecot opnieuw compileren) is zo niet beschikbaar zoals getest. "
                       "Zet vóór de installatie de ondertekende releases klaar: zie docs/rollback.md, "
                       "'Bronarchieven controleren'.")
        rep.add("bronarchieven", "Bronarchieven voor herstel via CustomBuild", sts, det)
    upd = opts.get("updates") == "yes" and opts.get("cron", "yes") == "yes"
    if upd:
        rep.add("automatische-updates", "Automatische CustomBuild-updates", WARN,
                ["cron=%s, updates=yes (frequentie %s): CustomBuild kan zelf een nieuwe Dovecot bouwen en deze "
                 "build overschrijven. Dat is gewenst zodra een officiële, beveiligde versie op AlmaLinux 8 "
                 "bouwt; gebruik monitor-da8-security.sh om het te merken." % (opts.get("cron", "?"),
                                                                                opts.get("cron_frequency", "?"))])
    else:
        rep.add("automatische-updates", "Automatische CustomBuild-updates", PASS if opts else INFO,
                "updates=%s, cron=%s" % (opts.get("updates", "?"), opts.get("cron", "?")))
    act = inv.custombuild_activity()
    rep.add("custombuild-actief", "Geen lopende CustomBuild-build", FAIL if act else PASS, act[:5])

    # 3. Dovecot
    cur = inv.dovecot_version()
    facts["dovecot_versie"] = cur
    refs = meta.get("referentieversies", [])
    if cur is None:
        rep.add("dovecot-versie", "Geïnstalleerde Dovecot-versie", FAIL, "dovecot --version faalt of Dovecot ontbreekt")
    elif meta and cur == meta.get("versie"):
        rep.add("dovecot-versie", "Geïnstalleerde Dovecot-versie", PASS, "%s (deze build is al geïnstalleerd)" % cur)
    elif not meta or cur in refs or "+da8-security" in cur:
        rep.add("dovecot-versie", "Geïnstalleerde Dovecot-versie", PASS,
                "%s%s" % (cur, " (verwachte uitgangssituatie)" if cur in refs else ""))
    else:
        rep.add("dovecot-versie", "Geïnstalleerde Dovecot-versie", FAIL,
                "%s; dit artifact is bedoeld voor %s" % (cur, " of ".join(refs)))
    bo_old = inv.parse_build_options(inv.build_options())
    facts["build_options"] = dict((k, sorted(v)) for k, v in bo_old.items())
    if meta.get("build_options"):
        bo_new = dict((k, set(v)) for k, v in meta["build_options"].items())
        missing = []
        for k, vals in bo_old.items():
            if k == "Build options":
                vals = set(v for v in vals if not v.startswith("io_block_size="))
            lack = vals - bo_new.get(k, set())
            if lack:
                missing.append("%s: %s" % (k, " ".join(sorted(lack))))
        rep.add("build-opties", "Build-opties (opslag, auth, compressie)", FAIL if missing else PASS,
                ["ontbreekt in het artifact: " + m for m in missing] or "alle huidige mogelijkheden zitten in het artifact")

    rc, conf, err = inv.doveconf_n()
    facts["doveconf_rc"] = rc
    entries, header = inv.parse_doveconf(conf if rc == 0 else "")
    facts["doveconf_norm"] = inv.normalized_doveconf(conf) if rc == 0 else None
    if sanitizer is not None and rc == 0:
        sanitizer.add_domains_from_config(conf)
    if rc != 0:
        rep.add("configuratie", "Huidige Dovecot-configuratie geldig (doveconf -n)", FAIL,
                (err or conf).strip().splitlines()[-5:])
    else:
        warns = [l for l in err.splitlines() if l.strip()]
        rep.add("configuratie", "Huidige Dovecot-configuratie geldig (doveconf -n)", WARN if warns else PASS,
                warns[:5] or "%d instellingen" % len(entries))
    ph = [h for h in header if "Pigeonhole" in h]
    facts["pigeonhole"] = ph[0] if ph else None
    if ph:
        rep.add("pigeonhole", "Pigeonhole (Sieve)", PASS, re.sub(r'^#\s*', '', ph[0]))
    tested_keys = set(meta.get("geteste_instellingen", []))
    if tested_keys and rc == 0:
        extra = sorted(inv.setting_keys(entries) - tested_keys)
        rep.add("afwijkingen-configuratie", "Instellingen buiten de geteste DirectAdmin-configuratie",
                WARN if extra else PASS,
                (["niet in CI getest (alleen namen, geen waarden):"] + extra[:40]) if extra else
                "alle instellingen komen voor in de geteste configuratie")

    # 4. Plugins, modules, FTS, authenticatie
    live_lib = inv.dovecot_libdir()
    facts["libdir"] = live_lib
    if art:
        want = "/" + art.libdir
        if live_lib and live_lib != want:
            rep.add("libdir", "Map van de Dovecot-bibliotheken", FAIL,
                    "server: %s, artifact: %s; de server is anders gebouwd dan de geteste build" % (live_lib, want))
        else:
            rep.add("libdir", "Map van de Dovecot-bibliotheken", PASS if live_lib else WARN,
                    want if live_lib else "libdovecot.so.0 niet gevonden op de server")
    live_mods = inv.module_files()
    facts["modules"] = live_mods
    art_mods = art.modules() if art else []
    plugins = inv.active_plugins(entries)
    facts["plugins"] = plugins
    pl_lines, pl_fail = [], False
    for name in sorted(plugins):
        lm = inv.plugin_module(name, live_mods)
        am = inv.plugin_module(name, art_mods) if art else lm
        where = ", ".join(sorted(set(plugins[name])))
        if not lm and name not in BUILTIN_PLUGINS:
            pl_lines.append("%s (%s): module niet gevonden op de server" % (name, where))
        if art and not am and name not in BUILTIN_PLUGINS:
            pl_fail = True
            pl_lines.append("%s (%s): ONTBREEKT in het artifact" % (name, where))
        elif lm or am:
            pl_lines.append("%s (%s): %s" % (name, where, (am or lm)[0]))
    rep.add("plugins", "Actieve plugins aanwezig in het artifact", FAIL if pl_fail else (PASS if art else INFO),
            pl_lines or "geen actieve plugins gevonden")

    # Plugin-instellingen per gebruiker (userdb-velden) en instellingen die
    # modules uit een andere map laten laden. Alleen namen van instellingen
    # en plugins; nooit gebruikersnamen of andere velden.
    pw_files = inv.passwd_files(entries)
    ov_names, ov_counts, ov_unreadable = inv.userdb_plugin_overrides(pw_files)
    dirs_ov = inv.plugin_dir_overrides(entries, live_lib)
    dynamic = inv.dynamic_plugin_sources(entries)
    facts["plugins_per_gebruiker"] = dict((k, sorted(v)) for k, v in ov_names.items())
    det, st_ov = [], PASS
    for key in sorted(ov_names):
        if key in inv.PLUGIN_DIR_SETTINGS:
            st_ov = FAIL
            det.append("%s wordt per gebruiker gezet: modules zouden uit een andere map komen dan de map die het "
                       "artifact vervangt" % key)
            continue
        for name in sorted(ov_names[key]):
            am = inv.plugin_module(name, art_mods) if art else inv.plugin_module(name, live_mods)
            if art and not am and name not in BUILTIN_PLUGINS:
                st_ov = FAIL
                det.append("%s per gebruiker: %s ONTBREEKT in het artifact" % (key, name))
            else:
                det.append("%s per gebruiker: %s%s" % (key, name, (" (%s)" % am[0]) if am else ""))
    for scope, key, val in dirs_ov:
        st_ov = FAIL
        det.append("%s (%s) wijst naar een andere map dan %s: modules daar worden niet door het artifact vervangen"
                   % (key, scope, (live_lib or "?") + inv.PLUGIN_DIR_SETTINGS[key]))
    for scope, key in dynamic:
        st_ov = FAIL
        det.append("%s (%s) levert plugin-instellingen uit een bron die niet statisch te beoordelen is (query of "
                   "sjabloon); eerst handmatig nalopen" % (key, scope))
    if ov_unreadable:
        st_ov = FAIL
        det.append("%d passwd-bestand(en) niet leesbaar: plugin-instellingen per gebruiker niet te beoordelen" % ov_unreadable)
    rep.add("plugins-per-gebruiker", "Plugin-instellingen per gebruiker en afwijkende modulemappen", st_ov,
            det or "geen: geen userdb-velden met plugin-instellingen in de passwd-bestanden, geen afwijkende "
                   "modulemap en geen plugin-instellingen uit een query")

    if art:
        # Alles in settings/, auth/, dict/ en doveadm/ laadt Dovecot
        # automatisch; de rest zodra een instelling (ook per gebruiker) het
        # noemt. De gepatchte build draagt dezelfde ABI-versie als de huidige,
        # terwijl de indeling van interne structuren verschilt (ABI-rapport):
        # Dovecot laadt een module van de andere build dus zonder enige
        # melding. Daarom: geen enkele uitzondering, ook niet voor modules
        # die nu niet actief zijn.
        foreign, other = inv.foreign_code(art.files)
        facts["modules_alleen_op_server"] = foreign
        det = []
        if foreign:
            det.append("gecompileerde Dovecot-code op de server die niet uit dit artifact komt. De gepatchte build "
                       "heeft dezelfde ABI-versie maar een andere indeling van interne structuren; Dovecot zou deze "
                       "bestanden zonder melding laden (automatisch uit auth/, dict/, doveadm/ en settings/, en "
                       "anders zodra een instelling ze noemt). NIET INSTALLEREN; eerst uitzoeken waar ze vandaan komen:")
            det += ["/" + m for m in foreign[:40]]
            progs = [m for m in foreign if m.startswith(("usr/sbin/", "usr/bin/", "usr/libexec/dovecot/"))]
            if progs:
                det.append("Hiervan zijn losse programma's (geen modules): %s. CustomBuild bouwt bijvoorbeeld "
                           "maildirlock apart tegen de Dovecot-bibliotheken. Zo'n programma zou na de installatie de "
                           "nieuwe bibliotheken gebruiken; of dat veilig is, hangt af van de functies die het "
                           "aanroept. Zie docs/productie-gereedheid.md (ABI, losse programma's)."
                           % ", ".join("/" + m for m in progs[:10]))
        if other:
            det.append("overige bestanden (geen gecompileerde code) op deze plaatsen; blijven ongewijzigd staan:")
            det += ["/" + m for m in other[:20]]
            if any(os.path.basename(m) == "decode2text.sh" for m in other):
                det.append("decode2text.sh hoort bij de huidige build en zit niet meer in de gepatchte build "
                           "(CVE-2025-59031: het script is onveilig en wordt niet meer geleverd). Het blijft staan "
                           "en wordt alleen gebruikt als de configuratie ernaar verwijst (FTS-decoder); zie "
                           "docs/productie-gereedheid.md.")
        helpers = inv.da_helpers_present(art.files)
        for rel, ok, why in helpers:
            if not ok:
                det.append("/%s wijkt af van het gecontroleerde profiel van het DirectAdmin-hulpprogramma: %s"
                           % (rel, why))
        rep.add("modules", "Programma's, bibliotheken en modules op de server die niet in het artifact zitten",
                FAIL if foreign else (INFO if other else PASS), det or "geen")
        okh = [(rel, why) for rel, ok, why in helpers if ok]
        if okh:
            rep.add("da-hulpprogramma", "DirectAdmin-hulpprogramma buiten het artifact (maildirlock)", WARN,
                    ["/%s: %s" % x for x in okh] +
                    ["CustomBuild bouwt dit programma zelf (configure/maildirlock/maildirlock.c) en DirectAdmin "
                     "gebruikt het in scripts/dovecot_compress.sh. Het blijft staan en gebruikt na de installatie "
                     "de gepatchte bibliotheken. Het gebruikt alleen functies en structuren die geen enkele patch "
                     "wijzigt; CI test precies dit programma, gebouwd tegen de originele 2.4.1-4, op de gepatchte "
                     "bibliotheken. Zie docs/productie-gereedheid.md, §7 (maildirlock)."])
    procs = inv.dovecot_processes()
    old = [p for p in procs if p[2]]
    loose = inv.standalone_processes(procs)
    if old:
        rep.add("processen", "Dovecot-processen", FAIL,
                ["draaien met programma's of bibliotheken die niet meer op schijf staan (de installatie is gewijzigd "
                 "zonder herstart): " + inv.describe_processes(old)])
    elif loose:
        rep.add("processen", "Dovecot-processen", WARN,
                ["buiten de service gestart (bijvoorbeeld doveadm of dsync uit cron): " + inv.describe_processes(loose),
                 "De installatie wacht hier kort op en weigert als ze blijven draaien."])
    else:
        rep.add("processen", "Dovecot-processen", PASS,
                "alle processen horen bij de service en gebruiken de bestanden op schijf")
    fts_conf = os.path.exists("/etc/dovecot/conf.d/90-fts-xapian.conf")
    fts_active = any(n.startswith("fts") for n in plugins)
    fts_opt = opts.get("dovecot_fts") == "yes"
    art_fts = bool(art and inv.plugin_module("fts_flatcurve", art_mods))
    if fts_conf or fts_active or fts_opt:
        det = []
        if fts_opt:
            det.append("CustomBuild: dovecot_fts=yes")
        if fts_conf:
            det.append("/etc/dovecot/conf.d/90-fts-xapian.conf aanwezig")
        if fts_active:
            det.append("actief: " + ", ".join(sorted(n for n in plugins if n.startswith("fts"))))
        if art and not art_fts:
            det.append("Dit artifact bevat geen FTS (flatcurve/Xapian): mailprocessen zouden de plugin niet kunnen "
                       "laden. Niet installeren; zie docs/productie-gereedheid.md (FTS).")
            rep.add("fts", "Volledige-tekstzoeken (FTS, Xapian/flatcurve)", FAIL, det)
        else:
            rep.add("fts", "Volledige-tekstzoeken (FTS, Xapian/flatcurve)", INFO if not art else PASS, det)
    else:
        rep.add("fts", "Volledige-tekstzoeken (FTS, Xapian/flatcurve)", PASS, "niet in gebruik")
    drivers = inv.auth_drivers(entries)
    facts["auth_drivers"] = sorted(drivers)
    bad = [d for d in drivers if d in ("sql", "lua", "ldap") and not (
        art and any(("authdb_%s" % d) in m or ("driver_" in m and d == "sql") for m in art_mods))]
    rep.add("auth-drivers", "Authenticatie (passdb/userdb)", FAIL if bad else PASS,
            ("%s; niet ondersteund door dit artifact: %s" % (", ".join(sorted(drivers)), ", ".join(bad))) if bad
            else ", ".join(sorted(drivers)) or "geen gevonden")
    drv = inv.setting(entries, "mail_driver")
    loc = inv.setting(entries, "mail_location")
    md = (drv[0] if drv else "") or (loc[0].split(":", 1)[0] if loc else "")
    if md and md != "maildir":
        rep.add("mailformaat", "Mailboxformaat", WARN, "%s: alleen Maildir (DirectAdmin-standaard) is getest" % md)
    else:
        rep.add("mailformaat", "Mailboxformaat", PASS, md or "maildir (standaard)")

    # 5. Runtime-bibliotheken die het artifact nodig heeft
    if art and meta.get("systeembibliotheken"):
        cache = inv.ldconfig_cache()
        miss, notrpm = [], []
        for so in meta["systeembibliotheken"]:
            paths = cache.get(so)
            if not paths:
                miss.append(so)
                continue
            if not inv.rpm_owner(paths[0]):
                notrpm.append("%s -> %s (niet uit een RPM-pakket)" % (so, paths[0]))
        if miss:
            rep.add("runtime", "Runtime-bibliotheken van het artifact", FAIL, ["ontbreekt: " + ", ".join(miss)] + notrpm)
        else:
            rep.add("runtime", "Runtime-bibliotheken van het artifact", WARN if notrpm else PASS,
                    notrpm or "alle %d sonames aanwezig, uit RPM-pakketten" % len(meta["systeembibliotheken"]))

    # 6. Exim, Roundcube, systemd, SELinux
    ex = inv.exim_info()
    facts["exim"] = ex
    if not ex.get("binary"):
        rep.add("exim", "Exim-integratie", WARN, "exim niet gevonden")
    else:
        det = ["versie %s" % ex.get("version"), "configuratie %s" % ex.get("config")]
        stx = PASS
        if ex.get("lmtp_transport"):
            det.append("aflevering via LMTP: %s" % (", ".join(ex.get("lmtp_sockets") or []) or "?"))
        elif ex.get("dovecot_lda"):
            det.append("aflevering via dovecot-lda")
        else:
            stx = WARN
            det.append("geen LMTP-transport naar Dovecot gevonden; aflevering niet zoals in de tests")
        if ex.get("dovecot_auth"):
            det.append("SMTP-authenticatie via Dovecot (driver = dovecot)")
        det.append("wachtrij: %s berichten" % ex.get("queue"))
        tested = meta.get("getest_met", {}).get("exim")
        if tested and ex.get("version") and ex["version"] != tested:
            det.append("getest met Exim %s" % tested)
        rep.add("exim", "Exim-integratie", stx, det)
    rc_ = inv.roundcube_info()
    facts["roundcube"] = rc_
    if rc_:
        det = ["versie %s" % rc_.get("version"), "plugins: %s" % ", ".join(rc_.get("plugins") or [])]
        if rc_.get("managesieve"):
            det.append("managesieve: %s" % ", ".join("%s=%s" % kv for kv in sorted(rc_["managesieve"].items())))
        tested = meta.get("getest_met", {}).get("roundcube")
        if tested and rc_.get("version") != tested:
            det.append("getest met Roundcube %s" % tested)
        rep.add("roundcube", "Roundcube", INFO, det)
    else:
        rep.add("roundcube", "Roundcube", INFO, "niet gevonden op de standaardlocaties")
    u = inv.unit_info("dovecot.service")
    facts["systemd"] = u
    det = ["%s: %s/%s, %s" % (u.get("FragmentPath", "?"), u.get("ActiveState", "?"), u.get("SubState", "?"),
                               u.get("UnitFileState", "?"))]
    sts = PASS
    if u.get("ActiveState") != "active":
        sts = FAIL
        det.append("Dovecot draait niet; de nulmeting en de controles na installatie vereisen een werkende uitgangssituatie")
    if u.get("DropInPaths"):
        sts = WARN if sts == PASS else sts
        det.append("drop-ins: %s" % u["DropInPaths"])
    if u.get("FragmentPath") and u["FragmentPath"] != "/etc/systemd/system/dovecot.service":
        sts = WARN if sts == PASS else sts
        det.append("niet de DirectAdmin-unit /etc/systemd/system/dovecot.service")
    sock = inv.unit_info("dovecot.socket")
    if sock.get("UnitFileState") == "enabled" or sock.get("ActiveState") == "active":
        sts = WARN if sts == PASS else sts
        det.append("dovecot.socket is actief/ingeschakeld; niet de DirectAdmin-situatie")
    rep.add("systemd", "systemd-service", sts, det)
    se = inv.selinux_mode()
    facts["selinux"] = se
    rep.add("selinux", "SELinux", INFO, "%s%s" % (se, "; na installatie worden labels hersteld met restorecon"
                                                  if se != "Disabled" else ""))

    # 7. Poorten, schijfruimte, beveiligingsmaatregelen, installatiestatus
    ports, sockets = inv.listening()
    facts["poorten"], facts["sockets"] = ports, sockets
    rep.add("poorten", "Luisterende Dovecot-poorten", INFO if ports else WARN,
            ", ".join(str(p) for p in ports) + ("; LMTP-socket aanwezig" if any(s.endswith("/lmtp") for s in sockets)
                                                else "; geen LMTP-socket gevonden"))
    if art:
        need = art.size()
        cur_size = 0
        for rel in art.files:
            p = "/" + rel
            if os.path.isfile(p) and not os.path.islink(p):
                cur_size += os.path.getsize(p)
        req = {"/usr": need + 50 * 1024 * 1024, "/var/lib/da8-security": cur_size * 2 + need + 50 * 1024 * 1024}
        det, stf = [], PASS
        for path, n in sorted(req.items()):
            free, ifree, real = inv.free_bytes(path)
            ok = free >= n and ifree > 2000
            det.append("%s: vrij %s, nodig %s%s" % (path, human(free), human(n), "" if ok else "  <-- TE WEINIG"))
            if not ok:
                stf = FAIL
        facts["ruimte_nodig"] = req
        rep.add("schijfruimte", "Schijfruimte", stf, det)
    sm = inv.security_measures(entries)
    rep.add("beveiliging", "Actieve beveiligingsmaatregelen", INFO, sm or "geen bijzonderheden gevonden")
    stt = load_state()
    facts["status"] = stt
    if lock_held():
        rep.add("installatiestatus", "Installatiestatus", FAIL, "er is nu een installatie of rollback bezig")
    elif stt and stt.get("status") in ("voorbereiden", "omschakelen", "terugzetten", "rollback-mislukt"):
        rep.add("installatiestatus", "Installatiestatus", FAIL,
                "vorige poging niet afgerond (status '%s'); voer eerst rollback-da8-security.sh uit" % stt["status"])
    elif stt:
        rep.add("installatiestatus", "Installatiestatus", INFO,
                "status '%s' (%s), back-up: %s" % (stt.get("status"), stt.get("artifact", {}).get("versie", "?"),
                                                    stt.get("back-up", "?")))
    else:
        rep.add("installatiestatus", "Installatiestatus", PASS, "nog niet eerder geïnstalleerd met deze scripts")
    rep.notes.append(DISCLAIMER)
    return rep, facts


def doveconf_header_lines(text):
    return [l for l in text.splitlines() if l.startswith("#")]


def selinux_label_check(paths):
    """Alleen lezen: vergelijkt labels met het beleid (restorecon -n)."""
    if inv.selinux_mode() == "Disabled":
        return []
    rc, out, err = run(["restorecon", "-n", "-v"] + list(paths), timeout=120)
    return [l for l in out.splitlines() if l.strip()]

