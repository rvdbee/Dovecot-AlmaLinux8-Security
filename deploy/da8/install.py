# -*- coding: utf-8 -*-
"""Installatie (standaard dry-run) en rollback van de da8-security-build.

Volgorde bij --apply:
  1. artifact: SHA-256 (tegen de geattesteerde waarde), inhoud, paden, manifest;
  2. preflight (FAIL blokkeert altijd, WARNING alleen met --allow-warnings);
  3. geïsoleerde validatie: in een privé mount-namespace worden de nieuwe
     binaries en bibliotheken over de oude gelegd; daar moeten
     'dovecot --version', 'doveconf -n' (met de echte configuratie) en ldd van
     elk ELF-bestand slagen, zonder dat oude bibliotheken iets kunnen maskeren.
     Het systeem zelf verandert daarbij niet;
  4. plan;
  5. nulmeting: de huidige installatie moet gezond zijn;
  6. back-up (eigenaren, rechten, ACL's, xattrs, SELinux-labels), controle
     daarvan door terugpakken en vergelijken, en duurzaam vastleggen;
  7. voorbereiden: nieuwe bestanden als verborgen tijdelijke bestanden naast
     de oude (Dovecot draait nog);
  8. laatste controle vlak voor de onderbreking: back-up van schijf gelezen,
     niets veranderd sinds de back-up en de preflight, geen CustomBuild, geen
     Dovecot-processen buiten de service;
  -- tot hier wordt bij elke fout of onderbreking alleen opgeruimd --
  9. omschakelen: stop; alle programma's weg; bibliotheken en modules;
     programma's; het masterprogramma als allerlaatste; start;
 10. gezondheidscontrole en eindcontrole.

Vanaf stap 9 leidt ELKE fout, elke onverwachte exception en elk verzoek om
te stoppen (Ctrl-C, SIGTERM) tot automatisch terugzetten. De opdracht eindigt
dan altijd in precies één van drie toestanden: geïnstalleerd en gecontroleerd
(exitcode 0), teruggezet en gecontroleerd (3), of terugzetten mislukt (4, met
instructies). Een verbroken SSH-verbinding breekt de omschakeling niet af.
"""
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

from . import files as fl
from . import health
from . import inventory as inv
from .artifact import Artifact
from .common import (Abort, DOVECOT, DOVECONF, EXIT_BLOCKED, EXIT_CRITICAL, EXIT_OK, EXIT_ROLLED_BACK, EXIT_USAGE,
                     EXIT_WARN, FAIL, INFO, PASS, STATE_DIR, WARN, Interrupted, Lock, NoGuard, Report, Sanitizer,
                     SignalGuard, confirm, fsync_dir, fsync_tree, human, load_state, lock_held, now_iso,
                     open_transcript, require_root, run, save_state, say, stamp, state_event, step, sync_transcript,
                     which, write_atomic)
from .preflight import run_preflight

DOVECOT_TREES = ("usr/lib64/dovecot", "usr/lib/dovecot", "usr/libexec/dovecot", "usr/include/dovecot",
                 "usr/share/doc/dovecot", "usr/share/doc/dovecot-pigeonhole")
DOVECOT_FILES = ("usr/sbin/dovecot", "usr/bin/doveadm", "usr/bin/doveconf", "usr/bin/dsync",
                 "usr/bin/dovecot-sysreport", "usr/bin/sievec", "usr/bin/sieve-dump", "usr/bin/sieve-test",
                 "usr/bin/sieve-filter", "usr/lib/systemd/system/dovecot.service",
                 "usr/lib/systemd/system/dovecot.socket")
CONFIG_PATHS = ("etc/dovecot", "etc/pam.d/dovecot", "etc/systemd/system/dovecot.service",
                "etc/systemd/system/dovecot.service.d", "usr/local/directadmin/custombuild/options.conf",
                "usr/local/directadmin/custombuild/custom_versions.txt",
                "usr/local/directadmin/custombuild/custom/dovecot")


def live_tree_files(root="/"):
    res = set()
    for t in DOVECOT_TREES:
        base = os.path.join(root, t)
        for dp, dns, fns in os.walk(base):
            for n in fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]:
                res.add(os.path.relpath(os.path.join(dp, n), root))
    for f in DOVECOT_FILES:
        if os.path.lexists(os.path.join(root, f)):
            res.add(f)
    return res


def config_files(root="/"):
    res = []
    for p in CONFIG_PATHS:
        full = os.path.join(root, p)
        if os.path.isdir(full) and not os.path.islink(full):
            for dp, dns, fns in os.walk(full):
                for n in fns:
                    res.append(os.path.relpath(os.path.join(dp, n), root))
        elif os.path.lexists(full):
            res.append(p)
    return sorted(res)


# ---------------------------------------------------------------------------
# Geïsoleerde validatie in een privé mount-namespace

def ns_validate(art):
    """Start zichzelf in 'unshare --mount' en controleert daar de nieuwe build
    tegen de echte configuratie. Geeft (ok, regels)."""
    lst = os.path.join(art.root, ".ns-files.json")
    with open(lst, "w", encoding="utf-8") as f:
        json.dump({"stage": art.stage, "files": art.files, "elf": art.elf_files()}, f)
    pkgdir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = "import sys; sys.path.insert(0, sys.argv[1]); from da8 import cli; sys.exit(cli.main(sys.argv[2:]))"
    cmd = ["unshare", "--mount", "--propagation", "private", "--", sys.executable, "-I", "-B", "-c", code,
           pkgdir, "_nscheck", lst]
    rc, out, err = run(cmd, timeout=600)
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return False, ["geïsoleerde validatie kon niet worden uitgevoerd (rc=%d): %s" % (rc, (err or out).strip()[-1500:])], None
    lines, ok = [], True
    want = art.meta.get("versie")
    if res["version"][0] != 0 or res["version"][1].strip() != want:
        ok = False
        lines.append("nieuwe 'dovecot --version': %s (verwacht %s)" % (res["version"][1].strip() or res["version"][2].strip(), want))
    else:
        lines.append("nieuwe build start: %s" % want)
    if res["doveconf"][0] != 0:
        ok = False
        lines.append("nieuwe build weigert de huidige configuratie: %s" % res["doveconf"][2].strip()[-800:])
    else:
        lines.append("huidige configuratie geldig voor de nieuwe build (doveconf -n)")
    miss = dict((k, v) for k, v in res["ldd"].items() if v)
    if miss:
        ok = False
        for k in sorted(miss)[:15]:
            lines.append("ontbrekende bibliotheek voor /%s: %s" % (k, ", ".join(miss[k])))
    else:
        lines.append("ldd: alle afhankelijkheden van %d ELF-bestanden gevonden (oude Dovecot-bibliotheken onzichtbaar)" % len(res["ldd"]))
    return ok, lines, res


def nscheck(listfile):
    """Draait BINNEN de privé mount-namespace (zie ns_validate)."""
    with open(listfile, encoding="utf-8") as f:
        d = json.load(f)
    stage, files, elf = d["stage"], d["files"], d["elf"]
    mounted = set()
    for t in ("usr/lib64/dovecot", "usr/lib/dovecot", "usr/libexec/dovecot"):
        if os.path.isdir(os.path.join(stage, t)) and os.path.isdir("/" + t):
            subprocess.check_call(["mount", "--bind", os.path.join(stage, t), "/" + t])
            mounted.add(t + "/")
    for rel in files:
        if rel.startswith(("usr/bin/", "usr/sbin/")) and os.path.isfile("/" + rel) and not os.path.islink("/" + rel) \
                and not os.path.islink(os.path.join(stage, rel)):
            subprocess.check_call(["mount", "--bind", os.path.join(stage, rel), "/" + rel])
            mounted.add(rel)
    env = {"LD_BIND_NOW": "1"}
    res = {"version": run([DOVECOT, "--version"], timeout=30, env=env),
           "doveconf": run([DOVECONF, "-n"], timeout=120, env=env), "ldd": {}}
    for rel in elf:
        live = any(rel.startswith(m) for m in mounted if m.endswith("/")) or rel in mounted
        path = "/" + rel if live else os.path.join(stage, rel)
        rc, out, err = run(["ldd", path], timeout=30)
        res["ldd"][rel] = sorted(set(l.split()[0] for l in out.splitlines() if "not found" in l))
    res["doveconf"] = (res["doveconf"][0], "", res["doveconf"][2])  # configuratie zelf niet doorgeven
    print(json.dumps(res))
    return 0


# ---------------------------------------------------------------------------
# Installatie

class SwitchError(Exception):
    """Fout tijdens de omschakeling; leidt altijd tot automatisch terugzetten."""


def _selinux_restore(relpaths, workdir, name="restorecon.list"):
    """Zet de SELinux-labels volgens het beleid. Een fout is een SwitchError."""
    lst = os.path.join(workdir, name)
    with open(lst, "w", encoding="utf-8") as f:
        for r in relpaths:
            f.write("/" + r + "\n")
    rc, out, err = run(["restorecon", "-F", "-f", lst], timeout=300)
    if rc != 0:
        raise SwitchError("restorecon mislukt (rc=%d): %s" % (rc, (err or out).strip()[:500]))


def _selinux_prelabel(tmp, final):
    """Geeft een klaargezet bestand het label dat het beleid voor zijn
    uiteindelijke pad voorschrijft. Een fout is een SwitchError."""
    rc, out, err = run(["matchpathcon", "-n", final], timeout=60)
    ctx = out.strip()
    if rc != 0 or not ctx or ctx == "<<none>>":
        raise SwitchError("SELinux-label voor %s niet te bepalen (matchpathcon rc=%d): %s" %
                          (final, rc, (err or out).strip()[:300]))
    rc, out, err = run(["chcon", "-h", ctx, tmp], timeout=60)
    if rc != 0:
        raise SwitchError("SELinux-label zetten mislukt (chcon rc=%d): %s" % (rc, (err or out).strip()[:300]))


def _print_report(rep, san):
    """Toont een rapport; gooit nooit een exception."""
    try:
        say(san(rep.render()))
    except Exception as e:  # noqa: B902
        say("(rapport kon niet worden opgemaakt: %s)" % e)
        for c in getattr(rep, "checks", []):
            say("[%s] %s" % (c.status, c.title))


def install(args):
    require_root()
    dry = not args.apply
    if not dry and not args.sha256:
        raise Abort("--sha256 is verplicht bij --apply: geef de SHA-256 die je met 'gh attestation verify' "
                    "of op de attestatiepagina van GitHub hebt gecontroleerd.", EXIT_USAGE)
    if lock_held():
        raise Abort("Er is al een installatie of rollback bezig.")
    pw = _password(args)
    san = Sanitizer()
    san.collect()
    say("da8-security installatie (%s) - %s" % ("DRY-RUN, er wordt niets gewijzigd" if dry else "UITVOEREN", now_iso()))
    if dry:
        tmp = tempfile.mkdtemp(prefix="da8-dryrun-", dir="/var/tmp")
        try:
            return _install(args, san, dry, os.path.join(tmp, "artifact"), None, NoGuard(), pw)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    with Lock():
        install_id = "%s-%s" % (stamp(), secrets.token_hex(3))
        work = os.path.join(STATE_DIR, "staging-" + install_id)
        created = not os.path.isdir(STATE_DIR)
        if created:
            os.makedirs(STATE_DIR, 0o700)
        with SignalGuard() as guard:
            try:
                return _install(args, san, dry, work, install_id, guard, pw)
            finally:
                guard.hold()  # het opruimen zelf wordt niet meer onderbroken
                shutil.rmtree(work, ignore_errors=True)
                if created:
                    # Geblokkeerd voordat er iets is vastgelegd: geen lege map achterlaten.
                    try:
                        os.rmdir(STATE_DIR)
                    except OSError:
                        pass


def _install(args, san, dry, work, install_id, guard, pw):
    step("1. Artifact controleren")
    art = Artifact(args.artifact)
    notes = art.verify_digest(args.sha256, os.path.join(os.path.dirname(art.path), "SHA256SUMS"))
    for n in notes:
        say("    " + n)
    if not args.sha256:
        say("    LET OP: geen --sha256 opgegeven; de herkomst is niet tegen de attestatie gecontroleerd.")
    art.scan()
    art.inspect()
    _check_room(art, work)
    try:
        art.extract(work)
    except (IOError, OSError) as e:
        raise Abort("Uitpakken van het artifact in %s mislukt: %s. Er is niets gewijzigd." % (os.path.dirname(work), e))
    art.verify_stage()
    say("    %s, %d bestanden (%s), versie %s" % (art.meta["naam"], len(art.files), human(art.size()), art.meta["versie"]))

    step("2. Preflight")
    rep, facts = run_preflight(art, san)
    _print_report(rep, san)
    state = load_state()
    cur = facts.get("dovecot_versie")
    if (cur == art.meta["versie"] and state and state.get("status") == "geïnstalleerd"
            and state.get("artifact", {}).get("sha256") == art.sha256):
        live = fl.manifest(art.files)
        bad = [r for r in art.files if not _matches(live.get(r), art, r)]
        if not bad:
            say("Deze build is al geïnstalleerd en alle bestanden komen overeen met het artifact. Niets te doen.")
            return EXIT_OK
        say("Deze build is geïnstalleerd, maar %d bestanden wijken af (bijv. %s)." % (len(bad), ", ".join(bad[:5])))
    if rep.failed():
        raise Abort("Installatie geblokkeerd door de preflight (%s). Er is niets gewijzigd." %
                    ", ".join(c.id for c in rep.failed()))
    warns = [c.id for c in rep.checks if c.status == WARN]
    if warns and not args.allow_warnings and not dry:
        raise Abort("Preflight geeft waarschuwingen (%s). Beoordeel ze en gebruik --allow-warnings om toch door te "
                    "gaan. Er is niets gewijzigd." % ", ".join(warns))

    step("3. Geïsoleerde validatie van de nieuwe build (privé mount-namespace)")
    ok, lines, nsres = ns_validate(art)
    for l in lines:
        say("    " + san(l))
    if not ok:
        raise Abort("De nieuwe build is niet bruikbaar met deze server/configuratie. Er is niets gewijzigd.")

    replace = [r for r in art.files if os.path.lexists("/" + r)]
    add = [r for r in art.files if not os.path.lexists("/" + r)]
    backup_set = sorted(set(replace) | live_tree_files())
    step("4. Plan")
    say("    vervangen: %d bestanden, nieuw: %d, back-up: %d bestanden" % (len(replace), len(add), len(backup_set)))
    say("    configuratie (/etc/dovecot), maildata, certificaten en klantinstellingen worden niet aangeraakt")
    ports, sockets = facts.get("poorten", []), [s for s in facts.get("sockets", []) if s.endswith("/lmtp")]
    say("    controles na de start: poorten %s, %s" % (", ".join(map(str, ports)) or "-", ", ".join(sockets) or "geen LMTP-socket"))
    facts["_rapport"] = san(rep.render())
    if dry:
        say("")
        say("DRY-RUN voltooid: er is niets gewijzigd. Installeren: dezelfde opdracht met --apply --sha256 <waarde>.")
        return EXIT_WARN if warns else EXIT_OK
    if not args.yes:
        confirm("Dovecot wordt kort gestopt en vervangen door %s." % art.meta["versie"], "JA")
    return _apply(args, san, art, facts, replace, add, backup_set, ports, sockets, install_id, guard, pw)


def _check_room(art, work):
    """Vóór het uitpakken: genoeg ruimte voor het uitgepakte artifact (plus
    marge)? De preflight controleert daarna de ruimte voor de back-up."""
    need = art.size() + 20 * 1024 * 1024
    free, ifree, real = inv.free_bytes(os.path.dirname(work))
    if free < need or ifree < len(art.files) + 1000:
        raise Abort("TE WEINIG schijfruimte om het artifact uit te pakken in %s: vrij %s (%d inodes), nodig %s. "
                    "Er is niets gewijzigd." % (real, human(free), ifree, human(need)))


def _matches(m, art, rel):
    if m is None:
        return False
    if rel in art.symlinks:
        return m["type"] == "l" and m.get("target") == art.symlinks[rel]
    return m["type"] == "f" and m.get("sha256") == art.manifest.get(rel)


def _require_tools(svc, selinux):
    need = ["tar", "ldconfig"] + (["systemctl"] if svc.systemd else []) + \
        (["restorecon", "matchpathcon", "chcon"] if selinux else [])
    missing = [t for t in need if not which(t)]
    if missing:
        raise Abort("Vereiste programma's niet gevonden: %s. Er is niets gewijzigd." % ", ".join(missing))


def _apply(args, san, art, facts, replace, add, backup_set, ports, sockets, install_id, guard, pw):
    svc = health.Service()
    selinux = inv.selinux_mode() != "Disabled"
    bdir = args.backup_dir or os.path.join(STATE_DIR, "backup-" + install_id)
    if os.path.exists(bdir):
        raise Abort("Back-upmap bestaat al: %s" % bdir)
    _require_tools(svc, selinux)
    os.makedirs(bdir, 0o700)
    open_transcript(os.path.join(bdir, "installatie.log"))
    cur = facts["dovecot_versie"]
    dirs = fl.new_dirs(art.files)
    state = {"status": "voorbereiden", "install_id": install_id, "back-up": bdir, "vorige_versie": cur,
             "artifact": {"naam": art.meta["naam"], "sha256": art.sha256, "versie": art.meta["versie"],
                          "pad": art.path},
             "toegevoegd": add, "nieuwe_mappen": dirs, "poorten": ports, "sockets": sockets,
             "custombuild": {"aangeboden": facts.get("custombuild_versies", {}).get("versions", {}),
                             "directadmin": facts.get("directadmin")}}
    try:
        state_event(state, "start", versie=art.meta["versie"])
        save_state(state)
        plan = {"install_id": install_id, "bestanden": art.files, "manifest": art.manifest,
                "symlinks": dict(art.symlinks), "toegevoegd": add, "vervangen": replace}
        fl.save_json(os.path.join(bdir, "plan.json"), plan)
        write_atomic(os.path.join(bdir, "preflight.txt"), facts.get("_rapport", ""))

        step("5. Nulmeting met de huidige build")
        entries, _ = inv.parse_doveconf(inv.doveconf_n()[1])
        lw = health.LogWatch(health.log_files_from_config(entries))
        lw.mark()
        base = health.check(cur, ports, sockets, svc, lw, args.test_account, pw, observe=0,
                            title="Nulmeting (huidige build)")
        _print_report(base, san)
        if base.failed():
            raise Abort("De huidige installatie is niet gezond; installeren is dan niet verantwoord.")

        step("6. Back-up maken en controleren")
        t0 = time.time()
        arch, man = fl.create_backup(backup_set, bdir, "files")
        cfg = config_files()
        if cfg:
            lst = os.path.join(bdir, "config.list")
            fl._listfile(lst, cfg)
            rc, out, err = run(["tar", "--create", "--gzip", "--file", os.path.join(bdir, "config.tar.gz"),
                                "--format=posix"] + fl.TAR_META + ["--no-recursion", "--null", "-C", "/", "-T", lst],
                               timeout=600)
            if rc != 0:
                raise Abort("Back-up van de configuratie mislukt: %s" % err.strip()[:500])
        say("    %d bestanden in %s (gecontroleerd door terugpakken en vergelijken, %.0f s)" % (len(man), bdir, time.time() - t0))
        state_event(state, "back-up", bestanden=len(man))
        save_state(state)
        tools = _install_tools(art)
        if tools:
            say("    scripts voor rollback en bewaking: %s" % tools)

        step("7. Voorbereiden (Dovecot draait nog)")
        created, temps = fl.prepare(art.stage, art.files, install_id, dirs=dirs)
        say("    %d tijdelijke bestanden klaargezet" % len(temps))

        step("8. Laatste controle vlak voor de onderbreking")
        _final_checks(art, facts, man, temps, bdir)
        # Vanaf hier breekt een signaal niets meer af: het wordt onthouden en
        # leidt in _switch tot terugzetten. Zo bestaat er geen moment waarop
        # een signaal de tijdelijke bestanden kan laten staan zonder opruimen.
        guard.defer()
    except BaseException as e:  # ook Ctrl-C en signalen: opruimen, er is niets vervangen
        guard.hold()
        raise _aborted_before_switch(e, state, art.files, install_id, dirs)
    return _switch(args, san, art, state, svc, lw, temps, bdir, ports, sockets, pw, guard, selinux)


def _aborted_before_switch(e, state, files, install_id, dirs):
    """De installatie stopt vóór de omschakeling (fout, weigering of
    onderbreking): tijdelijke bestanden en nieuwe mappen opruimen en de
    status 'afgebroken' vastleggen. Geeft de Abort voor de aanroeper en gooit
    zelf nooit."""
    if isinstance(e, Abort):
        reason = str(e)
    elif isinstance(e, (KeyboardInterrupt, Interrupted)):
        reason = "Onderbroken (%s) vóór de omschakeling." % (str(e) or "Ctrl-C")
    else:
        reason = "Onverwachte fout vóór de omschakeling: %s: %s." % (type(e).__name__, e)
        say(traceback.format_exc())
    clean = False
    try:
        fl.cleanup_temps(files, install_id)
        fl.remove_dirs(dirs)
        clean = not fl.find_temps(files, install_id)
    except BaseException:  # noqa: B902
        pass
    try:
        if clean:
            state["status"] = "afgebroken"
        state_event(state, "afgebroken", reden=reason[:500])
        save_state(state)
    except BaseException:  # noqa: B902
        clean = False
    if clean:
        tail = "Tijdelijke bestanden zijn opgeruimd; er is niets vervangen en Dovecot is niet gestopt."
    else:
        tail = ("Er is niets vervangen en Dovecot is niet gestopt, maar het opruimen is niet volledig gelukt: voer "
                "%s/deploy/rollback-da8-security.sh --apply uit (dat ruimt alleen op)." % STATE_DIR)
    return Abort("%s %s" % (reason.rstrip(), tail), EXIT_BLOCKED)


def _final_checks(art, facts, man, temps, bdir):
    """Laatste controle vlak voor de onderbreking. Wat hier niet klopt,
    stopt de installatie terwijl er nog niets is vervangen (Abort)."""
    # a. Alles wat voor het terugzetten nodig is staat duurzaam op schijf:
    #    back-up, manifest, plan, status en de bewaarde scripts. Het archief
    #    wordt daarna van de schijf teruggelezen.
    try:
        fsync_tree(bdir)
        tools = os.path.join(STATE_DIR, "deploy")
        if os.path.isdir(tools):
            fsync_tree(tools)
        fsync_dir(STATE_DIR)
        fsync_dir(os.path.dirname(bdir))
        fsync_dir(os.path.dirname(STATE_DIR))
    except OSError as e:
        raise Abort("De back-up kon niet duurzaam worden vastgelegd (fsync): %s." % e)
    fl.verify_backup_archive(bdir, from_disk=True)
    if fl.load_json(os.path.join(bdir, "files.manifest.json")) != man:
        raise Abort("Het manifest van de back-up op schijf wijkt af van wat is vastgelegd.")
    say("    back-up, manifest, status en rollback-scripts staan duurzaam op schijf (archief teruggelezen)")
    # b. Sinds de back-up is er niets aan de Dovecot-bestanden veranderd.
    d = fl.diff_manifest(man, fl.manifest(list(man)))
    extra = sorted(r for r in set(live_tree_files()) - set(man) if not os.path.basename(r).startswith(".da8new."))
    if d or extra:
        raise Abort("Dovecot-bestanden zijn gewijzigd sinds de back-up (%s). Iets anders past de installatie aan "
                    "(CustomBuild?)." % ", ".join(["%s: %s" % x for x in d[:5]] + ["%s: nieuw" % r for r in extra[:5]]))
    # c. Er staat geen code die niet uit het artifact komt.
    foreign = inv.foreign_code(art.files)[0]
    if foreign:
        raise Abort("Programma's, bibliotheken of modules die niet in het artifact zitten: %s." % ", ".join(foreign[:10]))
    # d. De klaargezette bestanden zijn nog gelijk aan het artifact.
    bad = fl.temps_differ(temps, art.manifest, art.symlinks)
    if bad:
        raise Abort("Klaargezette bestanden wijken af van het artifact (%s)." % ", ".join(bad[:5]))
    # e. De configuratie is niet veranderd sinds de preflight.
    rc, conf, err = inv.doveconf_n()
    if rc != 0 or inv.normalized_doveconf(conf) != facts.get("doveconf_norm"):
        raise Abort("De Dovecot-configuratie is gewijzigd sinds de preflight (of doveconf faalt nu).")
    # f. CustomBuild is niet bezig.
    act = inv.custombuild_activity()
    if act:
        raise Abort("CustomBuild is bezig (%s)." % "; ".join(act[:3]))
    # g. Geen Dovecot-processen buiten de service (doveadm, dsync uit cron of
    #    van een beheerder): 'systemctl stop' stopt die niet. Kort wachten.
    t_end = time.time() + 30
    while True:
        procs = inv.dovecot_processes()
        loose = inv.standalone_processes(procs)
        old = [p for p in procs if p[2]]
        if not (loose or old) or time.time() >= t_end:
            break
        time.sleep(1)
    if old:
        raise Abort("Er draaien Dovecot-processen met bestanden die niet meer op schijf staan: %s." %
                    inv.describe_processes(old))
    if loose:
        raise Abort("Er draaien Dovecot-opdrachten buiten de service: %s. Wacht tot ze klaar zijn of stop ze, en "
                    "start de installatie opnieuw." % inv.describe_processes(loose))
    say("    niets gewijzigd sinds de back-up en de preflight; geen CustomBuild; geen processen buiten de service")


def _describe_failure(e):
    if isinstance(e, SwitchError):
        return str(e)
    if isinstance(e, Interrupted):
        return "Onderbroken (%s) tijdens de omschakeling" % e
    if isinstance(e, KeyboardInterrupt):
        return "Onderbroken (Ctrl-C) tijdens de omschakeling"
    say(traceback.format_exc())
    return "Onverwachte fout tijdens de omschakeling: %s: %s" % (type(e).__name__, e)


def _place(temps, what):
    try:
        fl.place(temps)
    except OSError as e:
        raise SwitchError("Fout tijdens het vervangen van bestanden (%s): %s" % (what, e))


def _replace(art, temps, svc, bdir, selinux):
    """Vervangt de bestanden terwijl Dovecot stilstaat. Elke fout is een
    exception; de aanroeper zet dan terug."""
    rest, progs, master = fl.split_programs(temps)
    if master is None:
        raise SwitchError("het artifact bevat geen %s" % fl.MASTER)
    # 1. Alle programma's weg (het masterprogramma eerst): vanaf nu kan niets
    #    en niemand een half vervangen set starten.
    try:
        fl.remove_programs([t[2] for t in progs] + [fl.MASTER])
    except (OSError, Abort) as e:
        raise SwitchError("Fout tijdens het vervangen van bestanden (programma's weghalen): %s" % e)
    # 2. Is er tussen het stoppen en het weghalen toch iets gestart (de
    #    servicebewaking van DirectAdmin, cron)? Dat draait dan met de oude,
    #    nog complete set. Opnieuw stoppen; er kan nu niets meer bij komen.
    if inv.dovecot_processes():
        say("    Dovecot is tussen het stoppen en het weghalen van de programma's opnieuw gestart (door iets "
            "anders dan dit script); opnieuw stoppen")
        stopped, msg = svc.stop()
        if not stopped:
            raise SwitchError("er draaien nog Dovecot-processen (%s)" % msg)
    # 3. Bibliotheken, modules en overige bestanden.
    _place(rest, "bibliotheken en modules")
    rc, out, err = run(["ldconfig"], timeout=120)
    if rc != 0:
        raise SwitchError("ldconfig mislukt (rc=%d): %s" % (rc, (err or out).strip()[:500]))
    # 4. De programma's, nog zonder het masterprogramma.
    _place(progs, "programma's")
    if selinux:
        _selinux_restore([t[2] for t in rest + progs], bdir)
    if any(r.startswith("usr/lib/systemd/system/") for r in art.files):
        ok, msg = svc.daemon_reload()
        if not ok:
            raise SwitchError("systemctl daemon-reload mislukt: %s" % msg[:500])
    # 5. Er mag geen programma, bibliotheek of module staan die niet uit dit
    #    artifact komt.
    foreign = inv.foreign_code(art.files)[0]
    if foreign:
        raise SwitchError("code op de server die niet uit het artifact komt: %s" % ", ".join(foreign[:10]))
    # 6. Het masterprogramma als allerlaatste: pas nu kan Dovecot weer starten.
    #    Het krijgt zijn SELinux-label al vóór het op zijn plek komt: zodra
    #    het er staat, mag alles kloppen, ook voor een start van buitenaf.
    if selinux:
        _selinux_prelabel(master[0], "/" + fl.MASTER)
    _place([master], "masterprogramma")
    if selinux:
        _selinux_restore([fl.MASTER], bdir, "restorecon-master.list")


def _verify_installed(art):
    """Wat op schijf staat moet exact het artifact zijn. Geeft het manifest
    van de geïnstalleerde bestanden."""
    live = fl.manifest(art.files)
    bad = [r for r in art.files if not _matches(live.get(r), art, r)]
    if bad:
        raise SwitchError("na de installatie wijken %d bestanden af van het artifact (bijv. %s)" %
                          (len(bad), ", ".join(bad[:5])))
    foreign = inv.foreign_code(art.files)[0]
    if foreign:
        raise SwitchError("code op de server die niet uit het artifact komt: %s" % ", ".join(foreign[:10]))
    return live


def _switch(args, san, art, state, svc, lw, temps, bdir, ports, sockets, pw, guard, selinux):
    """De omschakeling zelf. Gooit nooit een exception en geeft een exitcode:
    0 (geïnstalleerd en gecontroleerd), 3 (teruggezet en gecontroleerd) of
    4 (terugzetten mislukt)."""
    failure = None
    t_stop = t_start = time.time()
    try:
        guard.defer()
        state["status"] = "omschakelen"
        state["omgeschakeld"] = True
        state_event(state, "omschakelen")
        save_state(state)
        step("9. Omschakelen (onderbreking begint)")
        t_stop = time.time()
        stopped, msg = svc.stop()
        if not stopped:
            raise SwitchError("Dovecot stopte niet volledig (%s); er is nog niets vervangen" % msg)
        guard.checkpoint()
        lw.mark()
        _replace(art, temps, svc, bdir, selinux)
        started, msg = svc.start()
        t_start = time.time()
        if not started:
            raise SwitchError("Dovecot start niet: %s" % msg)
        guard.checkpoint()
        step("10. Gezondheidscontrole van de nieuwe build")
        rep = health.check(art.meta["versie"], ports, sockets, svc, lw, args.test_account, pw,
                           observe=args.observe, title="Gezondheidscontrole na installatie", tick=guard.checkpoint)
        _print_report(rep, san)
        if rep.failed():
            raise SwitchError("Gezondheidscontrole mislukt: %s" % ", ".join(c.title for c in rep.failed()))
        inst = _verify_installed(art)
        # Ook wat geen eigen fsync kreeg (labels van restorecon) staat nu
        # duurzaam op schijf, vóór de status 'geïnstalleerd' wordt.
        fl.settle(art.files)
        fl.save_json(os.path.join(STATE_DIR, "installed-manifest.json"),
                     dict((r, {"sha256": m.get("sha256"), "target": m.get("target")}) for r, m in inst.items()))
        guard.checkpoint()
        state["status"] = "geïnstalleerd"
        state["onderbreking_seconden"] = round(t_start - t_stop, 1)
        state_event(state, "geïnstalleerd", onderbreking=state["onderbreking_seconden"])
        save_state(state)
    except BaseException as e:  # noqa: B902 - ook KeyboardInterrupt, SystemExit en Interrupted
        failure = _describe_failure(e)
    guard.hold()
    if failure is not None:
        say("")
        say("!! " + san(failure))
        if guard.seen:
            say("   ontvangen signalen: %s" % ", ".join(guard.seen))
        step("Automatische rollback")
        ok, rb = rollback_core(state, svc, failure, args.test_account, pw, observe=min(args.observe, 10))
        _print_report(rb, san)
        if ok:
            say("INSTALLATIE MISLUKT; de oorspronkelijke installatie is automatisch teruggezet en werkt weer.")
            say("Back-up en logboek: %s" % bdir)
            sync_transcript()
            return EXIT_ROLLED_BACK
        _critical(state, svc, rb, True)
        return EXIT_CRITICAL
    q = None
    try:
        q = health.exim_queue()
    except Exception:  # noqa: B902 - alleen informatief
        pass
    say("")
    say("GEÏNSTALLEERD: %s" % art.meta["versie"])
    say("  onderbreking van de mailtoegang: %.1f s (stop tot en met start)" % (t_start - t_stop))
    say("  back-up en logboek: %s" % bdir)
    if guard.seen:
        say("  tijdens de installatie ontvangen signalen (genegeerd): %s" % ", ".join(guard.seen))
    if q is not None:
        say("  Exim-wachtrij: %d berichten (Exim levert uitgestelde berichten bij de volgende wachtrijronde af)" % q)
    say("  terugzetten: %s/deploy/rollback-da8-security.sh --apply" % STATE_DIR)
    say("  bewaking: %s/deploy/monitor-da8-security.sh (dagelijks via cron, zie deploy/LEESMIJ.md)" % STATE_DIR)
    sync_transcript()
    return EXIT_OK


def _install_tools(art):
    """Kopieert de scripts uit het artifact naar /var/lib/da8-security/deploy,
    zodat rollback en bewaking blijven werken als het uitgepakte artifact
    later wordt opgeruimd. De kopie wordt duurzaam vastgelegd."""
    src = os.path.join(art.root, "deploy")
    if not os.path.isdir(src):
        return None
    dst = os.path.join(STATE_DIR, "deploy")
    tmp, old = dst + ".new", dst + ".old"
    for p in (tmp, old):
        if os.path.exists(p):
            shutil.rmtree(p)
    shutil.copytree(src, tmp, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for dp, dns, fns in os.walk(tmp):
        os.chmod(dp, 0o700)
        for fn in fns:
            os.chmod(os.path.join(dp, fn), 0o700 if fn.endswith(".sh") else 0o600)
    fsync_tree(tmp)
    if os.path.exists(dst):
        os.rename(dst, old)
    os.rename(tmp, dst)
    fsync_dir(STATE_DIR)
    if os.path.exists(old):
        shutil.rmtree(old)
    return dst


def _password(args):
    """Leest het wachtwoord van de testmailbox één keer, vóór er iets
    verandert (een onleesbaar bestand mag later geen controle laten
    mislukken)."""
    path = getattr(args, "test_password_file", None)
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return f.readline().rstrip("\n")
    except (IOError, OSError, UnicodeDecodeError) as e:
        raise Abort("Wachtwoordbestand %s is niet leesbaar: %s. Er is niets gewijzigd." % (path, e), EXIT_USAGE)


def _critical(state, svc, rep, installing):
    """Eindmelding als het terugzetten niet volledig is gelukt. Meldt de
    werkelijke toestand en de herstelvolgorde. Gooit nooit een exception."""
    bdir = state.get("back-up")
    say("")
    say("!!! KRITIEK: %s !!!" % ("INSTALLATIE MISLUKT EN DE AUTOMATISCHE ROLLBACK IS OOK MISLUKT" if installing
                                 else "DE ROLLBACK IS NIET VOLLEDIG GELUKT"))
    try:
        active = svc.active()
        master = os.path.lexists(DOVECOT)
        v = inv.dovecot_version() if master else None
        say("Toestand nu: Dovecot-service %s; programma op schijf: %s." % (
            "ACTIEF" if active else "NIET actief", v or ("aanwezig, versie onbekend" if master else "ontbreekt")))
        if not master:
            say("  /usr/sbin/dovecot ontbreekt bewust: zo kan niets Dovecot starten met een half teruggezette set.")
    except Exception:  # noqa: B902
        say("Toestand nu: onbekend (controleer met 'systemctl status dovecot').")
    try:
        for c in rep.failed():
            say("  mislukt: %s%s" % (c.title, (" - " + "; ".join(c.detail[:3])) if c.detail else ""))
    except Exception:  # noqa: B902
        pass
    say("Handmatig ingrijpen is nodig, in deze volgorde (zie docs/rollback.md):")
    say("  1. Bekijk de fout hierboven en: journalctl -u dovecot -n 100 ; tail -n 100 /var/log/maillog")
    say("  2. Opnieuw terugzetten: %s/deploy/rollback-da8-security.sh --apply --yes" % STATE_DIR)
    say("  3. Handmatig uit de back-up: systemctl stop dovecot; tar --acls --xattrs --xattrs-include='*' --selinux "
        "--numeric-owner -xpzf %s/files.tar.gz -C / && ldconfig && systemctl reset-failed dovecot; "
        "systemctl start dovecot" % bdir)
    say("  4. Originele Dovecot opnieuw bouwen met CustomBuild (docs/rollback.md, 'Herstel via CustomBuild')")
    say("  5. Laatste redmiddel: VM-restore bij de hostingprovider")
    say("Logboek: %s" % bdir)
    sync_transcript()


# ---------------------------------------------------------------------------
# Rollback

def rollback_core(state, svc, reason, test_account=None, test_password=None, observe=10):
    """Zet de toestand van vóór de installatie terug. Geeft (ok, rapport) en
    gooit nooit een exception.

    ok is alleen waar als alles is gecontroleerd: elk bestand gelijk aan de
    back-up (inhoud, rechten, eigenaar, labels), Dovecot gestart en gezond
    met de vorige versie, en de status vastgelegd. In elk ander geval wordt
    de status 'rollback-mislukt'. Dovecot wordt nooit gestart met bestanden
    waarvan de inhoud afwijkt van de back-up: zolang dat zo is, ontbreekt
    het masterprogramma."""
    rep = Report("Rollback")
    done = False
    try:
        done = _rollback(state, svc, reason, rep, test_account, test_password, observe)
    except BaseException as e:  # noqa: B902 - ook KeyboardInterrupt en SystemExit
        say(traceback.format_exc())
        rep.add("fout", "Onverwachte fout tijdens het terugzetten", FAIL, "%s: %s" % (type(e).__name__, e))
    ok = bool(done) and not rep.failed()
    try:
        state["status"] = "teruggezet" if ok else "rollback-mislukt"
        state_event(state, state["status"])
        save_state(state)
    except BaseException as e:  # noqa: B902
        rep.add("status", "Status vastgelegd", FAIL, "%s: %s" % (type(e).__name__, e))
        ok = False
    if ok:
        # Het uitgepakte artifact van een installatie die door een crash of
        # stroomuitval is afgebroken, blijft anders staan.
        _remove_staging(state.get("install_id"))
    return ok, rep


def _remove_staging(install_id):
    if install_id:
        shutil.rmtree(os.path.join(STATE_DIR, "staging-%s" % install_id), ignore_errors=True)


def _content_differs(man, live):
    """Paden waarvan het type, de inhoud of het symlinkdoel afwijkt van de
    back-up (rechten, eigenaar en labels tellen hier niet mee)."""
    bad = []
    for rel in sorted(man):
        a, b = man[rel], live.get(rel)
        if b is None or any(a.get(k) != b.get(k) for k in ("type", "sha256", "target")):
            bad.append(rel)
    return bad


def _remove_added(plan):
    """Verwijdert wat de installatie heeft toegevoegd. Code (programma's,
    bibliotheken, modules) gaat altijd weg: de oude build mag geen module
    van de nieuwe build kunnen laden. Overige bestanden alleen als ze nog
    de inhoud van het artifact hebben."""
    removed, kept, dirs = [], [], set()
    for rel in plan.get("toegevoegd", []):
        p = "/" + rel
        m = fl.meta(p)
        if m is None or m["type"] == "d":
            continue
        ours = (m["type"] == "f" and m.get("sha256") == plan["manifest"].get(rel)) or \
               (m["type"] == "l" and m.get("target") == plan.get("symlinks", {}).get(rel))
        if ours or inv.is_code(rel):
            os.unlink(p)
            removed.append(rel)
            dirs.add(os.path.dirname(p))
        else:
            kept.append(rel)
    for d in sorted(dirs):
        fsync_dir(d)
    return removed, kept


def _stop_hint(msg):
    """Dit script beëindigt nooit zelf processen met geweld; onder een
    draaiend Dovecot-proces wordt ook niets teruggezet."""
    return [msg, "Er is niets teruggezet onder draaiende Dovecot-processen. Beëindig de genoemde processen "
                 "(kill <pid>) en start daarna de rollback opnieuw: %s/deploy/rollback-da8-security.sh --apply"
            % STATE_DIR]


def _rollback(state, svc, reason, rep, test_account, test_password, observe):
    """De stappen van het terugzetten. Geeft True als alle stappen zijn
    doorlopen; het eindoordeel volgt uit het rapport (rollback_core)."""
    bdir = state["back-up"]
    install_id = state["install_id"]
    try:
        state["status"] = "terugzetten"
        state_event(state, "terugzetten", reden=reason)
        save_state(state)
    except Exception as e:  # noqa: B902 - terugzetten gaat voor; wel melden
        rep.add("status", "Status 'terugzetten' vastgelegd", FAIL, "%s: %s" % (type(e).__name__, e))
    try:
        plan = fl.load_json(os.path.join(bdir, "plan.json"))
    except (IOError, OSError, ValueError) as e:
        rep.add("back-up", "Installatieplan leesbaar", FAIL, ["%s" % e, "Er is niets gewijzigd aan de huidige toestand."])
        return False
    # Alleen als de omschakeling is begonnen, kunnen er Dovecot-bestanden zijn
    # vervangen; daarvoor is de (gecontroleerde) back-up nodig.
    if not state.get("omgeschakeld"):
        return _rollback_unswitched(state, svc, plan, rep, test_account, test_password)
    try:
        arch = fl.verify_backup_archive(bdir)
        man = fl.load_json(os.path.join(bdir, "files.manifest.json"))
    except (Abort, IOError, OSError, ValueError) as e:
        rep.add("back-up", "Back-up intact (SHA-256)", FAIL,
                ["%s" % e, "Er is niets gewijzigd aan de huidige toestand; gebruik de volgende herstelstap."])
        return False
    rep.add("back-up", "Back-up intact (SHA-256)", PASS, arch)

    live = fl.manifest(list(man))
    todo = [r for r in man if live.get(r) != man[r]]
    added = [r for r in plan.get("toegevoegd", []) if os.path.lexists("/" + r)]
    stale = [p for p in inv.dovecot_processes() if p[2] and not inv.is_command(p[1])]
    t_stop = None
    if todo or added or stale:
        t_stop = time.time()
        stopped, msg = svc.stop(allow_commands=True)
        rep.add("stop", "Dovecot gestopt", FAIL if not stopped else (WARN if msg else PASS),
                msg if stopped else _stop_hint(msg))
        if not stopped:
            return False
        # 1. Alle programma's weg: tijdens het terugzetten kan niets starten.
        #    Een programma dat niet weg kan, mag alleen blijven staan als het
        #    al gelijk is aan de back-up; anders mislukt het terugzetten
        #    hieronder vanzelf, omdat tar het dan ook niet kan vervangen.
        progs = sorted(r for r in set(man) | set(plan["bestanden"]) if fl.is_program(r))
        stuck = []
        fl.remove_programs(progs, failed=stuck)
        if stuck:
            rep.add("vast", "Programma's die niet weggehaald konden worden", WARN,
                    ["%s: %s" % x for x in stuck[:10]] +
                    ["Ze blijven alleen staan als ze gelijk zijn aan de back-up; dat wordt hieronder gecontroleerd."])
        if inv.service_processes():
            stopped, msg = svc.stop(allow_commands=True)
            if not stopped:
                rep.add("stop", "Dovecot gestopt (tweede poging)", FAIL, _stop_hint(msg))
                return False
        n_tmp = fl.cleanup_temps(plan["bestanden"], install_id)
        removed, kept = _remove_added(plan)
        rep.add("toegevoegd", "Door de installatie toegevoegde bestanden verwijderd", WARN if kept else PASS,
                ["%d verwijderd, %d tijdelijke bestanden opgeruimd" % (len(removed), n_tmp)] +
                ["niet verwijderd (inhoud onbekend): " + k for k in kept[:10]])
        # 2. Bibliotheken, modules en overige bestanden; daarna de
        #    programma's; het masterprogramma nog niet.
        live = fl.manifest(list(man))
        todo = [r for r in man if live.get(r) != man[r]]
        try:
            fl.restore_backup(arch, [r for r in todo if not fl.is_program(r)])
            fl.restore_backup(arch, [r for r in todo if fl.is_program(r) and r != fl.MASTER])
        except Abort as e:
            rep.add("herstel", "Oorspronkelijke bestanden teruggezet", FAIL,
                    [str(e), "Het masterprogramma is niet teruggezet: Dovecot kan zo niet starten."])
            return False
        rest_man = dict((r, m) for r, m in man.items() if r != fl.MASTER)
        after = fl.manifest(list(rest_man))
        bad = _content_differs(rest_man, after)
        if bad:
            rep.add("herstel", "Oorspronkelijke bestanden teruggezet", FAIL,
                    ["%d bestanden wijken na het terugzetten nog af in inhoud, bijv. %s" % (len(bad), ", ".join(bad[:8])),
                     "Het masterprogramma is niet teruggezet: Dovecot kan zo niet starten."])
            return False
        # 3. Het masterprogramma als allerlaatste.
        if fl.MASTER in man:
            try:
                fl.restore_backup(arch, [fl.MASTER])
            except Abort as e:
                rep.add("herstel", "Masterprogramma teruggezet", FAIL, str(e))
                return False
            after.update(fl.manifest([fl.MASTER]))
            if _content_differs({fl.MASTER: man[fl.MASTER]}, after):
                try:
                    os.unlink("/" + fl.MASTER)
                except OSError:
                    pass
                rep.add("herstel", "Masterprogramma teruggezet", FAIL, "inhoud wijkt af van de back-up; weer verwijderd")
                return False
        rep.add("herstel", "Oorspronkelijke bestanden teruggezet", PASS, "%d bestanden" % len(todo))
        # 'after' is hierboven opgebouwd, direct na het terugzetten: eerst
        # alles behalve het masterprogramma, daarna het masterprogramma.
        d = fl.diff_manifest(man, after)
        rep.add("controle", "Teruggezette bestanden gelijk aan de back-up (inhoud, rechten, eigenaar, labels)",
                FAIL if d else PASS, ["%s: %s" % x for x in d[:15]] or "%d bestanden gecontroleerd" % len(man))
        left = fl.remove_dirs(state.get("nieuwe_mappen", []))
        stray = [r for r in plan.get("toegevoegd", []) if os.path.lexists("/" + r) and r not in kept]
        if stray or left:
            rep.add("restanten", "Geen restanten van de installatie", WARN, stray[:10] + left[:10])
        rc, out, err = run(["ldconfig"], timeout=120)
        if rc != 0:
            rep.add("ldconfig", "ldconfig", WARN, "rc=%d: %s" % (rc, (err or out).strip()[:300]))
        if any(r.startswith(("usr/lib/systemd/system/", "etc/systemd/")) for r in todo + removed):
            ok, msg = svc.daemon_reload()
            if not ok:
                rep.add("systemd", "systemctl daemon-reload", FAIL, msg[:300])
        must_start = True
    else:
        rep.add("herstel", "Oorspronkelijke bestanden", PASS,
                "alle bestanden zijn al gelijk aan de back-up; er is niets terug te zetten en Dovecot is niet gestopt")
        n_tmp = fl.cleanup_temps(plan["bestanden"], install_id)
        left = fl.remove_dirs(state.get("nieuwe_mappen", []))
        if n_tmp or left:
            rep.add("opruimen", "Tijdelijke bestanden en nieuwe mappen opgeruimd", WARN if left else PASS,
                    ["%d tijdelijke bestanden verwijderd" % n_tmp] + ["map niet leeg, blijft staan: " + x for x in left[:10]])
        must_start = not svc.active()
    entries, _ = inv.parse_doveconf(inv.doveconf_n()[1])
    lw = health.LogWatch(health.log_files_from_config(entries))
    lw.mark()
    if must_start:
        started, msg = svc.start()
        if not started:
            rep.add("start", "Dovecot gestart", FAIL, msg)
            return True
        if t_stop is not None:
            rep.add("onderbreking", "Onderbreking tijdens het terugzetten", INFO,
                    "onderbreking van de mailtoegang: %.1f s (stop tot en met start)" % (time.time() - t_stop))
    h = health.check(state.get("vorige_versie"), state.get("poorten", []), state.get("sockets", []), svc, lw,
                     test_account, test_password, observe=observe, title="Gezondheidscontrole na rollback")
    rep.checks.extend(h.checks)
    # Alles duurzaam op schijf vóór de status 'teruggezet' wordt (Dovecot
    # draait al weer; dit valt buiten de onderbreking).
    try:
        fl.settle(sorted(set(man) | set(plan["bestanden"])))
    except OSError as e:
        rep.add("duurzaam", "Teruggezette toestand duurzaam vastgelegd (fsync)", FAIL, "%s" % e)
    return True


def _rollback_unswitched(state, svc, plan, rep, test_account, test_password):
    """Installatie afgebroken vóór het omschakelen: Dovecot is niet gestopt en
    er is niets vervangen. Alleen opruimen; geen herstart."""
    rep.add("back-up", "Back-up", INFO, "installatie werd vóór het omschakelen afgebroken; er zijn geen "
                                         "Dovecot-bestanden vervangen en Dovecot is niet gestopt")
    n_tmp = fl.cleanup_temps(plan["bestanden"], state["install_id"])
    left = fl.remove_dirs(state.get("nieuwe_mappen", []))
    rep.add("opruimen", "Tijdelijke bestanden en nieuwe mappen opgeruimd", WARN if left else PASS,
            ["%d tijdelijke bestanden verwijderd" % n_tmp] + ["map niet leeg, blijft staan: " + d for d in left[:10]])
    if not svc.active():
        started, msg = svc.start()
        rep.add("start", "Dovecot gestart (draaide niet)", PASS if started else FAIL, msg)
    entries, _ = inv.parse_doveconf(inv.doveconf_n()[1])
    lw = health.LogWatch(health.log_files_from_config(entries))
    lw.mark()
    h = health.check(state.get("vorige_versie"), state.get("poorten", []), state.get("sockets", []), svc, lw,
                     test_account, test_password, observe=0, title="Gezondheidscontrole")
    rep.checks.extend(h.checks)
    return True


def rollback(args):
    require_root()
    pw = _password(args)
    san = Sanitizer()
    san.collect()
    with Lock():
        state = load_state()
        if args.backup_dir:
            if not state or state.get("back-up") != args.backup_dir:
                raise Abort("De opgegeven back-up hoort niet bij de laatste installatie (%s). Gebruik voor oudere "
                            "back-ups de handmatige procedure in docs/rollback.md." %
                            (state.get("back-up") if state else "geen installatie bekend"))
        if not state:
            raise Abort("Geen installatie met deze scripts gevonden (%s ontbreekt); niets terug te zetten." % STATE_DIR)
        say("da8-security rollback (%s) - %s" % ("DRY-RUN, er wordt niets gewijzigd" if not args.apply else "UITVOEREN", now_iso()))
        say("    laatste installatie: %s, status '%s', back-up %s" % (state.get("artifact", {}).get("versie"),
                                                                     state.get("status"), state.get("back-up")))
        svc = health.Service()
        bdir = state["back-up"]
        if state.get("status") in ("teruggezet", "afgebroken"):
            man = {}
            if os.path.exists(os.path.join(bdir, "files.manifest.json")):
                man = fl.load_json(os.path.join(bdir, "files.manifest.json"))
            d = fl.diff_manifest(man, fl.manifest(list(man))) if man else []
            v = inv.dovecot_version()
            if not d and svc.active() and (not state.get("vorige_versie") or v == state["vorige_versie"]):
                say("Niets te doen: de oorspronkelijke installatie is al teruggezet en Dovecot draait (%s)." % v)
                return EXIT_OK
        plan = fl.load_json(os.path.join(bdir, "plan.json")) if os.path.exists(os.path.join(bdir, "plan.json")) else None
        if plan is None:
            raise Abort("plan.json ontbreekt in %s; gebruik de handmatige procedure in docs/rollback.md." % bdir)
        if state.get("omgeschakeld"):
            try:
                fl.verify_backup_archive(bdir)
            except Abort as e:
                raise Abort("%s. Er is niets gewijzigd. Terugzetten met deze back-up kan niet; gebruik de volgende "
                            "herstelstap uit docs/rollback.md (CustomBuild of VM-restore)." % e)
            man = fl.load_json(os.path.join(bdir, "files.manifest.json"))
            live = fl.manifest(list(man))
            diff = [r for r in man if live.get(r) != man[r]]
        else:
            diff = []
        present = [r for r in plan["toegevoegd"] if os.path.lexists("/" + r)]
        say("    terug te zetten: %d bestanden; te verwijderen: %d toegevoegde bestanden; verwachte versie daarna: %s"
            % (len(diff), len(present), state.get("vorige_versie")))
        if not args.apply:
            say("DRY-RUN voltooid: er is niets gewijzigd. Uitvoeren: rollback-da8-security.sh --apply")
            return EXIT_OK
        if not args.yes:
            confirm("Dovecot wordt kort gestopt en teruggezet naar %s." % state.get("vorige_versie"), "JA")
        open_transcript(os.path.join(bdir, "rollback.log"))
        with SignalGuard() as guard:
            # Eenmaal begonnen wordt het terugzetten altijd afgemaakt; Ctrl-C,
            # SIGTERM en een verbroken verbinding worden alleen genoteerd.
            guard.hold()
            ok, rep = rollback_core(state, svc, "handmatige rollback", args.test_account, pw, observe=args.observe)
            _print_report(rep, san)
            if guard.seen:
                say("Tijdens het terugzetten ontvangen signalen (genegeerd): %s" % ", ".join(guard.seen))
            if ok:
                say("TERUGGEZET: %s draait weer. Let op: de bekende kwetsbaarheden zijn dan weer aanwezig "
                    "(zie docs/resterende-risicos.md)." % state.get("vorige_versie"))
                sync_transcript()
                return EXIT_OK
            _critical(state, svc, rep, False)
            return EXIT_CRITICAL
