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
 4. nulmeting: de huidige installatie moet gezond zijn;
 5. back-up (eigenaren, rechten, ACL's, xattrs, SELinux-labels) en controle
    daarvan door terugpakken en vergelijken;
 6. voorbereiden: nieuwe bestanden als verborgen tijdelijke bestanden naast
    de oude (Dovecot draait nog);
 7. omschakelen: stop, rename() per bestand, ldconfig, restorecon, start;
 8. gezondheidscontrole; bij een kritieke fout automatisch terugzetten.
"""
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from . import files as fl
from . import health
from . import inventory as inv
from .artifact import Artifact
from .common import (Abort, DOVECOT, DOVECONF, EXIT_CRITICAL, EXIT_OK, EXIT_ROLLED_BACK, EXIT_USAGE, EXIT_WARN,
                     FAIL, INFO, PASS, STATE_DIR, WARN, Lock, Report, Sanitizer, confirm, human, load_state, lock_held,
                     now_iso, require_root, run, save_state, say, stamp, state_event, step, test_hook, wait_until)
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

def _selinux_restore(relpaths, workdir):
    if inv.selinux_mode() == "Disabled":
        return None
    lst = os.path.join(workdir, "restorecon.list")
    with open(lst, "w", encoding="utf-8") as f:
        for r in relpaths:
            f.write("/" + r + "\n")
    rc, out, err = run(["restorecon", "-F", "-f", lst], timeout=300)
    return rc


def _print_report(rep, san):
    say(san(rep.render()))


def install(args):
    require_root()
    dry = not args.apply
    if not dry and not args.sha256:
        raise Abort("--sha256 is verplicht bij --apply: geef de SHA-256 die je met 'gh attestation verify' "
                    "of op de attestatiepagina van GitHub hebt gecontroleerd.", EXIT_USAGE)
    if lock_held():
        raise Abort("Er is al een installatie of rollback bezig.")
    san = Sanitizer()
    san.collect()
    say("da8-security installatie (%s) - %s" % ("DRY-RUN, er wordt niets gewijzigd" if dry else "UITVOEREN", now_iso()))
    if dry:
        tmp = tempfile.mkdtemp(prefix="da8-dryrun-", dir="/var/tmp")
        try:
            return _install(args, san, dry, os.path.join(tmp, "artifact"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    with Lock():
        install_id = "%s-%s" % (stamp(), secrets.token_hex(3))
        work = os.path.join(STATE_DIR, "staging-" + install_id)
        created = not os.path.isdir(STATE_DIR)
        if created:
            os.makedirs(STATE_DIR, 0o700)
        try:
            return _install(args, san, dry, work, install_id)
        finally:
            shutil.rmtree(work, ignore_errors=True)
            if created:
                # Geblokkeerd voordat er iets is vastgelegd: geen lege map achterlaten.
                try:
                    os.rmdir(STATE_DIR)
                except OSError:
                    pass


def _install(args, san, dry, work, install_id=None):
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
    stale = sorted(set(r for r in live_tree_files() if r.startswith(art.libdir + "/") and r.endswith(".so"))
                   - set(art.files))
    step("4. Plan")
    say("    vervangen: %d bestanden, nieuw: %d, back-up: %d bestanden" % (len(replace), len(add), len(backup_set)))
    if stale:
        say("    blijven ongewijzigd (niet in het artifact): %s" % ", ".join(stale[:10]))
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
    return _apply(args, san, art, facts, replace, add, backup_set, ports, sockets, install_id)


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
    p = os.path.join(art.stage, rel)
    if os.path.islink(p):
        return m["type"] == "l" and m.get("target") == os.readlink(p)
    return m["type"] == "f" and m.get("sha256") == art.manifest.get(rel)


def _apply(args, san, art, facts, replace, add, backup_set, ports, sockets, install_id):
    svc = health.Service()
    bdir = args.backup_dir or os.path.join(STATE_DIR, "backup-" + install_id)
    if os.path.exists(bdir):
        raise Abort("Back-upmap bestaat al: %s" % bdir)
    os.makedirs(bdir, 0o700)
    cur = facts["dovecot_versie"]
    state = {"status": "voorbereiden", "install_id": install_id, "back-up": bdir, "vorige_versie": cur,
             "artifact": {"naam": art.meta["naam"], "sha256": art.sha256, "versie": art.meta["versie"],
                          "pad": art.path},
             "toegevoegd": add, "nieuwe_mappen": [], "poorten": ports, "sockets": sockets,
             "custombuild": {"aangeboden": facts.get("custombuild_versies", {}).get("versions", {}),
                             "directadmin": facts.get("directadmin")}}
    state_event(state, "start", versie=art.meta["versie"])
    save_state(state)
    plan = {"install_id": install_id, "bestanden": art.files, "manifest": art.manifest,
            "symlinks": dict((r, os.readlink(os.path.join(art.stage, r))) for r in art.files
                             if os.path.islink(os.path.join(art.stage, r))),
            "toegevoegd": add, "vervangen": replace}
    fl.save_json(os.path.join(bdir, "plan.json"), plan)
    with open(os.path.join(bdir, "preflight.txt"), "w", encoding="utf-8") as f:
        f.write(facts.get("_rapport", ""))

    step("5. Nulmeting met de huidige build")
    entries, _ = inv.parse_doveconf(inv.doveconf_n()[1])
    lw = health.LogWatch(health.log_files_from_config(entries))
    lw.mark()
    base = health.check(cur, ports, sockets, svc, lw, args.test_account, _password(args), observe=0,
                        title="Nulmeting (huidige build)")
    _print_report(base, san)
    if base.failed():
        state["status"] = "afgebroken"
        state_event(state, "afgebroken", reden="uitgangssituatie niet gezond")
        save_state(state)
        raise Abort("De huidige installatie is niet gezond; installeren is dan niet verantwoord. Er is niets gewijzigd.")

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
    try:
        created, temps = fl.prepare(art.stage, art.files, install_id)
    except (OSError, Abort) as e:
        fl.cleanup_temps(art.files, install_id)
        state["status"] = "afgebroken"
        state_event(state, "afgebroken", reden="voorbereiden mislukt: %s" % e)
        save_state(state)
        raise Abort("Voorbereiden mislukt (%s); tijdelijke bestanden opgeruimd, er is niets vervangen." % e)
    state["nieuwe_mappen"] = created
    save_state(state)
    say("    %d tijdelijke bestanden klaargezet" % len(temps))

    step("8. Omschakelen (onderbreking begint)")
    state["status"] = "omschakelen"
    state["omgeschakeld"] = True
    state_event(state, "omschakelen")
    save_state(state)
    t_stop = time.time()
    stopped, msg = svc.stop()
    if not stopped:
        fl.cleanup_temps(art.files, install_id)
        fl.remove_dirs(created)
        if not svc.active():
            svc.start()
        state["status"] = "afgebroken"
        state_event(state, "afgebroken", reden="stoppen mislukt")
        save_state(state)
        raise Abort("Dovecot stopte niet (%s); er is niets vervangen." % msg)
    lw.mark()
    failure = None
    kill = test_hook("KILL_AFTER_RENAMES")
    try:
        fl.switch(temps, os.path.join(bdir, "switch.journal"), int(kill) if kill else None)
        run(["ldconfig"], timeout=120)
        _selinux_restore(art.files, bdir)
        if any(r.startswith("usr/lib/systemd/system/") for r in art.files):
            svc.daemon_reload()
        hook = test_hook("BEFORE_START")
        if hook:
            subprocess.call(hook, shell=True)
        started, msg = svc.start()
        if not started:
            failure = "Dovecot start niet: %s" % msg
    except Exception as e:  # elke fout tijdens het vervangen leidt tot rollback
        failure = "Fout tijdens het vervangen van bestanden: %s" % e
    t_start = time.time()
    rep = None
    if failure is None:
        step("9. Gezondheidscontrole van de nieuwe build")
        rep = health.check(art.meta["versie"], ports, sockets, svc, lw, args.test_account, _password(args),
                           observe=args.observe, title="Gezondheidscontrole na installatie")
        _print_report(rep, san)
        if rep.failed():
            failure = "Gezondheidscontrole mislukt: %s" % ", ".join(c.title for c in rep.failed())
    if failure:
        say("")
        say("!! " + san(failure))
        step("Automatische rollback")
        ok, rb = rollback_core(state, svc, failure, args.test_account, _password(args), observe=min(args.observe, 10))
        _print_report(rb, san)
        if ok:
            say("INSTALLATIE MISLUKT; de oorspronkelijke installatie is automatisch teruggezet en werkt weer.")
            say("Back-up en logboek: %s" % bdir)
            return EXIT_ROLLED_BACK
        _critical(state, san)
        return EXIT_CRITICAL
    state["status"] = "geïnstalleerd"
    state["onderbreking_seconden"] = round(t_start - t_stop, 1)
    state_event(state, "geïnstalleerd", onderbreking=state["onderbreking_seconden"])
    save_state(state)
    inst = fl.manifest(art.files)
    fl.save_json(os.path.join(STATE_DIR, "installed-manifest.json"),
                 dict((r, {"sha256": m.get("sha256"), "target": m.get("target")}) for r, m in inst.items()))
    q = health.exim_queue()
    say("")
    say("GEÏNSTALLEERD: %s" % art.meta["versie"])
    say("  onderbreking van de mailtoegang: %.1f s (stop tot en met start)" % (t_start - t_stop))
    say("  back-up: %s" % bdir)
    if q is not None:
        say("  Exim-wachtrij: %d berichten (Exim levert uitgestelde berichten bij de volgende wachtrijronde af)" % q)
    say("  terugzetten: %s/deploy/rollback-da8-security.sh --apply" % STATE_DIR)
    say("  bewaking: %s/deploy/monitor-da8-security.sh (dagelijks via cron, zie deploy/LEESMIJ.md)" % STATE_DIR)
    return EXIT_OK


def _install_tools(art):
    """Kopieert de scripts uit het artifact naar /var/lib/da8-security/deploy,
    zodat rollback en bewaking blijven werken als het uitgepakte artifact
    later wordt opgeruimd."""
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
    if os.path.exists(dst):
        os.rename(dst, old)
    os.rename(tmp, dst)
    if os.path.exists(old):
        shutil.rmtree(old)
    return dst


def _password(args):
    if not getattr(args, "test_password_file", None):
        return None
    with open(args.test_password_file, encoding="utf-8") as f:
        return f.readline().rstrip("\n")


def _critical(state, san):
    say("")
    say("!!! KRITIEK: INSTALLATIE MISLUKT EN DE AUTOMATISCHE ROLLBACK IS OOK MISLUKT !!!")
    say("Dovecot draait mogelijk niet. Handmatig ingrijpen is nodig:")
    say("  1. Bekijk de fout hierboven en: journalctl -u dovecot -n 100 ; tail -n 100 /var/log/maillog")
    say("  2. Probeer opnieuw terug te zetten: %s/deploy/rollback-da8-security.sh --apply --yes" % STATE_DIR)
    say("  3. Handmatig: tar --acls --xattrs --xattrs-include='*' --selinux --numeric-owner -xpzf %s/files.tar.gz -C / && ldconfig && systemctl start dovecot"
        % state.get("back-up"))
    say("  4. Zie docs/rollback.md")


# ---------------------------------------------------------------------------
# Rollback

def rollback_core(state, svc, reason, test_account=None, test_password=None, observe=10):
    """Zet de toestand van vóór de installatie terug. Geeft (ok, rapport)."""
    rep = Report("Rollback")
    bdir = state["back-up"]
    install_id = state["install_id"]
    state["status"] = "terugzetten"
    state_event(state, "terugzetten", reden=reason)
    save_state(state)
    plan = fl.load_json(os.path.join(bdir, "plan.json"))
    # Alleen als de omschakeling is begonnen, zijn er Dovecot-bestanden
    # vervangen; daarvoor is de (gecontroleerde) back-up nodig.
    if not state.get("omgeschakeld"):
        return _rollback_unswitched(state, svc, plan, rep, test_account, test_password)
    arch = fl.verify_backup_archive(bdir)
    man = fl.load_json(os.path.join(bdir, "files.manifest.json"))
    rep.add("back-up", "Back-up intact (SHA-256)", PASS, arch)
    stopped, msg = svc.stop()
    if not stopped:
        mp = inv.master_pid()
        if mp:
            os.kill(mp, 15)
        stopped = wait_until(lambda: not inv.dovecot_processes(), 20)
    rep.add("stop", "Dovecot gestopt", PASS if stopped else FAIL, msg if not stopped else "")
    if not stopped:
        state["status"] = "rollback-mislukt"
        save_state(state)
        return False, rep
    n_tmp = fl.cleanup_temps(plan["bestanden"], install_id)
    removed, kept = [], []
    for rel in plan["toegevoegd"]:
        p = "/" + rel
        m = fl.meta(p)
        if m is None:
            continue
        ours = (m["type"] == "f" and m.get("sha256") == plan["manifest"].get(rel)) or \
               (m["type"] == "l" and m.get("target") == plan["symlinks"].get(rel))
        if ours:
            os.unlink(p)
            removed.append(rel)
        else:
            kept.append(rel)
    rep.add("toegevoegd", "Door de installatie toegevoegde bestanden verwijderd", WARN if kept else PASS,
            ["%d verwijderd, %d tijdelijke bestanden opgeruimd" % (len(removed), n_tmp)] +
            ["niet verwijderd (inhoud onbekend): " + k for k in kept[:10]])
    diff = []
    if man:
        live = fl.manifest(list(man))
        diff = [r for r in man if live.get(r) != man[r]]
        try:
            fl.restore_backup(arch, diff)
            rep.add("herstel", "Oorspronkelijke bestanden teruggezet", PASS, "%d bestanden" % len(diff))
        except Abort as e:
            rep.add("herstel", "Oorspronkelijke bestanden teruggezet", FAIL, str(e))
    left = fl.remove_dirs(state.get("nieuwe_mappen", []))
    run(["ldconfig"], timeout=120)
    if any(r.startswith(("usr/lib/systemd/system/", "etc/systemd/")) for r in diff + removed):
        svc.daemon_reload()
    if man:
        after = fl.manifest(list(man))
        d = fl.diff_manifest(man, after)
        rep.add("controle", "Teruggezette bestanden gelijk aan de back-up (inhoud, rechten, eigenaar, labels)",
                FAIL if d else PASS, ["%s: %s" % x for x in d[:15]] or "%d bestanden gecontroleerd" % len(man))
    stray = [r for r in plan["toegevoegd"] if os.path.lexists("/" + r) and r not in kept]
    if stray or left:
        rep.add("restanten", "Geen restanten van de installatie", WARN, stray[:10] + left[:10])
    entries, _ = inv.parse_doveconf(inv.doveconf_n()[1])
    lw = health.LogWatch(health.log_files_from_config(entries))
    lw.mark()
    hook = test_hook("ROLLBACK_BEFORE_START")
    if hook:
        subprocess.call(hook, shell=True)
    started, msg = svc.start()
    if not started:
        rep.add("start", "Dovecot gestart", FAIL, msg)
    else:
        h = health.check(state.get("vorige_versie"), state.get("poorten", []), state.get("sockets", []), svc, lw,
                         test_account, test_password, observe=observe, title="Gezondheidscontrole na rollback")
        for c in h.checks:
            rep.checks.append(c)
    ok = not rep.failed()
    state["status"] = "teruggezet" if ok else "rollback-mislukt"
    state_event(state, state["status"])
    save_state(state)
    return ok, rep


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
    ok = not rep.failed()
    state["status"] = "teruggezet" if ok else "rollback-mislukt"
    state_event(state, state["status"])
    save_state(state)
    return ok, rep


def rollback(args):
    require_root()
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
            fl.verify_backup_archive(bdir)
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
        ok, rep = rollback_core(state, svc, "handmatige rollback", args.test_account, _password(args),
                                observe=args.observe)
        _print_report(rep, san)
        if ok:
            say("TERUGGEZET: %s draait weer. Let op: de bekende kwetsbaarheden zijn dan weer aanwezig "
                "(zie docs/resterende-risicos.md)." % state.get("vorige_versie"))
            return EXIT_OK
        _critical(state, san)
        return EXIT_CRITICAL

