# -*- coding: utf-8 -*-
"""Opdrachtregel voor preflight, installatie, rollback en bewaking."""
import argparse
import json
import os
import sys

from .common import EXIT_CRITICAL, EXIT_USAGE, Abort, FAIL, WARN, Interrupted, Sanitizer, say, sync_transcript


def _p_preflight(sub):
    p = sub.add_parser("preflight", help="alleen-lezen controle van de server")
    p.add_argument("--artifact", help="installatie-artifact (.tar.gz) om tegen te vergelijken")
    p.add_argument("--sha256", help="verwachte SHA-256 van het artifact")
    p.add_argument("--json", dest="json_out", help="resultaat ook als JSON naar dit bestand")
    p.add_argument("--report", help="rapport ook naar dit bestand (Markdown/tekst)")


def _p_install(sub):
    p = sub.add_parser("install", help="installeren (standaard dry-run)")
    p.add_argument("--artifact", required=True, help="installatie-artifact (.tar.gz)")
    p.add_argument("--sha256", help="geattesteerde SHA-256 van het artifact (verplicht met --apply)")
    p.add_argument("--apply", action="store_true", help="werkelijk installeren")
    p.add_argument("--yes", action="store_true", help="geen bevestigingsvraag")
    p.add_argument("--allow-warnings", action="store_true", help="doorgaan ondanks preflight-waarschuwingen")
    p.add_argument("--backup-dir", help="map voor de back-up (standaard /var/lib/da8-security/backup-<tijd>)")
    p.add_argument("--test-account", help="testmailbox (geen klantaccount) voor uitgebreide controles")
    p.add_argument("--test-password-file", help="bestand met het wachtwoord van de testmailbox")
    p.add_argument("--observe", type=int, default=30, help="seconden observatie na de start (standaard 30)")


def _p_rollback(sub):
    p = sub.add_parser("rollback", help="terugzetten (standaard dry-run)")
    p.add_argument("--apply", action="store_true", help="werkelijk terugzetten")
    p.add_argument("--yes", action="store_true", help="geen bevestigingsvraag")
    p.add_argument("--backup-dir", help="back-upmap van de laatste installatie (standaard uit de status)")
    p.add_argument("--test-account", help="testmailbox voor uitgebreide controles")
    p.add_argument("--test-password-file", help="bestand met het wachtwoord van de testmailbox")
    p.add_argument("--observe", type=int, default=10, help="seconden observatie na de start (standaard 10)")


def _p_monitor(sub):
    p = sub.add_parser("monitor", help="bewaking (alleen lezen)")
    p.add_argument("--quiet", action="store_true", help="alleen uitvoer bij waarschuwingen (voor cron)")
    p.add_argument("--syslog", action="store_true", help="waarschuwingen ook naar syslog (mail.warning)")


def main(argv):
    if argv and argv[0] == "_nscheck":
        from .install import nscheck
        return nscheck(argv[1])
    ap = argparse.ArgumentParser(prog="da8-security")
    sub = ap.add_subparsers(dest="cmd")
    _p_preflight(sub)
    _p_install(sub)
    _p_rollback(sub)
    _p_monitor(sub)
    args = ap.parse_args(argv)
    try:
        return _finish(_dispatch(ap, args))
    except Abort as e:
        say("")
        say("GESTOPT: %s" % e)
        return _finish(e.code)
    except (KeyboardInterrupt, Interrupted) as e:
        # Alleen bereikbaar vóór er iets is gewijzigd: tijdens en na de
        # omschakeling handelt de installatie een onderbreking zelf af.
        say("Onderbroken%s; er is niets gewijzigd." % ((" (%s)" % e) if str(e) else ""))
        return _finish(130)
    except Exception as e:  # noqa: B902 - vangnet: nooit met een kale traceback en exitcode 1 eindigen
        import traceback
        say(traceback.format_exc())
        say("ONVERWACHTE FOUT: %s: %s" % (type(e).__name__, e))
        say("Controleer de toestand met preflight-da8.sh; na een (gedeeltelijke) installatie kan "
            "/var/lib/da8-security/deploy/rollback-da8-security.sh --apply de oorspronkelijke build terugzetten.")
        return _finish(EXIT_CRITICAL)


def _dispatch(ap, args):
    if args.cmd == "preflight":
        return preflight(args)
    if args.cmd == "install":
        from .install import install
        return install(args)
    if args.cmd == "rollback":
        from .install import rollback
        return rollback(args)
    if args.cmd == "monitor":
        from .monitor import monitor
        return monitor(args)
    ap.print_help()
    return EXIT_USAGE


def _finish(code):
    """Laatste stap: logboek vastleggen en de uitvoer legen. Is de terminal
    weg (verbroken SSH-verbinding), dan mag het legen van de uitvoer de
    exitcode niet meer veranderen."""
    sync_transcript()
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            try:
                os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
            except (OSError, ValueError):
                pass
    return code


def preflight(args):
    from .artifact import Artifact
    from .preflight import run_preflight
    san = Sanitizer()
    san.collect()
    art = None
    if args.artifact:
        # Alleen lezen: het artifact wordt in het geheugen gecontroleerd en
        # niet uitgepakt.
        art = Artifact(args.artifact)
        try:
            for n in art.verify_digest(args.sha256, os.path.join(os.path.dirname(art.path), "SHA256SUMS")):
                say("artifact: " + n)
            art.scan()
            art.inspect()
        except Abort as e:
            say("Artifact ongeldig: %s" % e)
            return 2
    rep, facts = run_preflight(art, san)
    text = san(rep.render())
    worst = rep.worst()
    verdict = {FAIL: "NIET INSTALLEREN: één of meer blokkerende problemen (FAIL).",
               WARN: "Geen blokkerende problemen, wel waarschuwingen die eerst beoordeeld moeten worden."}.get(
        worst, "Geen blokkerende problemen gevonden in de gecontroleerde punten.")
    text += "\nOordeel: %s\n" % verdict
    leaks = san.leaks(text)
    if leaks:  # vangnet: zou niet mogen gebeuren
        text = san(text)
    say(text)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(text)
    if args.json_out:
        d = rep.as_dict()
        d["oordeel"] = verdict
        with open(args.json_out, "w", encoding="utf-8") as f:
            f.write(san(json.dumps(d, indent=1, ensure_ascii=False)))
    return 2 if worst == FAIL else (1 if worst == WARN else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
