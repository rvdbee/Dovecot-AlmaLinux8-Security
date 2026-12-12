# -*- coding: utf-8 -*-
"""Integratietest in de tijdelijke test-VM, met de volledige DirectAdmin-
achtige mailstack (tests/vm/provision.sh en tests/vm/mailstack.sh):
Exim 4.100.3 met de DirectAdmin-configuratie, Dovecot/Pigeonhole met de
DirectAdmin-configuratie en -systemd-unit, Roundcube 1.7.7 met PHP-FPM en
MariaDB. Alleen synthetische accounts en een test-CA.

Verloop, telkens met dezelfde mailstromen (tests/vm/mailflows.py):
  1. referentie        : ongepatchte 2.4.1-4, zoals DA01 nu;
  2. preflight         : alleen-lezen, met Exim en Roundcube aanwezig;
  3. installatie       : het echte artifact met install-da8-security.sh
                         --apply, terwijl er doorlopend IMAP-logins en
                         SMTP-aflevering plaatsvinden (onderbreking meten,
                         geen mail verloren) en een Roundcube-sessie open
                         staat;
  4. na-installatie    : mailstromen met de gepatchte build, bewaking;
  5. rollback          : rollback-da8-security.sh --apply;
  6. na-rollback       : mailstromen met de referentiebuild;
  7. herinstallatie    : opnieuw installeren na de rollback;
  8. na-herinstallatie : mailstromen.
Daarna is de gepatchte build actief en wordt gecontroleerd dat
configuratie, certificaten, de Exim- en Roundcube-configuratie en een
klantmailbox die niemand aanraakt bit voor bit gelijk zijn gebleven.

Gebruik: platform-python -I -B integration.py <artifact.tar.gz> <uitvoermap>"""
import imaplib
import json
import os
import re
import shutil
import smtplib
import subprocess
import sys
import tarfile
import threading
import time
from email.mime.text import MIMEText

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mailflows as mf  # noqa: E402

ART = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
SHA = open(ART + ".sha256").read().split()[0]
STATE = "/var/lib/da8-security"
WORK = "/opt/da8/work-integratie"
MAILSTACK = "/opt/da8/out-mailstack"
TEST_ACCOUNT = ["--test-account", "da8test@example.test", "--test-password-file", "/root/da8test.pass"]
CAROL = "/home/da-owner/imap/example.test/carol"
PROTECTED = ["/etc/dovecot", "/etc/pam.d/dovecot", "/etc/exim.cert", "/etc/exim.key", "/etc/exim.conf",
             "/etc/exim.pl", "/etc/exim.strings.conf", "/etc/systemd/system/dovecot.service",
             "/etc/systemd/system/exim.service", "/var/www/html/roundcube/config/config.inc.php", CAROL]

os.makedirs(OUT, exist_ok=True)
LOG = open(os.path.join(OUT, "integratie-log.txt"), "w", encoding="utf-8")
STEPS = []
PHASES = []


def log(msg):
    print(msg, flush=True)
    LOG.write(msg + "\n")
    LOG.flush()


def sh(cmd, timeout=1800):
    p = subprocess.run(cmd, shell=isinstance(cmd, str), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=timeout)
    return p.returncode, p.stdout


def save(name, text):
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write(text)


def step(sid, title, ok, detail):
    STEPS.append({"id": sid, "titel": title, "status": "PASS" if ok else "FAIL", "detail": detail})
    log("[%s] %s: %s" % ("PASS" if ok else "FAIL", title, detail))
    return ok


def version():
    rc, out = sh(["/usr/sbin/dovecot", "--version"])
    return out.strip() if rc == 0 else None


# --- artifact uitpakken zoals een beheerder dat zou doen -------------------
with tarfile.open(ART, "r:gz") as tf:
    TOP = tf.getmembers()[0].name.split("/")[0]
if os.path.exists(WORK):
    shutil.rmtree(WORK)
os.makedirs(WORK)
rc, out = sh(["tar", "-xzf", ART, "-C", WORK, TOP + "/deploy", TOP + "/artifact.json"])
assert rc == 0, out
DEPLOY = os.path.join(WORK, TOP, "deploy")
META = json.load(open(os.path.join(WORK, TOP, "artifact.json"), encoding="utf-8"))
NEW_VERSION = META["versie"]
REF_VERSION = META["referentieversies"][0]
sys.path.insert(0, DEPLOY)
from da8 import files as fl  # noqa: E402


def protected_manifest():
    rels = []
    for p in PROTECTED:
        if os.path.isdir(p):
            for dp, dns, fns in os.walk(p):
                for n in fns + dns:
                    rels.append(os.path.relpath(os.path.join(dp, n), "/"))
        elif os.path.lexists(p):
            rels.append(p.lstrip("/"))
    return fl.manifest(sorted(rels))


def flows(label):
    res = mf.run(label, OUT)
    PHASES.append(res)
    return res


# --- belasting tijdens de omschakeling --------------------------------------

class Prober(object):
    """Doorlopend IMAP-logins (alice) en SMTP-aflevering via Exim (aan bob)
    zolang de installatie of rollback loopt."""

    def __init__(self, tag):
        self.tag = tag
        self.stop = threading.Event()
        self.imap = []   # (tijd, ok)
        self.smtp = []   # (tijd, onderwerp of None, fout)
        self.threads = [threading.Thread(target=self._imap), threading.Thread(target=self._smtp)]

    def _imap(self):
        while not self.stop.is_set():
            t = time.time()
            try:
                m = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=mf.CTX)
                m.login("alice@example.test", mf.PW["alice"])
                m.select("INBOX", readonly=True)
                m.logout()
                self.imap.append((t, True))
            except Exception:  # noqa
                self.imap.append((t, False))
            time.sleep(0.25)

    def _smtp(self):
        n = 0
        while not self.stop.is_set():
            n += 1
            subj = "TIJDENS-%s %d" % (self.tag, n)
            t = time.time()
            try:
                msg = MIMEText("bericht %d tijdens de omschakeling\n" % n, "plain", "utf-8")
                msg["Subject"] = subj
                msg["From"] = "bob@example.test"
                msg["To"] = "bob@example.test"
                s = smtplib.SMTP("127.0.0.1", 25, timeout=30)
                s.sendmail("bob@example.test", ["bob@example.test"], msg.as_string())
                s.quit()
                self.smtp.append((t, subj, None))
            except Exception as e:  # noqa
                self.smtp.append((t, None, "%s: %s" % (type(e).__name__, e)))
            time.sleep(1.0)

    def __enter__(self):
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *a):
        time.sleep(3)
        self.stop.set()
        for t in self.threads:
            t.join(60)

    def outage(self):
        """Langste aaneengesloten periode zonder geslaagde IMAP-login;
        oneindig als IMAP aan het eind niet terug was."""
        worst, start, fails = 0.0, None, 0
        for t, ok in self.imap:
            if not ok:
                fails += 1
                if start is None:
                    start = t
            elif start is not None:
                worst = max(worst, t - start)
                start = None
        if start is not None or not self.imap:
            worst = float("inf")
        return worst, fails, len(self.imap)

    def delivered(self):
        """Alle door Exim geaccepteerde berichten moeten bij bob aankomen."""
        accepted = [s for t, s, e in self.smtp if s]
        sh(["/usr/sbin/exim", "-qff"], timeout=300)
        missing = list(accepted)
        end = time.time() + 120
        while missing and time.time() < end:
            try:
                m = mf.imap("bob")
                m.select("INBOX", readonly=True)
                typ, data = m.search(None, "SUBJECT", '"TIJDENS-%s"' % self.tag)
                found = set()
                if data and data[0]:
                    typ, hdrs = m.fetch(b",".join(data[0].split()).decode(), "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
                    for part in hdrs:
                        if isinstance(part, tuple):
                            mm = re.search(r'Subject:\s*(.+)', part[1].decode("utf-8", "replace"))
                            if mm:
                                found.add(mm.group(1).strip())
                m.logout()
                missing = [s for s in accepted if s not in found]
            except Exception:  # noqa
                pass
            if missing:
                time.sleep(3)
                sh(["/usr/sbin/exim", "-qff"], timeout=300)
        refused = [e for t, s, e in self.smtp if e]
        return accepted, missing, refused


def switch(sid, title, cmd, expect_version):
    """Installatie of rollback uitvoeren onder doorlopende belasting."""
    # Lukt de Roundcube-login niet, dan toch installeren/terugdraaien onder
    # belasting; de stap faalt dan alleen op de Roundcube-sessie.
    rc_sess = mf.Roundcube()
    try:
        rc_sess.login("alice")
        rc_err = None
    except Exception as e:  # noqa
        rc_sess, rc_err = None, str(e)[:400]
    tag = "%s-%d" % (sid, int(time.time()))
    t0 = time.time()
    with Prober(tag) as pr:
        rc, out = sh(cmd, timeout=1800)
    dur = time.time() - t0
    save("uitvoer-%s.txt" % sid, out)
    v = version()
    worst, fails, total = pr.outage()
    accepted, missing, refused = pr.delivered()
    m = re.search(r'onderbreking van de mailtoegang: ([0-9.]+) s', out)
    if rc_sess is None:
        sess_ok, text = False, "Roundcube-login vóór de wissel mislukt: %s" % rc_err
    else:
        try:
            text, _ = rc_sess.req({"_task": "mail", "_action": "list", "_mbox": "INBOX", "_remote": "1",
                                   "_page": "1"}, ajax=True)
            sess_ok = "session_error" not in text and ("set_rowcount" in text or "add_message_row" in text)
        except Exception as e:  # noqa
            sess_ok, text = False, str(e)
    detail = {
        "exitcode": rc, "duur_s": round(dur, 1), "versie": v,
        "onderbreking_volgens_script_s": float(m.group(1)) if m else None,
        "imap_langste_onderbreking_s": None if worst == float("inf") else round(worst, 1),
        "imap_pogingen": total, "imap_mislukt": fails,
        "smtp_geaccepteerd": len(accepted), "smtp_geweigerd": len(refused), "smtp_niet_afgeleverd": len(missing),
        "roundcube_sessie_bleef_geldig": sess_ok,
    }
    ok = rc in (0, 1) and v == expect_version and not missing and not refused and sess_ok \
        and worst != float("inf") and accepted
    if not ok:
        detail["laatste_uitvoer"] = out[-2500:]
        if missing:
            detail["niet_afgeleverd"] = missing[:10]
        if refused:
            detail["smtp_fouten"] = refused[:5]
        if not sess_ok:
            detail["roundcube_antwoord"] = text[-600:]
    step(sid, title, ok, detail)
    return ok


def main():
    log("Artifact: %s (sha256 %s)\nNieuwe versie: %s\nReferentie: %s" % (os.path.basename(ART), SHA,
                                                                         NEW_VERSION, REF_VERSION))
    v0 = version()
    step("start", "Referentiebuild actief onder systemd", v0 == REF_VERSION, "dovecot %s" % v0)
    before = protected_manifest()

    flows("referentie")

    # Preflight met Exim en Roundcube aanwezig (alleen-lezen)
    pj = os.path.join(OUT, "preflight.json")
    rc, out = sh([os.path.join(DEPLOY, "preflight-da8.sh"), "--artifact", ART, "--sha256", SHA,
                  "--json", pj, "--report", os.path.join(OUT, "preflight.md")])
    save("uitvoer-preflight.txt", out)
    checks = {}
    try:
        checks = dict((c["id"], c) for c in json.load(open(pj, encoding="utf-8"))["controles"])
    except (IOError, OSError, ValueError, KeyError):
        pass
    ex = checks.get("exim", {})
    rcube = checks.get("roundcube", {})
    fails = [c["id"] for c in checks.values() if c["status"] == "FAIL"]
    step("preflight", "Preflight (alleen-lezen) herkent Exim en Roundcube; geen FAIL",
         rc in (0, 1) and ex.get("status") == "PASS" and not fails
         and any("1.7" in d for d in rcube.get("details", [])),
         {"exitcode": rc, "exim": ex.get("details"), "roundcube": rcube.get("details"), "fail": fails})

    switch("installatie", "Installatie met --apply onder doorlopende IMAP- en SMTP-belasting",
           [os.path.join(DEPLOY, "install-da8-security.sh"), "--artifact", ART, "--sha256", SHA, "--apply",
            "--yes", "--allow-warnings"] + TEST_ACCOUNT, NEW_VERSION)
    flows("na-installatie")

    rc, out = sh([os.path.join(STATE, "deploy", "monitor-da8-security.sh")])
    save("uitvoer-bewaking.txt", out)
    step("bewaking", "Bewaking na installatie: geen kritieke melding", rc in (0, 1),
         {"exitcode": rc, "laatste_regels": out.strip().splitlines()[-6:]})

    switch("rollback", "Rollback met --apply onder doorlopende IMAP- en SMTP-belasting",
           [os.path.join(STATE, "deploy", "rollback-da8-security.sh"), "--apply", "--yes"] + TEST_ACCOUNT,
           REF_VERSION)
    flows("na-rollback")

    switch("herinstallatie", "Opnieuw installeren na een rollback",
           [os.path.join(DEPLOY, "install-da8-security.sh"), "--artifact", ART, "--sha256", SHA, "--apply",
            "--yes", "--allow-warnings"] + TEST_ACCOUNT, NEW_VERSION)
    flows("na-herinstallatie")

    after = protected_manifest()
    d = ["%s: %s" % x for x in fl.diff_manifest(before, after)[:15]]
    step("onaangetast", "Configuratie, certificaten, Exim-/Roundcube-configuratie en klantmailbox ongewijzigd",
         not d, d or "%d paden bit voor bit gelijk (inhoud, rechten, eigenaar, labels, xattrs)" % len(before))

    rc, out = sh("journalctl -u dovecot -u exim --no-pager -o cat | grep -iE 'panic|fatal|segfault|"
                 "killed with signal|core dumped' | grep -v 'da8-test-hook' | tail -20")
    out = mf.redact(out)
    step("logs", "Geen panics, fatale fouten of crashes in de journal van Dovecot en Exim", not out.strip(),
         out.strip().splitlines()[-10:] or "geen")
    write_results()
    return 0 if all(s["status"] == "PASS" for s in STEPS) and all(p["ok"] for p in PHASES) else 1


REAL = [
    "Exim %s uit de officiële, ondertekende bron, gebouwd met de Makefile van DirectAdmin en draaiend met "
    "DirectAdmins exim.conf, exim.pl, system_filter en strings (officieel DirectAdmin-pakket, vastgezet)",
    "Dovecot en Pigeonhole: referentiebuild en het gepatchte installatie-artifact, DirectAdmin 2.4-configuratie "
    "en DirectAdmin-systemd-unit",
    "Authenticatie via passwd-file in DirectAdmin-indeling (/etc/virtual/<domein>/passwd) en PAM",
    "Maildir met zstd-compressie, LMTP-aflevering vanuit Exim, IMAP, POP3, ManageSieve, TLS (test-CA), quota",
    "Roundcube %s (officiële, ondertekende release) met de DirectAdmin-configuratie en de plugins password, "
    "archive, zipdownload en managesieve, op PHP-FPM met MariaDB",
    "Installatie, bewaking, rollback en herinstallatie met de echte scripts en het echte artifact, onder "
    "doorlopende IMAP- en SMTP-belasting",
    "systemd (start, stop, herstart), SELinux-labels (permissive), rsyslog",
]
SIMULATED = [
    "DirectAdmin zelf (panel, licentie, dataskeleton, CustomBuild-runs) draait niet: een DirectAdmin-licentie "
    "is nodig en licentiecontroles worden niet omzeild. Nagebootst: options.conf, versions.txt (echt bestand), "
    "custom_versions.txt, domains, domainowners en de mailaccounts in DirectAdmin-indeling",
    "Domeinen, mailboxen, forwarders en quota zijn door de test aangemaakt in DirectAdmin-indeling, niet via het "
    "panel of de DirectAdmin-API",
    "PHP en Apache komen uit de officiële AlmaLinux 8-repositories en MariaDB uit de officiële repository van "
    "MariaDB (10.6 Community; de werkelijk gebruikte versie staat onder 'afwijkingen'), niet uit CustomBuild. "
    "DA01 gebruikt MariaDB 10.6 Enterprise; Community en Enterprise zijn niet identiek",
    "Geen echte DNS (alleen een lokale DNS-server met de MX van de testdomeinen naar de VM zelf), geen aflevering naar of "
    "ontvangst van externe servers; geen SpamAssassin/rspamd, ClamAV, "
    "DKIM-ondertekening of SPF-controle",
    "Roundcube wordt bediend met HTTP-verzoeken zoals een browser die doet (zonder JavaScript), geen echte "
    "mailclients (Outlook, Apple Mail, Thunderbird, mobiel)",
    "SELinux staat in de VM op permissive (labels actief); DirectAdmin-servers draaien doorgaans zonder SELinux",
]


def write_results():
    afw = []
    try:
        afw = [l[2:].strip() for l in open(os.path.join(MAILSTACK, "afwijkingen.txt"), encoding="utf-8")
               if l.startswith("- ")]
    except (IOError, OSError):
        pass
    versies = {}
    try:
        for l in open(os.path.join(MAILSTACK, "versies.txt"), encoding="utf-8"):
            if ":" in l:
                k, v = l.split(":", 1)
                versies[k.strip()] = v.strip()
    except (IOError, OSError):
        pass
    exim_v = next((p["exim"] for p in PHASES if p.get("exim")), "?")
    real = [REAL[0] % exim_v] + REAL[1:4] + [REAL[4] % META.get("getest_met", {}).get("roundcube", "?")] + REAL[5:]
    ok = all(s["status"] == "PASS" for s in STEPS) and bool(PHASES) and all(p["ok"] for p in PHASES)
    res = {"ok": ok, "artifact": os.path.basename(ART), "sha256": SHA, "nieuwe_versie": NEW_VERSION,
           "referentieversie": REF_VERSION, "stappen": STEPS, "fases": PHASES, "versies": versies,
           "echt_getest": real, "nagebootst_of_niet_getest": SIMULATED, "afwijkingen_testomgeving": afw}
    with open(os.path.join(OUT, "resultaat.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)

    L = ["# Integratietest met Exim, Roundcube, PHP en MariaDB (test-VM)", "",
         "Resultaat: **%s**" % ("GESLAAGD" if ok else "MISLUKT"), "",
         "Artifact `%s` (sha256 `%s`), nieuwe versie `%s`, referentie `%s`." % (
             os.path.basename(ART), SHA, NEW_VERSION, REF_VERSION), "",
         "## Mailstromen per fase", ""]
    ids = []
    for p in PHASES:
        for r in p["stromen"]:
            if r["id"] not in ids:
                ids.append(r["id"])
    titles = dict((r["id"], r["titel"]) for p in PHASES for r in p["stromen"])
    L.append("| Mailstroom | " + " | ".join("%s<br>`%s`" % (p["label"], p["dovecot"]) for p in PHASES) + " |")
    L.append("|---|" + "---|" * len(PHASES))
    for i in ids:
        row = []
        for p in PHASES:
            st = next((r["status"] for r in p["stromen"] if r["id"] == i), "-")
            row.append("✅" if st == "PASS" else ("❌" if st == "FAIL" else st))
        L.append("| %s | %s |" % (titles[i], " | ".join(row)))
    L += ["", "## Stappen", "", "| Stap | Status | Details |", "|---|---|---|"]
    for s in STEPS:
        det = s["detail"]
        if isinstance(det, dict):
            det = ", ".join("%s=%s" % (k, v) for k, v in det.items() if k not in ("laatste_uitvoer",))
        elif isinstance(det, list):
            det = "; ".join(str(x) for x in det)
        det = str(det).replace("|", "\\|").replace("\n", " ")[:600]
        L.append("| %s | %s | %s |" % (s["titel"], "✅" if s["status"] == "PASS" else "❌", det))
    fails = [(p["label"], r) for p in PHASES for r in p["stromen"] if r["status"] != "PASS"]
    if fails:
        L += ["", "## Mislukte mailstromen", ""]
        for lab, r in fails:
            L += ["### %s: %s" % (lab, r["titel"]), "", "```", r["detail"][:2500], "```", ""]
    L += ["", "## Geteste versies", ""] + ["- %s: %s" % kv for kv in sorted(versies.items())]
    L += ["", "## Werkelijk getest (echte software)", ""] + ["- " + x for x in real]
    L += ["", "## Nagebootst of niet getest", ""] + ["- " + x for x in SIMULATED]
    L += ["", "## Afwijkingen van een DirectAdmin-server in deze test-VM", ""] + (["- " + x for x in afw] or ["- geen"])
    with open(os.path.join(OUT, "resultaat.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")


if __name__ == "__main__":
    try:
        rc = main()
    except Exception as e:  # noqa
        step("onverwacht", "Onverwachte fout in de integratietest", False, "%s: %s" % (type(e).__name__, e))
        write_results()
        rc = 1
    sys.exit(rc)
