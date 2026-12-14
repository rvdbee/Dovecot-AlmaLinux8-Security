# -*- coding: utf-8 -*-
"""Scenario's voor preflight, installatie, rollback en bewaking, uitgevoerd
als root in de tijdelijke test-VM (tests/vm/provision.sh heeft daar een
DirectAdmin-achtige server met de referentiebuild ingericht).

Gebruik: platform-python -I -B scenarios.py <artifact.tar.gz> <uitvoermap> [fase [geval]]

Fasen:
  hoofd (standaard)     alle scenario's waarbij de VM blijft draaien;
  stroom-voor <geval>   bereidt één stroomuitval voor en schakelt de VM dan
                        zonder sync uit (sysrq 'b'); keert dus niet terug;
  stroom-na <geval>     controleert de toestand na die herstart en herstelt;
  afronden              eindoordeel over alle fasen samen.

Elk scenario controleert de exitcode van het script en de toestand daarna:
Dovecot-bestanden (inhoud, rechten, eigenaar, SELinux-labels, xattrs),
configuratie, certificaten en maildata, de draaiende versie en, waar dat
hoort, of Dovecot niet is herstart. Resultaten: resultaat.json en
resultaat.md in de uitvoermap.

De deploy-scripts bevatten geen testhaken. Fouten worden van buitenaf
opgewekt: met strace (een fout, een vertraging of SIGKILL bij één
systeemaanroep op één pad), met een tijdelijke systemd-drop-in
(ExecStartPre), met signalen, met een pseudo-terminal die wegvalt, met
processen die op het juiste moment worden gestart en met sysrq."""
import glob
import hashlib
import io
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

ART = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
MODE = sys.argv[3] if len(sys.argv) > 3 else "hoofd"
CASE = sys.argv[4] if len(sys.argv) > 4 else ""
REPO = "/opt/da8/repo"
WORK = "/opt/da8/work"
STATE = "/var/lib/da8-security"
SHA = open(ART + ".sha256").read().split()[0]
TEST_ACCOUNT = ["--test-account", "da8test@example.test", "--test-password-file", "/root/da8test.pass"]
CARS = "/home/da-owner/imap/example.test/carol"
PROTECTED = ["/etc/dovecot", "/etc/virtual", "/etc/pam.d/dovecot", "/etc/exim.cert", "/etc/exim.key",
             "/etc/systemd/system/dovecot.service", CARS]

os.makedirs(OUT, exist_ok=True)
os.makedirs(WORK, exist_ok=True)
RESULTS = []
LOG = open(os.path.join(OUT, "scenario-log.txt"), "w" if MODE == "hoofd" else "a", encoding="utf-8")


def log(msg):
    print(msg, flush=True)
    LOG.write(msg + "\n")
    LOG.flush()


def sh(cmd, env=None, timeout=900, check=False):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, shell=isinstance(cmd, str), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=e, timeout=timeout)
    out = p.stdout.decode("utf-8", "replace")
    if check and p.returncode != 0:
        raise AssertionError("mislukt (%d): %s\n%s" % (p.returncode, cmd, out[-3000:]))
    return p.returncode, out


# --- artifact uitpakken zoals een beheerder dat zou doen -------------------
TOP = None
with tarfile.open(ART, "r:gz") as tf:
    TOP = tf.getmembers()[0].name.split("/")[0]
ADMIN = os.path.join(WORK, "admin")
if os.path.exists(ADMIN):
    shutil.rmtree(ADMIN)
os.makedirs(ADMIN)
sh(["tar", "-xzf", ART, "-C", ADMIN, TOP + "/deploy", TOP + "/artifact.json"], check=True)
DEPLOY = os.path.join(ADMIN, TOP, "deploy")
META = json.load(open(os.path.join(ADMIN, TOP, "artifact.json"), encoding="utf-8"))
NEW_VERSION = META["versie"]
REF_VERSION = META["referentieversies"][0]
LIBDIR = "/" + META.get("libdir", "usr/lib64/dovecot")
sys.path.insert(0, DEPLOY)
from da8 import files as fl  # noqa: E402
from da8 import install as dinst  # noqa: E402


def sha256_of(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def script(name, *args, env=None, timeout=1800):
    rc, out = sh([os.path.join(DEPLOY, name)] + list(args), env=env, timeout=timeout)
    return rc, out


def installed_script(name, *args, env=None):
    return sh([os.path.join(STATE, "deploy", name)] + list(args), env=env, timeout=1800)


def version():
    """Versie van het masterprogramma, of None als het ontbreekt of niet
    start (na een afgebroken omschakeling staat het bewust niet op schijf)."""
    try:
        rc, out = sh(["/usr/sbin/dovecot", "--version"])
    except OSError:
        return None
    return out.strip() if rc == 0 else None


def master_pid():
    try:
        return int(open("/var/run/dovecot/master.pid").read().strip())
    except (IOError, OSError, ValueError):
        return None


def active():
    return sh(["systemctl", "is-active", "dovecot"])[1].strip() == "active"


def dovecot_manifest():
    return fl.manifest(sorted(dinst.live_tree_files()))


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


def diff(a, b, limit=12):
    return ["%s: %s" % x for x in fl.diff_manifest(a, b)[:limit]]


def durable_write(path, text):
    """Schrijft een bestand zo dat het een stroomuitval overleeft."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, path)
    fd = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def state():
    try:
        return json.load(open(os.path.join(STATE, "state.json"), encoding="utf-8"))
    except (IOError, OSError, ValueError):
        return {}


def install_cmd(*extra):
    return [os.path.join(DEPLOY, "install-da8-security.sh"), "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
            "--allow-warnings"] + list(extra)


def rollback_cmd(*extra):
    return [os.path.join(STATE, "deploy", "rollback-da8-security.sh"), "--apply", "--yes"] + list(extra)


# ---------------------------------------------------------------------------
# Fouten van buitenaf. De deploy-scripts bevatten geen testhaken; alles
# hieronder grijpt in vanuit een ander proces of via systemd.

MASTER = "/usr/sbin/dovecot"
TRIGGER_OUT = os.path.join(WORK, "uitvoer-trigger.txt")
UNLINK, RENAME, FSYNC = "unlink,unlinkat", "rename,renameat,renameat2", "fsync,fdatasync"
# x86_64-nummers van dezelfde systeemaanroepen, zoals /proc/<pid>/syscall ze toont.
SYSCALL_NR = {"unlink": (87, 263), "rename": (82, 264, 316), "fsync": (74, 75)}


def strace_opts(path, calls, what):
    return ["-o", "/dev/null", "-P", path, "-e", "trace=%s,%s,%s" % (UNLINK, RENAME, FSYNC),
            "-e", "inject=%s:%s:when=1" % (calls, what)]


def strace(path, calls, what, cmd):
    """Laat strace ingrijpen bij de eerste systeemaanroep uit <calls> op
    <path>. what: 'signal=SIGKILL' (hard beëindigen), 'error=EIO' (de aanroep
    mislukt) of 'delay_enter=<microseconden>' (de aanroep wordt opgehouden).
    Alleen het script zelf wordt gevolgd, niet de opdrachten die het start.

    Let op: strace vergelijkt <path> bij rename() alleen met het EERSTE
    argument (het bronpad), niet met het doel. Voor het plaatsen van een
    nieuw bestand (tijdelijke naam -> doel) is dus de tijdelijke naam nodig,
    en die bevat het installatie-id: zie run_trigger(attach=...)."""
    return ["strace"] + strace_opts(path, calls, what) + list(cmd)


def tracer_pid(pid):
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("TracerPid:"):
                    return int(line.split()[1])
    except (IOError, OSError, ValueError, IndexError):
        pass
    return 0


ATTACH = {}  # hoe het koppelen van strace bij de laatste run_trigger(attach=...) is verlopen


def _attach(p, spec, id0):
    """Koppelt strace aan het lopende script zodra dat zijn installatie-id
    heeft vastgelegd (status 'voorbereiden', ruim vóór de omschakeling: de
    back-up moet dan nog gemaakt worden). Pas dan is de tijdelijke naam
    bekend waaronder het nieuwe bestand naast zijn doel wordt klaargezet.
    Geeft het strace-proces, of None zolang het id er nog niet is."""
    dst, calls, what = spec
    iid = state().get("install_id")
    if not iid or iid == id0:
        return None
    tmp = fl.tmp_name(dst, iid)
    t = subprocess.Popen(["strace", "-p", str(p.pid)] + strace_opts(tmp, calls, what), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t_end = time.time() + 20
    while time.time() < t_end and p.poll() is None and t.poll() is None and tracer_pid(p.pid) != t.pid:
        time.sleep(0.005)
    ATTACH.update({"gekoppeld": tracer_pid(p.pid) == t.pid, "pad": tmp, "status": state().get("status"),
                   "master": os.path.lexists(MASTER)})
    return t


_TRACEE = {}


def tracee(p):
    """Pid van het script dat onder strace draait: het enige kind van strace,
    of het proces zelf als strace er later aan is gekoppeld."""
    if os.path.basename(p.args[0]) != "strace":
        return p.pid
    if p.pid in _TRACEE:
        return _TRACEE[p.pid]
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % name) as f:
                ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (IOError, OSError, ValueError, IndexError):
            continue
        if ppid == p.pid:
            _TRACEE[p.pid] = int(name)
            return _TRACEE[p.pid]
    return None


def held_in(p, kind):
    """Waar als het script onder strace nu wordt opgehouden in een
    systeemaanroep van deze soort (strace delay_enter)."""
    pid = tracee(p)
    if not pid:
        return False
    try:
        nr = open("/proc/%d/syscall" % pid).read().split()[0]
    except (IOError, OSError, IndexError):
        return False
    return nr.isdigit() and int(nr) in SYSCALL_NR[kind]


def master_gone(p=None):
    """De omschakeling of het terugzetten is bezig: het masterprogramma is
    weggehaald."""
    return not os.path.lexists(MASTER)


def new_backup(marker="SHA256SUMS"):
    """Voorwaarde: de installatie die nu start heeft in haar eigen (nieuwe)
    back-upmap het bestand <marker> aangemaakt."""
    before = set(glob.glob(os.path.join(STATE, "backup-*")))

    def cond(p=None):
        return any(os.path.exists(os.path.join(d, marker))
                   for d in set(glob.glob(os.path.join(STATE, "backup-*"))) - before)
    return cond


def output_has(text):
    """Voorwaarde: het script heeft deze tekst al getoond."""
    needle = text.encode("utf-8")

    def cond(p=None):
        with open(TRIGGER_OUT, "rb") as f:
            return needle in f.read()
    return cond


def run_trigger(cmd, condition=None, action=None, env=None, timeout=1500, after=0.0, attach=None):
    """Start cmd en voert action(proces) één keer uit zodra condition(proces)
    waar is (elke 2 ms gecontroleerd), eventueel na <after> seconden. Geeft
    (exitcode, uitvoer, moment van de actie of None).

    attach=(doelpad, systeemaanroepen, ingreep): strace wordt aan het lopende
    script gekoppeld en grijpt in bij de eerste van die systeemaanroepen op
    de tijdelijke naam van <doelpad> (zie _attach). ATTACH meldt daarna of het
    koppelen op tijd is gelukt."""
    e = dict(os.environ)
    e.update(env or {})
    fired, tracer = None, None
    ATTACH.clear()
    id0 = state().get("install_id")
    with open(TRIGGER_OUT, "wb") as fo:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=fo, stderr=subprocess.STDOUT, env=e)
        t_end = time.time() + timeout
        while p.poll() is None and time.time() < t_end:
            if attach is not None and tracer is None:
                tracer = _attach(p, attach, id0)
                if tracer is None:
                    time.sleep(0.01)
                    continue
            if fired is not None or condition is None:
                time.sleep(0.1)
                continue
            try:
                hit = condition(p)
            except Exception:  # noqa
                hit = False
            if not hit:
                time.sleep(0.002)
                continue
            if after:
                time.sleep(after)
            action(p)
            fired = time.time()
        if p.poll() is None:
            p.kill()
        rc = p.wait()
        if tracer is not None:
            try:
                tracer.wait(timeout=30)
            except subprocess.TimeoutExpired:
                tracer.kill()
                tracer.wait()
    with open(TRIGGER_OUT, encoding="utf-8", errors="replace") as f:
        return rc, f.read(), fired


def attached(sc):
    """Controle van de test zelf: strace was op tijd gekoppeld (vóór de
    omschakeling), anders zegt het scenario niets."""
    return sc.check(bool(ATTACH.get("gekoppeld")) and ATTACH.get("status") == "voorbereiden" and ATTACH.get("master"),
                    "strace op tijd gekoppeld, vóór de omschakeling (controle van de test zelf; status '%s')"
                    % ATTACH.get("status"))


def run_in_pty(cmd, condition, timeout=900):
    """Draait cmd met een pseudo-terminal als stuurterminal, zoals in een
    SSH-sessie, en sluit die terminal zodra condition() waar is. De kernel
    stuurt dan SIGHUP en elke schrijfactie naar de terminal mislukt (EIO):
    precies wat er gebeurt als een SSH-verbinding wegvalt. Geeft (exitcode,
    wat de terminal nog heeft ontvangen, moment van sluiten of None)."""
    import pty
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execv(cmd[0], cmd)
        finally:
            os._exit(127)
    seen, closed, status = b"", None, None
    t_end = time.time() + timeout
    while time.time() < t_end:
        if closed is None:
            r, _, _ = select.select([fd], [], [], 0.002)
            if r:
                try:
                    seen += os.read(fd, 65536)
                except OSError:
                    pass
            if condition():
                os.close(fd)
                closed = time.time()
        else:
            time.sleep(0.1)
        wpid, st = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            status = st
            break
    if status is None:
        os.kill(pid, signal.SIGKILL)
        status = os.waitpid(pid, 0)[1]
    if closed is None:
        os.close(fd)
    rc = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status)
    return rc, seen.decode("utf-8", "replace"), closed


DROPIN_DIR = "/etc/systemd/system/dovecot.service.d"
DROPIN = os.path.join(DROPIN_DIR, "zz-vmtest.conf")
PRESTART = os.path.join(WORK, "prestart.sh")


class StartHook(object):
    """Een fout bij het starten van de service, van buitenaf: een tijdelijke
    systemd-drop-in met een ExecStartPre-opdracht (shell)."""

    def __init__(self, body):
        self.body = body
        self.made_dir = False

    def __enter__(self):
        self.made_dir = not os.path.isdir(DROPIN_DIR)
        os.makedirs(DROPIN_DIR, exist_ok=True)
        with open(PRESTART, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n" + self.body + "\n")
        os.chmod(PRESTART, 0o755)
        with open(DROPIN, "w", encoding="utf-8") as f:
            f.write("[Service]\nExecStartPre=/bin/sh %s\n" % PRESTART)
        sh(["systemctl", "daemon-reload"], check=True)
        return self

    def __exit__(self, *a):
        os.unlink(DROPIN)
        if self.made_dir:
            os.rmdir(DROPIN_DIR)
        sh(["systemctl", "daemon-reload"])
        os.unlink(PRESTART)
        return False


NEW_BUILD_ON_DISK = "/usr/sbin/dovecot --version 2>/dev/null | grep -q da8-security"


def blocking_doveadm():
    """Een losse doveadm-opdracht buiten de service die blijft draaien, zoals
    een beheerder of cron die kan starten: 'doveadm pw' leest een wachtwoord
    van stdin en wacht hier op een pijp die open blijft. Met -c leest doveadm
    de configuratie zelf (via doveconf) in plaats van via de draaiende
    service; de opdracht wijzigt niets. Beëindigen met stop_doveadm()."""
    p = subprocess.Popen(["/usr/bin/doveadm", "-c", "/etc/dovecot/dovecot.conf", "pw", "-s", "SHA512-CRYPT"],
                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    time.sleep(0.5)
    return p


def stop_doveadm(p):
    try:
        p.kill()
    except OSError:
        pass
    p.wait()
    try:
        p.stdin.close()
    except (OSError, ValueError):
        pass


def mail_check():
    """Snelle controle van de maildienst: LMTP-aflevering, IMAP-login met
    het bericht, POP3-login."""
    import imaplib
    import poplib
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    mid = "<da8-%d@example.test>" % int(time.time() * 1000)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect("/var/run/dovecot/lmtp")
    f = s.makefile("rwb")

    def cmd(c):
        if c:
            f.write(c.encode() + b"\r\n")
            f.flush()
        while True:
            line = f.readline().decode()
            if line[3:4] != "-":
                return line
    cmd(None)
    cmd("LHLO vmtest")
    cmd("MAIL FROM:<test@example.test>")
    r = cmd("RCPT TO:<alice@example.test>")
    assert r.startswith("250"), "LMTP RCPT: " + r
    cmd("DATA")
    f.write(("Message-ID: %s\r\nSubject: vm-mailcheck\r\n\r\ntest\r\n.\r\n" % mid).encode())
    f.flush()
    r = f.readline().decode()
    assert r.startswith("250"), "LMTP DATA: " + r
    cmd("QUIT")
    m = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=ctx)
    m.login("alice@example.test", "VirtTest-Only-alice")
    m.select("INBOX")
    typ, data = m.search(None, "HEADER", "Message-ID", mid)
    assert data and data[0], "bericht niet gevonden via IMAP"
    m.logout()
    p = poplib.POP3_SSL("127.0.0.1", 995, context=ctx)
    p.user("bob@example.test")
    p.pass_("VirtTest-Only-bob")
    p.stat()
    p.quit()
    return "LMTP-aflevering, IMAP-zoeken en POP3-login OK"


LOGFILES = ("/var/log/dovecot.log", "/var/log/dovecot-lmtp-errors.log", "/var/log/dovecot-sieve-errors.log")
LOG_OFFSETS = {}  # logposities aan het begin van het lopende scenario


def log_offsets():
    res = {}
    for lf in LOGFILES:
        try:
            res[lf] = os.path.getsize(lf)
        except OSError:
            res[lf] = 0
    return res


def functional(label, expect_new):
    out = os.path.join(OUT, "functioneel-" + label)
    env = {"EXPECT_REVISION": META["revisie"]} if expect_new else {}
    # Eerdere scenario's veroorzaken bewust Fatal-meldingen (opgewekte
    # fouten); de logcontrole kijkt daarom alleen naar wat sinds het begin
    # van dit scenario is gelogd (installatie of rollback inbegrepen).
    if LOG_OFFSETS:
        env["DA8_LOG_OFFSETS"] = json.dumps(LOG_OFFSETS)
    rc, txt = sh(["/usr/libexec/platform-python", "-I", os.path.join(REPO, "tests/functional/dovecot_tests.py"), out],
                 env=env, timeout=1800)
    try:
        res = json.load(open(os.path.join(out, "functional-results.json"), encoding="utf-8"))
    except (IOError, OSError, ValueError):
        res = []
    passed = sorted(r["test"] for r in res if r["status"] == "PASS")
    failed = sorted(r["test"] for r in res if r["status"] != "PASS")
    log("functioneel %s: %d geslaagd, %d mislukt %s" % (label, len(passed), len(failed), failed))
    return passed, failed, txt


class Scenario(object):
    def __init__(self, sid, title, kind="echt"):
        self.sid, self.title, self.kind = sid, title, kind
        self.checks = []

    def check(self, ok, what):
        self.checks.append((bool(ok), what))
        log("    [%s] %s" % ("ok" if ok else "FOUT", what))
        return ok

    def done(self, t0, output=""):
        ok = all(c[0] for c in self.checks) and bool(self.checks)
        RESULTS.append({"id": self.sid, "titel": self.title, "soort": self.kind, "status": "PASS" if ok else "FAIL",
                        "controles": [{"ok": c[0], "wat": c[1]} for c in self.checks],
                        "duur_s": round(time.time() - t0, 1)})
        if output:
            with open(os.path.join(OUT, "uitvoer-%s.txt" % self.sid), "w", encoding="utf-8") as f:
                f.write(output)
            if not ok:
                # Laatste regels in het joblog: de artifacts zijn niet overal te downloaden.
                # Alleen synthetische VM-gegevens; de scripts anonimiseren hun uitvoer zelf.
                tail = output.strip().splitlines()[-45:]
                log("    --- laatste %d regels uitvoer ---" % len(tail))
                for l in tail:
                    log("    | " + l[:300])
        log("==> %s: %s (%.0f s)" % (self.sid, "PASS" if ok else "FAIL", time.time() - t0))


IN_PROGRESS = ("voorbereiden", "omschakelen", "terugzetten", "rollback-mislukt")


def at_reference():
    return version() == REF_VERSION and active() and state().get("status") not in IN_PROGRESS + ("geïnstalleerd",)


def ensure_start(sc, start):
    """Elk scenario begint in een bekende toestand, zodat één mislukt
    scenario de volgende niet meesleept. 'referentie': de referentiebuild
    draait en er is geen installatie bezig of afgerond; zo niet, dan wordt
    eerst teruggezet met het op de server bewaarde rollback-script (dat telt
    niet als fout van dit scenario, wel als melding). 'geïnstalleerd': de
    nieuwe build is geïnstalleerd door het scenario ervoor."""
    if start == "referentie":
        if at_reference():
            return True
        log("    LET OP: de VM staat niet in de uitgangstoestand (versie %s, status '%s'); eerst terugzetten"
            % (version(), state().get("status")))
        path = os.path.join(STATE, "deploy", "rollback-da8-security.sh")
        if os.path.isfile(path):
            rc, out = sh([path, "--apply", "--yes"], timeout=1800)
            log("    rollback-script: rc %d" % rc)
        return sc.check(at_reference(), "uitgangstoestand hersteld vóór dit scenario (versie %s, status '%s')"
                        % (version(), state().get("status")))
    if start == "geïnstalleerd":
        return sc.check(version() == NEW_VERSION and state().get("status") == "geïnstalleerd",
                        "uitgangstoestand: de nieuwe build is geïnstalleerd door het vorige scenario (versie %s, "
                        "status '%s')" % (version(), state().get("status")))
    return True


def run_scenario(sid, title, fn, kind="echt", start="referentie"):
    if MODE != "hoofd":
        return
    log("")
    log("=== %s: %s" % (sid, title))
    sc = Scenario(sid, title, kind)
    t0 = time.time()
    output = ""
    try:
        if not ensure_start(sc, start):
            sc.done(t0, "")
            return
    except Exception as e:  # noqa
        sc.check(False, "uitgangstoestand niet te bepalen: %s: %s" % (type(e).__name__, e))
        sc.done(t0, "")
        return
    LOG_OFFSETS.clear()
    LOG_OFFSETS.update(log_offsets())
    try:
        output = fn(sc) or ""
    except Exception as e:  # noqa
        import traceback
        sc.check(False, "uitzondering: %s: %s" % (type(e).__name__, e))
        output = traceback.format_exc()
        log(output)
    sc.done(t0, output)


# ---------------------------------------------------------------------------
# Toestand van de uitgangssituatie

BASIS = os.path.join(WORK, "basis.json")
if MODE == "hoofd":
    log("Artifact %s (sha256 %s), nieuw %s, referentie %s" % (os.path.basename(ART), SHA, NEW_VERSION, REF_VERSION))
    assert version() == REF_VERSION, "VM draait niet de referentiebuild: %s" % version()
    S0 = dovecot_manifest()
    P0 = protected_manifest()
    CAROL0 = fl.manifest(sorted(os.path.relpath(os.path.join(dp, n), "/") for dp, dns, fns in os.walk(CARS)
                                for n in fns + dns))
    BASE_PASS, BASE_FAIL, _ = functional("referentie", False)
    log("uitgangssituatie: %d Dovecot-bestanden, %d beschermde paden" % (len(S0), len(P0)))
    # Voor de fasen na een stroomuitval: de uitgangssituatie duurzaam bewaren.
    durable_write(BASIS, json.dumps({"S0": S0, "P0": P0, "CAROL0": CAROL0, "BASE_PASS": BASE_PASS,
                                     "BASE_FAIL": BASE_FAIL}))
else:
    _b = json.load(open(BASIS, encoding="utf-8"))
    S0, P0, CAROL0, BASE_PASS, BASE_FAIL = _b["S0"], _b["P0"], _b["CAROL0"], _b["BASE_PASS"], _b["BASE_FAIL"]
    log("")
    log("--- fase %s %s ---" % (MODE, CASE))

# Het artifact zoals de installatie het ziet: welke bestanden verschillen
# tussen de referentiebuild en de nieuwe build, en welke daarvan geen
# programma zijn (bibliotheken en modules).
from da8.artifact import Artifact  # noqa: E402
ARTO = Artifact(ART)
ARTO.verify_digest(SHA)
ARTO.scan()
ARTO.inspect()
CHANGED = [r for r in ARTO.files if r in ARTO.manifest and S0.get(r, {}).get("type") == "f"
           and S0[r].get("sha256") != ARTO.manifest[r]]
CHANGED_LIBS = [r for r in CHANGED if not fl.is_program(r)]
# Ongeveer halverwege de bibliotheken: op dat punt zijn sommige al nieuw en
# andere nog oud.
MIDDLE = "/" + CHANGED_LIBS[len(CHANGED_LIBS) // 2]
if MODE == "hoofd":
    log("%d bestanden verschillen tussen de builds (%d bibliotheken en modules); ingrijppunt halverwege: %s" % (
        len(CHANGED), len(CHANGED_LIBS), MIDDLE))


def build_counts():
    """(nieuw, oud) onder de bestanden die tussen de builds verschillen."""
    live = fl.manifest(CHANGED)
    # Een ontbrekend bestand (weggehaald programma) staat als None in het manifest.
    new = sum(1 for r in CHANGED if (live.get(r) or {}).get("sha256") == ARTO.manifest[r])
    old = sum(1 for r in CHANGED if (live.get(r) or {}).get("sha256") == S0[r].get("sha256"))
    return new, old


def exec_failures(since):
    """Aantal mislukte starts doordat het masterprogramma ontbrak."""
    rc, j = sh(["journalctl", "-u", "dovecot", "--since", "@%d" % int(since), "--no-pager", "-o", "cat"])
    return len(re.findall(r"203/EXEC|Failed at step EXEC|Failed to execute command", j))


def never_mixed(sc):
    """De kern van het ontwerp. Staat het masterprogramma op schijf, dan is
    de set compleet: geheel de oude of geheel de nieuwe build. Ontbreekt het,
    dan kan niets of niemand Dovecot starten. Geeft (nieuw, oud)."""
    new, old = build_counts()
    if os.path.lexists(MASTER):
        sc.check(new == len(CHANGED) or old == len(CHANGED),
                 "masterprogramma aanwezig en de set is compleet (%d nieuw, %d oud van %d)" % (new, old, len(CHANGED)))
    else:
        # De unit van DirectAdmin is Type=simple: 'systemctl start' meldt dan
        # al succes zodra systemd het proces heeft afgesplitst, ook als het
        # programma niet bestaat (systemd 239 kent Type=exec nog niet). Wat
        # telt is dus niet de exitcode van systemctl, maar dat de start
        # aantoonbaar strandt op het ontbrekende programma en er niets draait.
        t = time.time() - 1
        rc, out = sh(["systemctl", "start", "dovecot"], timeout=180)
        failed, procs = 0, []
        for _ in range(40):
            failed = exec_failures(t)
            procs = [x for x in dinst.inv.dovecot_processes() if not dinst.inv.is_command(x[1])]
            if failed and not procs and not active():
                break
            time.sleep(0.5)
        sc.check(failed > 0 and not procs and not active(),
                 "masterprogramma ontbreekt: een start via systemd strandt (203/EXEC in de journal: %d keer, "
                 "exitcode systemctl %d) en er draait niets (op schijf: %d nieuw, %d oud van %d)%s"
                 % (failed, rc, new, old, len(CHANGED), "; processen: %s" % procs[:5] if procs else ""))
        sh(["systemctl", "reset-failed", "dovecot"])
    return new, old


def unchanged(sc, pid=None, what="Dovecot-bestanden ongewijzigd"):
    sc.check(not diff(S0, dovecot_manifest()), what + " " + "; ".join(diff(S0, dovecot_manifest())))
    sc.check(not diff(P0, protected_manifest()), "configuratie, certificaten en maildata ongewijzigd " +
             "; ".join(diff(P0, protected_manifest())))
    if pid is not None:
        sc.check(master_pid() == pid and active(), "Dovecot niet herstart (masterproces %s)" % pid)
    sc.check(version() == REF_VERSION, "draait de referentiebuild")


def restored(sc, label, base=None):
    """base: manifest van vlak vóór de installatie die wordt teruggezet;
    standaard de uitgangssituatie van de VM."""
    sc.check(active(), "Dovecot actief na %s" % label)
    sc.check(version() == REF_VERSION, "versie terug naar %s" % REF_VERSION)
    d = diff(S0 if base is None else base, dovecot_manifest())
    sc.check(not d, "alle Dovecot-bestanden identiek aan vóór de installatie (inhoud, rechten, eigenaar, "
                    "labels) " + "; ".join(d))
    d = diff(P0, protected_manifest())
    sc.check(not d, "configuratie, certificaten en maildata ongewijzigd " + "; ".join(d))
    try:
        sc.check(True, mail_check())
    except Exception as e:  # noqa
        sc.check(False, "maildienst na %s: %s" % (label, e))


# ---------------------------------------------------------------------------
# 1. Preflight: alleen lezen en geanonimiseerd

NOISE = re.compile(r'^/(var/log|var/lib/(sss|systemd|rsyslog|dnf|chrony|NetworkManager|cloud)|var/cache|var/tmp/systemd-|'
                   r'home/ci|opt/da8|tmp/systemd-|var/spool/(anacron|cron)|var/lib/selinux)')


def changed_files_since(marker):
    rc, out = sh("find / -xdev \\( -newer %s -o -cnewer %s \\) -print 2>/dev/null" % (marker, marker))
    return [l for l in out.splitlines() if l and l != marker and not NOISE.match(l)]


def sc_preflight(sc):
    marker = os.path.join(WORK, "marker")
    open(marker, "w").close()
    time.sleep(1.1)
    pid = master_pid()
    rep, js = os.path.join(WORK, "preflight.txt"), os.path.join(WORK, "preflight.json")
    rc, out = script("preflight-da8.sh", "--artifact", ART, "--sha256", SHA, "--report", rep, "--json", js)
    # Dovecot 2.4 (doveconf, config-dump-full.c) zet de binaire configuratie
    # in een anoniem bestand: aangemaakt in /tmp en meteen verwijderd. Dan
    # verandert alleen de tijdstempel van /tmp zelf; een achtergebleven
    # bestand in /tmp zou hieronder wel als wijziging verschijnen.
    ch = [c for c in changed_files_since(marker) if not c.startswith(WORK) and c != "/tmp"]
    sc.check(not ch, "geen bestanden gewijzigd buiten het gevraagde rapport (alleen de tijdstempel van /tmp mag "
                     "veranderen door het anonieme configuratiebestand van doveconf): %s" % ch[:10])
    sc.check(master_pid() == pid, "Dovecot niet herstart")
    sc.check(rc in (0, 1), "exitcode %d (0 of 1 verwacht; geen blokkerende fout op deze server)" % rc)
    text = out + open(rep, encoding="utf-8").read() + open(js, encoding="utf-8").read()
    ips = re.findall(r'inet6? ([0-9a-f.:]+)/', sh(["ip", "-o", "addr"])[1])
    secrets = [socket.gethostname(), "klant-a.test", "da-owner", "VirtTest-Only"] + \
              [i for i in ips if not i.startswith("127.") and i != "::1"]
    leaked = [s for s in secrets if s and s.lower() in text.lower()]
    sc.check(not leaked, "geanonimiseerd (hostnaam, domeinen, gebruikers, IP-adressen): lek %s" % leaked)
    d = json.load(open(js, encoding="utf-8"))
    ids = set(c["id"] for c in d["controles"]) if "controles" in d else set()
    need = {"os", "bibliotheken", "directadmin", "custombuild-opties", "custombuild-versies", "bronarchieven",
            "automatische-updates",
            "custombuild-actief", "dovecot-versie", "build-opties", "configuratie", "pigeonhole", "libdir", "plugins",
            "plugins-per-gebruiker", "modules", "processen", "fts", "auth-drivers", "runtime", "exim", "roundcube",
            "systemd", "selinux", "poorten", "schijfruimte", "beveiliging", "installatiestatus"}
    sc.check(need <= ids, "alle inventarisatiepunten aanwezig; ontbreekt: %s" % sorted(need - ids))
    st = dict((c["id"], c["status"]) for c in d.get("controles", []))
    sc.check(st.get("custombuild-versies") == "WARNING", "waarschuwt voor vastgezette dovecot 2.4.1 in custom_versions.txt")
    # Deze VM heeft geen bronarchieven in de cache van CustomBuild: herstel
    # via CustomBuild (docs/rollback.md, stap 3) kan hier dus niet.
    sc.check(st.get("bronarchieven") == "WARNING" and text.count("ONTBREEKT in de cache van CustomBuild") >= 2,
             "waarschuwt dat beide bronarchieven voor herstel via CustomBuild ontbreken (%s)" % st.get("bronarchieven"))
    sc.check(st.get("plugins") == "PASS" and st.get("fts") == "PASS", "plugins aanwezig, FTS niet in gebruik")
    # decode2text.sh hoort bij de referentiebuild en zit niet meer in de
    # gepatchte build (CVE-2025-59031): geen gecompileerde code, dus INFO.
    old_script = os.path.exists("/usr/libexec/dovecot/decode2text.sh")
    sc.check(st.get("modules") == ("INFO" if old_script else "PASS") and st.get("plugins-per-gebruiker") == "PASS"
             and st.get("processen") == "PASS",
             "geen vreemde modules, geen plugin-instellingen per gebruiker, geen processen buiten de service "
             "(modules %s, per gebruiker %s, processen %s)" % (st.get("modules"), st.get("plugins-per-gebruiker"),
                                                                st.get("processen")))
    if old_script:
        sc.check("decode2text.sh" in text and "CVE-2025-59031" in text,
                 "het achterblijvende script decode2text.sh wordt genoemd, met de reden (CVE-2025-59031)")
    sc.check("geen bewijs van volledige productiecompatibiliteit" in text, "disclaimer aanwezig")
    shutil.copy(rep, os.path.join(OUT, "preflight-rapport.txt"))
    shutil.copy(js, os.path.join(OUT, "preflight.json"))
    return out


run_scenario("preflight", "Preflight is alleen-lezen, volledig en geanonimiseerd", sc_preflight)


def sc_fts(sc):
    """FTS actief op de server, artifact zonder flatcurve: blokkeren."""
    conf = "/etc/dovecot/conf.d/90-fts-xapian.conf"
    shutil.copy(os.path.join("/opt/da8/in/da/configure/dovecot/2.4/conf.d/90-fts-xapian.conf"), conf)
    try:
        rc, out = script("preflight-da8.sh", "--artifact", ART, "--sha256", SHA)
        sc.check(rc == 2, "exitcode 2 (geblokkeerd), kreeg %d" % rc)
        sc.check(re.search(r'FAIL.*\n?.*(FTS|fts)', out) is not None or "Dit artifact bevat geen FTS" in out,
                 "FTS-controle geeft FAIL")
        rc2, out2 = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                           "--allow-warnings")
        sc.check(rc2 == 2, "installatie geweigerd (exitcode %d)" % rc2)
        return out + "\n" + out2
    finally:
        os.unlink(conf)


run_scenario("fts-blokkeert", "Actieve FTS-plugin die het artifact niet heeft: installatie geblokkeerd", sc_fts)

# ---------------------------------------------------------------------------
# 1b. ABI: geen enkele module van een andere build, ook niet per gebruiker;
#     geen processen die met oude bestanden draaien

FOREIGN = os.path.join(LIBDIR, "lib99_vmtest_oud_plugin.so")


def a_plugin():
    """Een bestaande plugin van de referentiebuild (als voorbeeld van een
    module die niet uit het artifact komt)."""
    rel = LIBDIR.lstrip("/")
    return "/" + [r for r in sorted(S0) if r.startswith(rel + "/lib") and r.endswith("_plugin.so")
                  and S0[r]["type"] == "f"][0]


def preflight_status(*args):
    js = os.path.join(WORK, "preflight-scenario.json")
    rc, out = script("preflight-da8.sh", "--artifact", ART, "--sha256", SHA, "--json", js, *args)
    try:
        st = dict((c["id"], c["status"]) for c in json.load(open(js, encoding="utf-8")).get("controles", []))
    except (IOError, OSError, ValueError):
        st = {}
    return rc, out, st


def sc_foreign_module(sc):
    """Een module die niet uit het artifact komt staat in de modulemap. Ze is
    nergens ingeschakeld. Toch: NO-GO, want Dovecot zou haar zonder melding
    laden zodra een instelling haar noemt (zelfde ABI-aanduiding, andere
    indeling van interne structuren)."""
    pid = master_pid()
    shutil.copy2(a_plugin(), FOREIGN)
    try:
        rc, out, st = preflight_status()
        sc.check(rc == 2 and st.get("modules") == "FAIL",
                 "preflight: FAIL op vreemde modules (rc %d, controle %s)" % (rc, st.get("modules")))
        sc.check(FOREIGN in out, "de module wordt met haar pad genoemd")
        rc2, out2 = sh(install_cmd(), timeout=1800)
        sc.check(rc2 == 2 and "Installatie geblokkeerd door de preflight" in out2,
                 "installatie geweigerd (rc %d)" % rc2)
    finally:
        os.unlink(FOREIGN)
    unchanged(sc, pid)
    return out + "\n" + out2


FOREIGN_PROG = "/usr/libexec/dovecot/maildirlock"


def sc_foreign_program(sc):
    """Een los programma dat tegen de Dovecot-bibliotheken is gelinkt en niet
    uit het artifact komt, op de plaats waar CustomBuild zijn eigen
    maildirlock zou kunnen neerzetten. Hier een kopie van een programma van
    de referentiebuild. Ook dat is NO-GO, met een eigen toelichting."""
    pid = master_pid()
    sc.check(not os.path.lexists(FOREIGN_PROG), "het artifact en de referentiebuild hebben zelf geen maildirlock")
    shutil.copy2("/usr/bin/doveconf", FOREIGN_PROG)
    try:
        rc, out, st = preflight_status()
        sc.check(rc == 2 and st.get("modules") == "FAIL",
                 "preflight: FAIL op het losse programma (rc %d, controle %s)" % (rc, st.get("modules")))
        sc.check(re.search(r"losse programma's[^\n]*%s" % re.escape(FOREIGN_PROG), out) is not None,
                 "het programma wordt met zijn pad genoemd als los programma, met verwijzing naar de beoordeling")
        rc2, out2 = sh(install_cmd(), timeout=1800)
        sc.check(rc2 == 2 and "Installatie geblokkeerd door de preflight" in out2,
                 "installatie geweigerd (rc %d)" % rc2)
    finally:
        os.unlink(FOREIGN_PROG)
    unchanged(sc, pid)
    return out + "\n" + out2


def sc_user_plugin(sc):
    """Een plugin die alleen voor één gebruiker is ingesteld (extra veld in
    een passwd-bestand) en die het artifact niet heeft."""
    pw = "/etc/virtual/klant-a.test/passwd"
    orig = open(pw, encoding="utf-8").read()
    st0 = os.stat(pw)
    uid, gid = open("/etc/virtual/example.test/passwd", encoding="utf-8").readline().split(":")[2:4]
    try:
        with open(pw, "a", encoding="utf-8") as f:
            f.write("vmgebruiker9:$6$vmtest$nietechtehash:%s:%s::/home/da-owner/imap/klant-a.test/vmgebruiker9:/bin/false:"
                    "userdb_mail_plugins=fts_flatcurve\n" % (uid, gid))
        rc, out, st = preflight_status()
        sc.check(rc == 2 and st.get("plugins-per-gebruiker") == "FAIL",
                 "preflight: FAIL op de plugin per gebruiker (rc %d, controle %s)" % (rc, st.get("plugins-per-gebruiker")))
        sc.check("fts_flatcurve" in out, "de ontbrekende plugin wordt genoemd")
        sc.check("vmgebruiker9" not in out and "nietechtehash" not in out, "geen gebruikersnaam of wachtwoordhash in het rapport")
    finally:
        with open(pw, "w", encoding="utf-8") as f:
            f.write(orig)
        os.utime(pw, ns=(st0.st_atime_ns, st0.st_mtime_ns))
    unchanged(sc)
    return out


def sc_stale_process(sc):
    """Een Dovecot-proces dat draait met een programma dat niet meer op
    schijf staat (vervangen zonder herstart)."""
    tmp = "/usr/bin/.vmtest-doveadm"
    p = blocking_doveadm()
    try:
        sc.check(p.poll() is None, "losse doveadm-opdracht draait (pid %d)" % p.pid)
        # Identieke kopie op de plaats van het origineel: zelfde inhoud en
        # metadata, ander inode. Het draaiende proces houdt het oude inode vast.
        sh(["cp", "-a", "--preserve=all", "/usr/bin/doveadm", tmp], check=True)
        os.rename(tmp, "/usr/bin/doveadm")
        rc, out, st = preflight_status()
        sc.check(rc == 2 and st.get("processen") == "FAIL",
                 "preflight: FAIL op processen met oude bestanden (rc %d, controle %s)" % (rc, st.get("processen")))
        sc.check("niet meer op schijf" in out, "duidelijke melding")
    finally:
        stop_doveadm(p)
    rc, out2, st = preflight_status()
    sc.check(st.get("processen") == "PASS", "na het beëindigen van het proces is de controle weer in orde")
    unchanged(sc)
    return out + "\n" + out2


run_scenario("abi-vreemde-module", "ABI: module die niet uit het artifact komt blokkeert de installatie",
             sc_foreign_module)
run_scenario("abi-los-programma", "ABI: los programma dat tegen de Dovecot-bibliotheken is gelinkt (zoals een eigen "
             "maildirlock van CustomBuild)", sc_foreign_program)
run_scenario("abi-plugin-per-gebruiker", "ABI: plugin die alleen per gebruiker is ingesteld en in het artifact "
             "ontbreekt", sc_user_plugin)
run_scenario("abi-oud-proces", "ABI: proces dat met een vervangen programma draait wordt gevonden",
             sc_stale_process)


def sc_dryrun(sc):
    pid = master_pid()
    rc, out = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA)
    sc.check(rc in (0, 1), "dry-run exitcode %d" % rc)
    sc.check("DRY-RUN voltooid" in out, "dry-run voltooid")
    sc.check("ldd: alle afhankelijkheden" in out and "huidige configuratie geldig" in out,
             "geïsoleerde validatie (namespace) geslaagd")
    left = os.listdir(STATE) if os.path.isdir(STATE) else []
    sc.check(not left, "geen status, staging of back-up aangemaakt: %s" % left)
    unchanged(sc, pid)
    return out


run_scenario("dry-run", "Dry-run wijzigt niets en valideert de build in een privé mount-namespace", sc_dryrun)

# ---------------------------------------------------------------------------
# 2. Geweigerde installaties (er mag niets veranderen)


def blocked(sc, art, sha, extra=(), expect_text=None, env=None):
    pid = master_pid()
    rc, out = script("install-da8-security.sh", "--artifact", art, "--sha256", sha, "--apply", "--yes",
                     "--allow-warnings", *extra, env=env)
    sc.check(rc == 2, "geweigerd met exitcode 2 (kreeg %d)" % rc)
    if expect_text:
        sc.check(re.search(expect_text, out) is not None, "melding: %s" % expect_text)
    unchanged(sc, pid)
    sc.check(not os.path.exists(os.path.join(STATE, "state.json")) or
             json.load(open(os.path.join(STATE, "state.json"))).get("status") != "omschakelen",
             "geen half afgeronde installatie")
    return out


def variant(name, mutate):
    """Maakt een aangepaste kopie van het artifact (met kloppende
    manifesten), zodat alleen de bedoelde controle hem kan tegenhouden."""
    d = os.path.join(WORK, "variant-" + name)
    if os.path.exists(d):
        shutil.rmtree(d)
    os.makedirs(d)
    sh(["tar", "-xzf", ART, "-C", d], check=True)
    root = os.path.join(d, TOP)
    mutate(root)
    stage = os.path.join(root, "stage")
    files = []
    for dp, dns, fns in os.walk(stage):
        for n in fns + [x for x in dns if os.path.islink(os.path.join(dp, x))]:
            files.append("./" + os.path.relpath(os.path.join(dp, n), stage))
    files.sort()
    with open(os.path.join(root, "file-list.txt"), "w") as f:
        f.write("".join(x + "\n" for x in files))
    with open(os.path.join(root, "file-sha256sums.txt"), "w") as f:
        for x in files:
            p = os.path.join(stage, x[2:])
            if os.path.isfile(p) and not os.path.islink(p):
                f.write("%s  %s\n" % (hashlib.sha256(open(p, "rb").read()).hexdigest(), x))
    out = os.path.join(WORK, name + ".tar.gz")
    sh(["tar", "-C", d, "-czf", out, TOP], check=True)
    h = hashlib.sha256(open(out, "rb").read()).hexdigest()
    shutil.rmtree(d)
    return out, h


def sc_wrong_sha(sc):
    return blocked(sc, ART, "0" * 64, expect_text="wijkt af van de opgegeven")


def sc_corrupt(sc):
    bad = os.path.join(WORK, "corrupt.tar.gz")
    data = bytearray(open(ART, "rb").read())
    data[len(data) // 2] ^= 0x55
    open(bad, "wb").write(bytes(data))
    h = hashlib.sha256(bytes(data)).hexdigest()
    return blocked(sc, bad, h, expect_text="beschadigd|geen geldig|Artifact")


def sc_traversal(sc):
    bad = os.path.join(WORK, "traversal.tar.gz")
    shutil.copy(ART, bad)
    assert subprocess.call(["gzip", "-t", bad]) == 0
    with tarfile.open(ART, "r:gz") as src, tarfile.open(bad, "w:gz") as dst:
        for m in src.getmembers():
            dst.addfile(m, src.extractfile(m) if m.isfile() else None)
        ti = tarfile.TarInfo(TOP + "/stage/../../../etc/cron.d/da8-evil")
        payload = b"* * * * * root touch /tmp/pwned\n"
        ti.size = len(payload)
        dst.addfile(ti, io.BytesIO(payload))
    h = hashlib.sha256(open(bad, "rb").read()).hexdigest()
    out = blocked(sc, bad, h, expect_text="ongeldige inhoud|'\\.\\.'")
    sc.check(not os.path.exists("/etc/cron.d/da8-evil"), "niets buiten de toegestane paden geschreven")
    return out


def sc_missing_lib(sc):
    def mutate(root):
        lib = os.path.join(root, "stage", META.get("libdir", "usr/lib64/dovecot"))
        for n in os.listdir(lib):
            if n.startswith("libdovecot-storage.so"):
                os.unlink(os.path.join(lib, n))
    art, h = variant("missing-lib", mutate)
    sc.check(os.path.exists("/" + META.get("libdir", "usr/lib64/dovecot") + "/libdovecot-storage.so.0"),
             "de oude libdovecot-storage staat nog op het systeem (zou een ontbrekende nieuwe kunnen maskeren)")
    # Eerste vangnet: de oude bibliotheek op de server zit niet in dit
    # artifact en is dus code van een andere build (preflight, FAIL).
    out = blocked(sc, art, h, expect_text=r"niet uit dit artifact[\s\S]{0,1500}libdovecot-storage\.so")
    # Tweede vangnet, los getest: in de privé mount-namespace is de oude
    # bibliotheek onzichtbaar en vindt ldd de ontbrekende.
    a = Artifact(art)
    a.verify_digest(h)
    a.scan()
    a.inspect()
    dest = os.path.join(WORK, "ns-missing-lib")
    if os.path.exists(dest):
        shutil.rmtree(dest)
    try:
        a.extract(dest)
        ok, lines, _ = dinst.ns_validate(a)
    finally:
        shutil.rmtree(dest, ignore_errors=True)
    sc.check(not ok and any("ontbrekende bibliotheek" in l and "libdovecot-storage" in l for l in lines),
             "ook de geïsoleerde validatie vindt de ontbrekende bibliotheek (%s)" % "; ".join(lines)[:300])
    unchanged(sc)
    return out + "\n" + "\n".join(lines)


def sc_config_error(sc):
    conf = "/etc/dovecot/conf.d/99-da01-security.conf"
    orig = open(conf, encoding="utf-8").read()
    st0 = os.stat(conf)
    pid = master_pid()
    try:
        with open(conf, "a", encoding="utf-8") as f:
            f.write("\nda8_test_ongeldige_instelling = ja\n")
        rc, out = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                         "--allow-warnings")
        sc.check(rc == 2, "geweigerd met exitcode 2 (kreeg %d)" % rc)
        sc.check("configuratie" in out.lower() and "FAIL" in out, "preflight meldt de configuratiefout")
        sc.check(master_pid() == pid, "Dovecot niet herstart")
        sc.check(not diff(S0, dovecot_manifest()), "Dovecot-bestanden ongewijzigd")
    finally:
        with open(conf, "w", encoding="utf-8") as f:
            f.write(orig)
        os.utime(conf, ns=(st0.st_atime_ns, st0.st_mtime_ns))
    d = diff(P0, protected_manifest())
    sc.check(not d, "configuratie teruggezet (inhoud en mtime) " + "; ".join(d))
    return out


def stage_bytes():
    with tarfile.open(ART, "r:gz") as tf:
        return sum(m.size for m in tf.getmembers() if m.isfile() and m.name.startswith(TOP + "/stage/"))


def small_state_fs(sc, size_mb, expect_text):
    """Mount een klein bestandssysteem op de statusmap en verwacht een
    weigering met een duidelijke melding."""
    img = os.path.join(WORK, "klein.img")
    sh(["truncate", "-s", "%dM" % size_mb, img], check=True)
    sh(["mkfs.ext4", "-q", "-F", "-m", "0", img], check=True)
    existed = os.path.isdir(STATE)
    os.makedirs(STATE, exist_ok=True)
    sh(["mount", "-o", "loop", img, STATE], check=True)
    try:
        free = os.statvfs(STATE)
        log("    klein bestandssysteem: %d MB, vrij %d MB; uitgepakt artifact %d MB" % (
            size_mb, free.f_bavail * free.f_frsize // 2 ** 20, stage_bytes() // 2 ** 20))
        out = blocked(sc, ART, SHA, expect_text=expect_text)
    finally:
        sh(["umount", STATE])
        if not existed:
            os.rmdir(STATE)
        os.unlink(img)
    return out


def sc_disk(sc):
    return small_state_fs(sc, 40, "TE WEINIG schijfruimte om het artifact uit te pakken")


def sc_disk_backup(sc):
    # Ruimte voor het uitpakken (artifact + 20 MB), maar niet voor de back-up
    # (2x huidige bestanden + artifact + 50 MB).
    mb = int((stage_bytes() / 2 ** 20 + 60) / 0.97) + 20
    out = small_state_fs(sc, mb, r"schijfruimte[\s\S]*TE WEINIG|TE WEINIG[\s\S]*schijfruimte")
    sc.check("Installatie geblokkeerd door de preflight" in out, "geblokkeerd door de preflight (back-upruimte)")
    return out


def sc_custombuild(sc):
    p = subprocess.Popen(["bash", "-c", "cd /usr/local/directadmin/custombuild && exec -a ./build sleep 600"])
    try:
        time.sleep(1)
        out = blocked(sc, ART, SHA, expect_text="Geen lopende CustomBuild-build")
    finally:
        p.kill()
        p.wait()
    return out


run_scenario("verkeerde-sha256", "Verkeerde SHA-256 (attestatie klopt niet)", sc_wrong_sha)
run_scenario("corrupt-archief", "Beschadigd archief", sc_corrupt)
run_scenario("pad-buiten-stage", "Archief met pad buiten de installatiepaden (../)", sc_traversal)
run_scenario("ontbrekende-bibliotheek", "Ontbrekende bibliotheek die door de oude installatie gemaskeerd zou worden",
             sc_missing_lib)
run_scenario("configuratiefout", "Configuratiefout op de server", sc_config_error)
run_scenario("te-weinig-schijfruimte", "Te weinig schijfruimte om het artifact uit te pakken", sc_disk)
run_scenario("te-weinig-ruimte-back-up", "Te weinig schijfruimte voor de back-up", sc_disk_backup)
run_scenario("custombuild-actief", "CustomBuild is bezig met een build", sc_custombuild, kind="gesimuleerd")

# ---------------------------------------------------------------------------
# 2b. Gestopt vlak vóór de omschakeling (stap 5 tot en met 8): alleen
#     opruimen, Dovecot draait door

TEMP_DIRS = sorted(set(os.path.dirname(r) for r in ARTO.files))


def aborted_before_switch(sc, rc, out, text, pid):
    sc.check(rc == 2, "gestopt vóór de omschakeling met exitcode 2 (kreeg %d)" % rc)
    sc.check(re.search(text, out) is not None, "melding: %s" % text)
    sc.check("er is niets vervangen en Dovecot is niet gestopt" in out, "meldt dat er niets is vervangen")
    sc.check("9. Omschakelen" not in out, "de omschakeling is niet begonnen")
    sc.check(state().get("status") == "afgebroken", "status 'afgebroken' (%s)" % state().get("status"))
    stray = fl.find_stray_temps(TEMP_DIRS)
    sc.check(not stray, "tijdelijke bestanden opgeruimd %s" % stray[:5])
    unchanged(sc, pid)


def sc_loose_command(sc):
    """Een doveadm-opdracht buiten de service blijft draaien: 'systemctl
    stop' zou die niet stoppen en ze zou na het vervangen modules van de
    andere build kunnen laden."""
    pid = master_pid()
    p = blocking_doveadm()
    try:
        sc.check(p.poll() is None, "losse doveadm-opdracht draait buiten de service (pid %d)" % p.pid)
        rc, out = sh(install_cmd(), timeout=1800)
    finally:
        stop_doveadm(p)
    aborted_before_switch(sc, rc, out, "Dovecot-opdrachten buiten de service", pid)
    return out


def sc_drift_file(sc):
    pid = master_pid()
    st0 = os.stat(MIDDLE)

    def change(p):
        os.utime(MIDDLE, ns=(st0.st_atime_ns, st0.st_mtime_ns + 5 * 10 ** 9))
    try:
        rc, out, fired = run_trigger(install_cmd(), new_backup(), change)
    finally:
        os.utime(MIDDLE, ns=(st0.st_atime_ns, st0.st_mtime_ns))
    sc.check(fired is not None, "bestand gewijzigd nadat de back-up was gemaakt (%s)" % MIDDLE)
    aborted_before_switch(sc, rc, out, "gewijzigd sinds de back-up", pid)
    return out


def sc_drift_config(sc):
    pid = master_pid()
    conf = "/etc/dovecot/conf.d/98-vmtest.conf"
    st0 = os.stat(os.path.dirname(conf))

    def change(p):
        with open(conf, "w", encoding="utf-8") as f:
            f.write("mail_max_userip_connections = 17\n")
    try:
        rc, out, fired = run_trigger(install_cmd(), new_backup(), change)
    finally:
        if os.path.exists(conf):
            os.unlink(conf)
        os.utime(os.path.dirname(conf), ns=(st0.st_atime_ns, st0.st_mtime_ns))
    sc.check(fired is not None, "configuratie gewijzigd nadat de preflight was gedaan")
    aborted_before_switch(sc, rc, out, "configuratie is gewijzigd sinds de preflight", pid)
    return out


def sc_drift_custombuild(sc):
    pid = master_pid()
    procs = []

    def start(p):
        procs.append(subprocess.Popen(["bash", "-c", "cd /usr/local/directadmin/custombuild && exec -a ./build sleep 600"]))
    try:
        rc, out, fired = run_trigger(install_cmd(), new_backup(), start)
    finally:
        for q in procs:
            q.kill()
            q.wait()
    sc.check(fired is not None, "CustomBuild-build gestart nadat de preflight was gedaan")
    aborted_before_switch(sc, rc, out, "CustomBuild is bezig", pid)
    return out


def sc_drift_module(sc):
    pid = master_pid()
    src = a_plugin()

    def add(p):
        shutil.copy2(src, FOREIGN)
    try:
        rc, out, fired = run_trigger(install_cmd(), new_backup(), add)
    finally:
        if os.path.exists(FOREIGN):
            os.unlink(FOREIGN)
    sc.check(fired is not None, "vreemde module geplaatst nadat de preflight was gedaan")
    aborted_before_switch(sc, rc, out, "gewijzigd sinds de back-up|niet in het artifact", pid)
    return out


def sc_sigterm_before(sc):
    pid = master_pid()
    rc, out, fired = run_trigger(install_cmd(), new_backup("plan.json"), lambda p: p.send_signal(signal.SIGTERM))
    sc.check(fired is not None, "SIGTERM gestuurd tijdens de voorbereiding")
    aborted_before_switch(sc, rc, out, r"Onderbroken \(SIGTERM\) vóór de omschakeling", pid)
    return out


def sc_backup_write_error(sc):
    """De schijf weigert het back-uparchief vast te leggen (fsync geeft EIO)."""
    pid = master_pid()
    bdir = os.path.join(WORK, "back-up-schrijffout")
    if os.path.exists(bdir):
        shutil.rmtree(bdir)
    cmd = strace(os.path.join(bdir, "files.tar.gz"), FSYNC, "error=EIO", install_cmd("--backup-dir", bdir))
    rc, out = sh(cmd, timeout=1800)
    aborted_before_switch(sc, rc, out, r"Input/output error|Errno 5|niet duurzaam", pid)
    return out


run_scenario("opdracht-buiten-service", "Losse doveadm-opdracht draait tijdens de installatie", sc_loose_command)
run_scenario("gewijzigd-na-back-up", "Dovecot-bestand gewijzigd tussen de back-up en de omschakeling", sc_drift_file,
             kind="gesimuleerd")
run_scenario("configuratie-na-preflight", "Configuratie gewijzigd tussen de preflight en de omschakeling",
             sc_drift_config, kind="gesimuleerd")
run_scenario("custombuild-na-preflight", "CustomBuild start tussen de preflight en de omschakeling",
             sc_drift_custombuild, kind="gesimuleerd")
run_scenario("module-na-preflight", "Vreemde module verschijnt tussen de preflight en de omschakeling",
             sc_drift_module, kind="gesimuleerd")
run_scenario("sigterm-voor-omschakeling", "SIGTERM tijdens de voorbereiding (vóór de omschakeling)",
             sc_sigterm_before)
run_scenario("schrijffout-back-up", "Schrijffout bij het vastleggen van de back-up (fsync geeft EIO)",
             sc_backup_write_error, kind="gesimuleerd")

# ---------------------------------------------------------------------------
# 3. Mislukte installaties: automatische rollback


def rolled_back(sc, rc, out, expect_text):
    sc.check(rc == 3, "installatie mislukt en automatisch teruggezet (exitcode 3, kreeg %d)" % rc)
    sc.check(re.search(expect_text, out) is not None, "oorzaak gemeld: %s" % expect_text)
    sc.check("de oorspronkelijke installatie is automatisch teruggezet" in out, "duidelijke melding")
    st = state()
    sc.check(st.get("status") == "teruggezet", "status 'teruggezet' (%s)" % st.get("status"))
    restored(sc, "automatische rollback")
    return out


def failing_install(sc, expect_text, hook=None, cmd=None):
    cmd = cmd or install_cmd("--observe", "5", *TEST_ACCOUNT)
    if hook:
        with StartHook(hook):
            rc, out = sh(cmd, timeout=1800)
    else:
        rc, out = sh(cmd, timeout=1800)
    return rolled_back(sc, rc, out, expect_text)


def sc_no_start(sc):
    hook = 'if %s; then echo "vmtest: opgewekte startfout van de nieuwe build" >&2; exit 1; fi' % NEW_BUILD_ON_DISK
    return failing_install(sc, "Dovecot start niet|Dovecot-service actief|niet actief", hook)


def sc_lmtp(sc):
    return failing_install(sc, "LMTP", "if %s; then rm -f /usr/libexec/dovecot/lmtp; fi" % NEW_BUILD_ON_DISK)


def sc_auth(sc):
    return failing_install(sc, "Authenticatie|auth", "if %s; then rm -f /usr/libexec/dovecot/auth; fi" % NEW_BUILD_ON_DISK)


def sc_replace_error(sc):
    """Een programma kan niet worden weggehaald (onveranderbaar gemaakt). De
    installatie mislukt; het terugzetten mag daar niet ook op stuklopen."""
    sh(["chattr", "+i", "/usr/bin/doveconf"], check=True)
    try:
        out = failing_install(sc, "Fout tijdens het vervangen van bestanden")
    finally:
        sh(["chattr", "-i", "/usr/bin/doveconf"])
    sc.check("Programma's die niet weggehaald konden worden" in out, "het terugzetten meldt het bestand dat bleef staan")
    return out


def sc_rename_error(sc):
    """Halverwege het plaatsen van de bibliotheken mislukt één rename() met
    EIO: een deel is dan al nieuw, de rest nog oud."""
    rc, out, _ = run_trigger(install_cmd("--observe", "5", *TEST_ACCOUNT), attach=(MIDDLE, RENAME, "error=EIO"),
                             timeout=1800)
    attached(sc)
    sc.check("bibliotheken en modules" in out, "de fout trad op bij het plaatsen van de bibliotheken en modules")
    return rolled_back(sc, rc, out, "Fout tijdens het vervangen van bestanden")


def sc_sigterm_switch(sc):
    rc, out, fired = run_trigger(install_cmd("--observe", "5", *TEST_ACCOUNT), master_gone,
                                 lambda p: p.send_signal(signal.SIGTERM))
    sc.check(fired is not None, "SIGTERM gestuurd terwijl de programma's waren weggehaald")
    return rolled_back(sc, rc, out, r"Onderbroken \(SIGTERM\) tijdens de omschakeling")


def sc_sigint_health(sc):
    rc, out, fired = run_trigger(install_cmd("--observe", "30", *TEST_ACCOUNT), output_has("10. Gezondheidscontrole"),
                                 lambda p: p.send_signal(signal.SIGINT), after=2.0)
    sc.check(fired is not None, "SIGINT (Ctrl-C) gestuurd tijdens de gezondheidscontrole van de nieuwe build")
    return rolled_back(sc, rc, out, r"Onderbroken \(SIGINT\) tijdens de omschakeling")


def sc_command_at_stop(sc):
    """Vlak na de laatste controle, terwijl Dovecot wordt gestopt, start iets
    een doveadm-opdracht die blijft draaien. Onder een draaiend proces wordt
    niets vervangen: de installatie stopt en start de oude build weer."""
    procs = []

    def start(p):
        procs.append(blocking_doveadm())
    try:
        rc, out, fired = run_trigger(install_cmd("--observe", "5", *TEST_ACCOUNT),
                                     output_has("geen processen buiten de service"), start)
    finally:
        for q in procs:
            stop_doveadm(q)
    sc.check(fired is not None, "doveadm-opdracht gestart na de laatste controle")
    sc.check("er is nog niets vervangen" in out, "meldt dat er nog niets was vervangen")
    return rolled_back(sc, rc, out, "Dovecot stopte niet volledig")


run_scenario("start-mislukt", "Nieuwe build start niet", sc_no_start, kind="gesimuleerd")
run_scenario("lmtp-mislukt", "LMTP-aflevering werkt niet na de installatie", sc_lmtp, kind="gesimuleerd")
run_scenario("auth-mislukt", "Authenticatie werkt niet na de installatie", sc_auth, kind="gesimuleerd")
run_scenario("vervangen-mislukt", "Fout tijdens het vervangen van bestanden (onveranderbaar bestand)",
             sc_replace_error)
run_scenario("rename-mislukt", "Fout halverwege het plaatsen van de bibliotheken (rename geeft EIO)",
             sc_rename_error, kind="gesimuleerd")
run_scenario("sigterm-tijdens-omschakeling", "SIGTERM (kill) tijdens het vervangen van bestanden",
             sc_sigterm_switch)
run_scenario("ctrl-c-tijdens-controle", "Ctrl-C tijdens de gezondheidscontrole van de nieuwe build",
             sc_sigint_health)
run_scenario("opdracht-bij-stoppen", "doveadm-opdracht start terwijl Dovecot wordt gestopt", sc_command_at_stop,
             kind="gesimuleerd")

# ---------------------------------------------------------------------------
# 3b. Hard beëindigd (SIGKILL) op drie vaste punten van de omschakeling. Het
#     script krijgt geen kans om iets af te handelen, zoals bij een crash of
#     de OOM-killer.


def killed(sc, path, calls, where, expect_mixed=False, extra_checks=False):
    if calls == RENAME:
        # Het nieuwe bestand komt van een tijdelijke naam met het
        # installatie-id; strace wordt daarom aan het lopende script gekoppeld.
        rc, out, _ = run_trigger(install_cmd(), attach=(path, calls, "signal=SIGKILL"), timeout=1800)
        attached(sc)
    else:
        rc, out = sh(strace(path, calls, "signal=SIGKILL", install_cmd()), timeout=1800)
    sc.check(rc in (-9, 137), "installatie hard beëindigd (SIGKILL) %s, rc %d" % (where, rc))
    st = state()
    sc.check(st.get("status") == "omschakelen" and st.get("omgeschakeld") is True,
             "status 'omschakelen' vastgelegd (%s)" % st.get("status"))
    new, old = never_mixed(sc)
    if expect_mixed:
        sc.check(new > 0 and old > 0 and not os.path.lexists(MASTER),
                 "de set op schijf is gemengd (%d nieuw, %d oud) en het masterprogramma ontbreekt" % (new, old))
    outs = [out]
    if extra_checks:
        rc2, out2 = script("preflight-da8.sh")
        sc.check(rc2 == 2 and "niet afgerond" in out2, "preflight blokkeert na een afgebroken installatie")
        rc3, out3 = sh(install_cmd(), timeout=1800)
        sc.check(rc3 == 2, "nieuwe installatie geweigerd zolang de vorige niet is teruggezet (rc %d)" % rc3)
        outs += [out2, out3]
    rc4, out4 = installed_script("rollback-da8-security.sh", "--apply", "--yes")
    sc.check(rc4 == 0, "rollback met het op de server bewaarde script geslaagd (rc %d)" % rc4)
    restored(sc, "rollback na hard beëindigen")
    return "\n".join(outs + [out4])


def sc_kill_first(sc):
    return killed(sc, MASTER, UNLINK, "bij het weghalen van het masterprogramma")


def sc_kill_middle(sc):
    return killed(sc, MIDDLE, RENAME, "halverwege het plaatsen van de bibliotheken", expect_mixed=True,
                  extra_checks=True)


def sc_kill_last(sc):
    return killed(sc, MASTER, RENAME, "bij het terugplaatsen van het masterprogramma")


run_scenario("kill-begin", "Hard beëindigd bij het weghalen van het masterprogramma", sc_kill_first,
             kind="gesimuleerd")
run_scenario("kill-midden", "Hard beëindigd halverwege het plaatsen van de bibliotheken", sc_kill_middle,
             kind="gesimuleerd")
run_scenario("kill-einde", "Hard beëindigd bij het terugplaatsen van het masterprogramma", sc_kill_last,
             kind="gesimuleerd")

# ---------------------------------------------------------------------------
# 4. Geslaagde installatie, herhaling, bewaking, rollback

INSTALL_STATE = {}


def sc_install(sc):
    rc, out = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                     "--allow-warnings", *TEST_ACCOUNT)
    sc.check(rc == 0, "installatie geslaagd (rc %d)" % rc)
    sc.check(version() == NEW_VERSION, "draait %s" % version())
    st = json.load(open(os.path.join(STATE, "state.json"), encoding="utf-8"))
    sc.check(st.get("status") == "geïnstalleerd", "status 'geïnstalleerd'")
    INSTALL_STATE.update(st)
    sc.check(st.get("onderbreking_seconden", 99) < 30, "onderbreking %.1f s (< 30 s)" % st.get("onderbreking_seconden", -1))
    sc.check(os.path.exists(os.path.join(STATE, "deploy/rollback-da8-security.sh")), "rollback-script op de server bewaard")
    sc.check("staan duurzaam op schijf (archief teruggelezen)" in out and "9. Omschakelen" in out,
             "laatste controle vóór de onderbreking uitgevoerd (back-up van schijf teruggelezen)")
    logf = os.path.join(st.get("back-up", ""), "installatie.log")
    sc.check(os.path.isfile(logf) and "GEÏNSTALLEERD" in open(logf, encoding="utf-8", errors="replace").read(),
             "logboek met de volledige uitvoer in de back-upmap")
    d = diff(P0, protected_manifest())
    sc.check(not d, "configuratie, certificaten en maildata niet aangeraakt " + "; ".join(d))
    rc, lab = sh("restorecon -n -v -R /usr/sbin/dovecot /usr/bin/doveadm /usr/bin/doveconf %s /usr/libexec/dovecot" % LIBDIR)
    sc.check(rc == 0 and not lab.strip(), "SELinux-labels volgens het beleid: %s" % lab.strip()[:300])
    passed, failed, _ = functional("na-installatie", True)
    sc.check(not failed, "volledige functionele suite onder systemd: %d geslaagd, mislukt: %s" % (len(passed), failed))
    sc.check(set(BASE_PASS) <= set(passed), "alles wat met de referentiebuild werkte, werkt ook met de nieuwe build")
    return out


def sc_install_again(sc):
    pid = master_pid()
    rc, out = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                     "--allow-warnings")
    sc.check(rc == 0 and "Niets te doen" in out, "tweede installatie doet niets (rc %d)" % rc)
    sc.check(master_pid() == pid, "Dovecot niet herstart")
    return out


def sc_monitor(sc):
    outs = []
    rc, out = installed_script("monitor-da8-security.sh")
    outs.append(out)
    # Alleen een [FAIL]-regel is een fout ('0 FAIL' staat ook in de totaalregel).
    # Een WARNING is hier terecht: custom_versions.txt zet dovecot vast, zoals
    # op DA01, en een CustomBuild-build zou dan de ongepatchte versie bouwen.
    sc.check(rc in (0, 1) and not re.search(r'(?m)^\[FAIL', out),
             "bewaking na installatie zonder fouten (rc %d)" % rc)
    vt = "/usr/local/directadmin/custombuild/versions.txt"
    orig = open(vt, encoding="utf-8").read()
    try:
        with open(vt, "w", encoding="utf-8") as f:
            f.write(re.sub(r'(?m)^dovecot:[^:]*:', 'dovecot:2.4.99:', orig))
        rc, out = installed_script("monitor-da8-security.sh", "--quiet")
        outs.append(out)
        sc.check(rc == 1 and "2.4.99" in out, "nieuwe officiële Dovecot-versie in CustomBuild gemeld (rc %d)" % rc)
    finally:
        with open(vt, "w", encoding="utf-8") as f:
            f.write(orig)
    doc = [r for r in fl.manifest(sorted(dinst.live_tree_files())) if r.startswith("usr/share/man/")]
    if doc:
        p = "/" + doc[0]
        keep = open(p, "rb").read()
        try:
            with open(p, "ab") as f:
                f.write(b"\n")
            rc, out = installed_script("monitor-da8-security.sh")
            outs.append(out)
            sc.check(rc == 1 and doc[0] in out, "gewijzigd bestand (hash) gemeld als waarschuwing (rc %d)" % rc)
        finally:
            with open(p, "wb") as f:
                f.write(keep)
    return "\n".join(outs)


def sc_rollback(sc):
    rc, out = installed_script("rollback-da8-security.sh")
    sc.check(rc == 0 and "DRY-RUN" in out, "rollback zonder --apply is een dry-run")
    sc.check(version() == NEW_VERSION, "dry-run wijzigt niets")
    rc, out2 = installed_script("rollback-da8-security.sh", "--apply", "--yes", *TEST_ACCOUNT)
    sc.check(rc == 0, "rollback geslaagd (rc %d)" % rc)
    restored(sc, "rollback")
    d = fl.diff_manifest(CAROL0, fl.manifest(sorted(CAROL0)))
    sc.check(not d, "bestaande mailbox bit voor bit gelijk (%d bestanden)" % len(CAROL0))
    passed, failed, _ = functional("na-rollback", False)
    sc.check(sorted(passed) == sorted(BASE_PASS), "functionele suite na rollback gelijk aan de uitgangssituatie "
             "(%d geslaagd; verschil %s)" % (len(passed), sorted(set(passed) ^ set(BASE_PASS))))
    return out + "\n" + out2


def sc_rollback_again(sc):
    pid = master_pid()
    rc, out = installed_script("rollback-da8-security.sh", "--apply", "--yes")
    sc.check(rc == 0 and "Niets te doen" in out, "tweede rollback doet niets (rc %d)" % rc)
    sc.check(master_pid() == pid, "Dovecot niet herstart")
    return out


run_scenario("installatie", "Installatie met back-up, validatie, korte onderbreking en controles", sc_install)
run_scenario("installatie-herhaald", "Tweede keer installeren", sc_install_again, start="geïnstalleerd")
run_scenario("bewaking", "Bewaking: nieuwe officiële versie en gewijzigde bestanden", sc_monitor, kind="gesimuleerd",
             start="geïnstalleerd")
ZSTD_LOCAL_URL = "https://github.com/facebook/zstd/releases/download/v1.5.1/zstd-1.5.1.tar.gz"
ZSTD_LOCAL_SHA256 = "e28b2f2ed5710ea0d3a1ecac3f6a947a016b972b9dd30242369010e5f53d7002"


def sc_zstd_local(sc):
    """Zoals op sommige servers: een zelf gebouwde libzstd 1.5.1 in /usr/local/lib gaat
    via de linker vóór de RPM-versie 1.4.4. De gepatchte build moet daarmee
    mail comprimeren en weer lezen."""
    w = tempfile.mkdtemp(prefix="vmtest-zstd-")
    conf = "/etc/ld.so.conf.d/vmtest-usr-local.conf"
    placed = []
    try:
        tgz = os.path.join(w, "zstd.tar.gz")
        sh(["curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https", "--retry", "4",
            "-o", tgz, ZSTD_LOCAL_URL], check=True, timeout=300)
        sc.check(sha256_of(tgz) == ZSTD_LOCAL_SHA256, "zstd 1.5.1: SHA-256 van de officiële release klopt")
        sh(["tar", "-xzf", tgz, "-C", w], check=True)
        src = os.path.join(w, "zstd-1.5.1", "lib")
        sh("make -C %s -j4 libzstd > %s/make.log 2>&1" % (src, w), check=True, timeout=900)
        sc.check(os.path.isfile(os.path.join(src, "libzstd.so.1.5.1")), "libzstd.so.1.5.1 gebouwd")
        sh(["install", "-m", "755", os.path.join(src, "libzstd.so.1.5.1"), "/usr/local/lib/libzstd.so.1.5.1"],
           check=True)
        placed.append("/usr/local/lib/libzstd.so.1.5.1")
        os.symlink("libzstd.so.1.5.1", "/usr/local/lib/libzstd.so.1")
        placed.append("/usr/local/lib/libzstd.so.1")
        with open(conf, "w") as f:
            f.write("/usr/local/lib\n")
        sh(["ldconfig"], check=True)
        rc, ldd = sh(["ldd", os.path.join(LIBDIR, "lib20_mail_compress_plugin.so")])
        sc.check("/usr/local/lib/libzstd.so.1" in ldd, "de compressie-plugin laadt nu /usr/local/lib/libzstd.so.1")
        rc, out, st = preflight_status()
        sc.check(st.get("runtime") == "WARNING", "preflight meldt de bibliotheek buiten RPM (runtime %s)" % st.get("runtime"))
        sh(["systemctl", "restart", "dovecot"], check=True)
        time.sleep(3)
        passed, failed, _ = functional("zstd-1.5.1", True)
        sc.check(not failed and "Maildir-opslag en mailcompressie (zstd)" in passed,
                 "volledige functionele suite met zstd 1.5.1: %d geslaagd, mislukt: %s" % (len(passed), failed))
        rc, out = sh("for p in $(pgrep -f '^dovecot/(imap|lmtp)'); do grep -l libzstd.so.1.5.1 /proc/$p/maps; done | wc -l")
        sc.check(out.strip() not in ("", "0"), "draaiende mailprocessen gebruiken libzstd 1.5.1")
        return out
    finally:
        for p in placed:
            if os.path.lexists(p):
                os.unlink(p)
        if os.path.exists(conf):
            os.unlink(conf)
        sh(["ldconfig"])
        sh(["systemctl", "restart", "dovecot"])
        shutil.rmtree(w, ignore_errors=True)


run_scenario("zstd-usr-local", "Zelf gebouwde libzstd 1.5.1 in /usr/local/lib (nieuwer dan de RPM-versie)", sc_zstd_local,
             start="geïnstalleerd")
run_scenario("rollback", "Rollback naar de referentiebuild", sc_rollback, start="geïnstalleerd")
run_scenario("rollback-herhaald", "Tweede keer terugzetten", sc_rollback_again, start=None)

# ---------------------------------------------------------------------------
# 4a. Het DirectAdmin-hulpprogramma maildirlock blijft werken
# provision.sh bouwt het uit de bron van het DirectAdmin-pakket
# (custombuild/configure/maildirlock/maildirlock.c) tegen de referentiebuild,
# zoals CustomBuild dat op de server doet. Hier: het blijft na installatie en
# rollback bit voor bit staan en werkt op de gepatchte bibliotheken.
DA_MAILDIRLOCK_BUILT = "/opt/da8/in/maildirlock-da"


def lock_cmd(md, secs):
    """Zoals dovecot_compress.sh: alleen stdout opvangen (de pid). Het
    achtergrondproces houdt stderr open; dat mag de aanroep niet ophouden."""
    p = subprocess.run(["doveadm", "exec", "maildirlock", md, str(secs)], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def maildirlock_works(sc, label):
    """Vergrendelen, concurrerend vergrendelen, time-out en vrijgeven, met
    een synthetische maildir, aangeroepen zoals scripts/dovecot_compress.sh
    van DirectAdmin dat doet (doveadm exec maildirlock <map> <seconden>)."""
    md = tempfile.mkdtemp(prefix="vmtest-maildir-")
    try:
        for d in ("cur", "new", "tmp"):
            os.mkdir(os.path.join(md, d))
        lock = os.path.join(md, "dovecot-uidlist.lock")
        rc, out = lock_cmd(md, 10)
        pid = out.strip()
        ok = rc == 0 and pid.isdigit() and os.path.exists("/proc/" + pid)
        sc.check(ok, "%s: vergrendeling gezet (rc %d, pid '%s')" % (label, rc, pid[:40]))
        if not ok:
            return
        sc.check(os.path.exists(lock), "%s: lockbestand aanwezig" % label)
        t0 = time.time()
        # file_dotlock_create rekent in hele seconden: een time-out van N s
        # geeft op na ongeveer N-1 tot N+1 s (gemeten: 1,2 tot 1,4 s bij 2 s,
        # in de referentie- en de gepatchte build gelijk).
        rc2, out2 = lock_cmd(md, 3)
        dt = time.time() - t0
        sc.check(rc2 != 0 and not out2.strip() and 1.5 <= dt <= 15,
                 "%s: tweede vergrendeling wacht en geeft op na de time-out (rc %d, %.1f s)" % (label, rc2, dt))
        os.kill(int(pid), signal.SIGTERM)
        for _ in range(50):
            if not os.path.exists("/proc/" + pid) or open("/proc/%s/stat" % pid).read().split()[2] == "Z":
                break
            time.sleep(0.1)
        sc.check(not os.path.exists("/proc/" + pid) or open("/proc/%s/stat" % pid).read().split()[2] == "Z",
                 "%s: proces stopt na SIGTERM" % label)
        sc.check(not os.path.exists(lock), "%s: lockbestand opgeruimd na vrijgave" % label)
        rc3, out3 = lock_cmd(md, 10)
        sc.check(rc3 == 0 and out3.strip().isdigit(), "%s: na vrijgave opnieuw te vergrendelen" % label)
        if out3.strip().isdigit():
            os.kill(int(out3.strip()), signal.SIGTERM)
            time.sleep(1)
        sc.check(not os.path.exists(lock), "%s: opnieuw vrijgegeven" % label)
        rc4, out4 = sh("journalctl -u dovecot --since '-5 min' --no-pager | grep -ciE 'panic|fatal|signal 11'")
        sc.check(out4.strip() in ("", "0"), "%s: geen panic of crash in het journaal" % label)
    finally:
        shutil.rmtree(md, ignore_errors=True)


def sc_da_maildirlock(sc):
    sc.check(os.path.isfile(DA_MAILDIRLOCK_BUILT), "maildirlock uit de DirectAdmin-bron gebouwd tegen de referentiebuild")
    sh(["install", "-o", "root", "-g", "root", "-m", "755", DA_MAILDIRLOCK_BUILT, FOREIGN_PROG], check=True)
    rc, dyn = sh(["readelf", "-d", FOREIGN_PROG])
    sc.check("Library rpath: [%s]" % LIBDIR in dyn, "RPATH %s, zoals bij het programma van CustomBuild" % LIBDIR)
    try:
        ok, why = sh_profile()
        sc.check(ok, "profiel van het DirectAdmin-programma klopt: %s" % why)
        h0 = sha256_of(FOREIGN_PROG)
        base = dovecot_manifest()
        maildirlock_works(sc, "referentiebuild")
        rc, out, st = preflight_status()
        sc.check(st.get("modules") in ("PASS", "INFO") and st.get("da-hulpprogramma") == "WARNING",
                 "preflight: geen FAIL op vreemde code, wel een toelichting (modules %s, hulpprogramma %s)"
                 % (st.get("modules"), st.get("da-hulpprogramma")))
        rc, out2 = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                          "--allow-warnings", *TEST_ACCOUNT)
        sc.check(rc == 0 and version() == NEW_VERSION, "installatie geslaagd met maildirlock op de server (rc %d)" % rc)
        sc.check(sha256_of(FOREIGN_PROG) == h0, "maildirlock niet aangeraakt door de installatie")
        rc, ldd = sh(["ldd", "-r", FOREIGN_PROG])
        sc.check(rc == 0 and "undefined symbol" not in ldd and "/usr/lib64/dovecot/libdovecot.so.0" in ldd,
                 "alle symbolen gevonden in de gepatchte bibliotheken")
        maildirlock_works(sc, "gepatchte build")
        rc, out3 = installed_script("rollback-da8-security.sh", "--apply", "--yes", *TEST_ACCOUNT)
        sc.check(rc == 0, "rollback geslaagd (rc %d)" % rc)
        restored(sc, "rollback", base=base)
        sc.check(sha256_of(FOREIGN_PROG) == h0, "maildirlock na de rollback ongewijzigd")
        maildirlock_works(sc, "na rollback")
    finally:
        if os.path.lexists(FOREIGN_PROG):
            os.unlink(FOREIGN_PROG)
    return out + "\n" + out2 + "\n" + out3


def sh_profile():
    """De profieltoets uit de deploy-scripts van het artifact op het
    geplaatste programma."""
    rc, out = sh(["/usr/libexec/platform-python", "-I", "-c",
                  "import sys; sys.path.insert(0, %r); from da8 import inventory as i; "
                  "ok, why = i.da_helper_check('usr/libexec/dovecot/maildirlock'); print(why); sys.exit(0 if ok else 1)"
                  % DEPLOY])
    return rc == 0, out.strip()[:400]


run_scenario("da-maildirlock", "DirectAdmin-hulpprogramma maildirlock: profiel, vergrendeling, installatie en "
             "rollback", sc_da_maildirlock)

# ---------------------------------------------------------------------------
# 4b. De omschakeling loopt door als de terminal wegvalt; het terugzetten
#     laat zich niet afbreken; starts van buitenaf krijgen geen halve set


def sc_terminal_lost(sc):
    """De SSH-verbinding valt weg midden in het vervangen: de terminal
    verdwijnt (SIGHUP, schrijven geeft EIO). De installatie loopt door en
    eindigt gecontroleerd; de afloop staat in het logboek."""
    rc, seen, closed = run_in_pty(install_cmd("--observe", "5", *TEST_ACCOUNT), master_gone)
    sc.check(closed is not None, "terminal gesloten terwijl de programma's waren weggehaald")
    sc.check(rc == 0, "de installatie loopt door en eindigt met exitcode 0 (kreeg %d)" % rc)
    st = state()
    sc.check(st.get("status") == "geïnstalleerd" and version() == NEW_VERSION and active(),
             "geïnstalleerd en actief: %s, status '%s'" % (version(), st.get("status")))
    sc.check("GEÏNSTALLEERD" not in seen, "de terminal heeft de afloop niet meer ontvangen (controle van de test zelf)")
    logf = os.path.join(st.get("back-up", ""), "installatie.log")
    text = open(logf, encoding="utf-8", errors="replace").read() if os.path.isfile(logf) else ""
    sc.check("GEÏNSTALLEERD" in text and "Gezondheidscontrole na installatie" in text,
             "het logboek %s bevat de volledige afloop" % logf)
    sc.check(re.search(r"ontvangen signalen \(genegeerd\): .*SIGHUP", text) is not None,
             "het logboek meldt het genegeerde SIGHUP")
    # Daarna terugzetten, terwijl er signalen binnenkomen.
    rc2, out2, fired = run_trigger(rollback_cmd(*TEST_ACCOUNT), master_gone,
                                   lambda p: [p.send_signal(x) for x in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)])
    sc.check(fired is not None and rc2 == 0,
             "het terugzetten wordt afgemaakt ondanks SIGINT, SIGTERM en SIGHUP halverwege (rc %d)" % rc2)
    m = re.search(r"ontvangen signalen \(genegeerd\): (.*)", out2)
    sc.check(m is not None and all(x in m.group(1) for x in ("SIGINT", "SIGTERM", "SIGHUP")),
             "de drie genegeerde signalen worden gemeld (%s)" % (m.group(1) if m else "geen melding"))
    restored(sc, "rollback met signalen")
    return "--- terminal ---\n" + seen + "\n--- logboek ---\n" + text + "\n--- rollback ---\n" + out2


def start_loop(p):
    """Zoals een servicebewaking, maar veel vaker: blijft 'systemctl start
    dovecot' geven zolang het script loopt."""
    subprocess.Popen(["bash", "-c", "while kill -0 %d 2>/dev/null; do systemctl start dovecot >/dev/null 2>&1; "
                                    "sleep 0.05; done" % p.pid], start_new_session=True)


def sc_outside_starts(sc):
    """Terwijl de programma's zijn weggehaald, probeert iets anders Dovecot
    steeds te starten. Dat mislukt (er is niets te starten) en mag de eigen
    start daarna niet blokkeren."""
    t0 = time.time()
    rc, out, fired = run_trigger(install_cmd("--observe", "5", *TEST_ACCOUNT), master_gone, start_loop)
    n = exec_failures(t0)
    sc.check(fired is not None and n > 0, "starts van buitenaf mislukten terwijl het masterprogramma ontbrak (%d keer)" % n)
    sc.check(rc == 0 and version() == NEW_VERSION and active(), "installatie geslaagd (rc %d), draait %s" % (rc, version()))
    rc1, mon = installed_script("monitor-da8-security.sh")
    sc.check(rc1 in (0, 1) and not re.search(r'(?m)^\[FAIL', mon), "bewaking: alle bestanden gelijk aan het artifact")
    t1 = time.time()
    rc2, out2, fired2 = run_trigger(rollback_cmd(*TEST_ACCOUNT), master_gone, start_loop)
    n2 = exec_failures(t1)
    sc.check(fired2 is not None and n2 > 0, "ook tijdens het terugzetten mislukten de starts van buitenaf (%d keer)" % n2)
    sc.check(rc2 == 0, "rollback geslaagd (rc %d)" % rc2)
    restored(sc, "rollback met starts van buitenaf")
    return out + "\n" + out2


def sc_restart_in_gap(sc):
    """Precies tussen het stoppen en het weghalen van de programma's start
    iets anders Dovecot opnieuw (met de oude, nog complete set). De
    installatie moet dat zien en opnieuw stoppen voordat er iets wordt
    vervangen. strace houdt het script 8 seconden op bij het weghalen van het
    masterprogramma, zodat de start precies in dat gat valt."""
    def in_gap(p):
        return state().get("status") == "omschakelen" and held_in(p, "unlink")

    def start(p):
        sh(["systemctl", "start", "dovecot"], timeout=120)
    rc, out, fired = run_trigger(strace(MASTER, UNLINK, "delay_enter=8000000",
                                        install_cmd("--observe", "5", *TEST_ACCOUNT)), in_gap, start)
    sc.check(fired is not None, "Dovecot van buitenaf gestart tussen het stoppen en het weghalen van de programma's")
    sc.check("opnieuw gestart (door iets anders dan dit script)" in out, "de installatie ziet de start en stopt opnieuw")
    sc.check(rc == 0 and version() == NEW_VERSION and active(), "installatie geslaagd (rc %d), draait %s" % (rc, version()))
    rc1, pre, st = preflight_status()
    sc.check(st.get("processen") == "PASS", "geen processen meer van de oude build (controle %s)" % st.get("processen"))
    rc2, out2 = installed_script("rollback-da8-security.sh", "--apply", "--yes", *TEST_ACCOUNT)
    sc.check(rc2 == 0, "rollback geslaagd (rc %d)" % rc2)
    restored(sc, "rollback")
    return out + "\n" + out2


run_scenario("terminal-weg", "SSH-verbinding valt weg tijdens het vervangen; daarna terugzetten met signalen",
             sc_terminal_lost)
run_scenario("starts-van-buitenaf", "Iets anders probeert Dovecot te starten tijdens installatie en rollback",
             sc_outside_starts, kind="gesimuleerd")
run_scenario("herstart-in-het-gat", "Dovecot van buitenaf gestart tussen het stoppen en het weghalen van de programma's",
             sc_restart_in_gap, kind="gesimuleerd")

# ---------------------------------------------------------------------------
# 5. CustomBuild overschrijft de build; rollback die zelf mislukt


def sc_overwrite(sc):
    rc, out = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                     "--allow-warnings", "--observe", "5")
    sc.check(rc == 0 and version() == NEW_VERSION, "opnieuw geïnstalleerd (rc %d)" % rc)
    # Wat 'da build dovecot' zou doen: de ongepatchte build over de bestanden
    # heen installeren en Dovecot herstarten.
    sh("tar -xzf /opt/da8/in/stage-vanilla.tar.gz -C / --strip-components=1 --no-overwrite-dir stage && ldconfig "
       "&& systemctl restart dovecot", check=True)
    time.sleep(3)
    rc2, out2 = installed_script("monitor-da8-security.sh", "--syslog")
    sc.check(rc2 == 4 and "overschreven" in out2, "bewaking meldt dat de build is overschreven (rc %d)" % rc2)
    rc3, j = sh("journalctl -t da8-security --since -5min --no-pager")
    sc.check("overschreven" in j, "melding ook in syslog (mail.warning)")
    return out + "\n" + out2


def sc_rollback_fails(sc):
    # Uitgangspunt is de door 'CustomBuild' overschreven toestand: andere
    # bestanden (en SELinux-labels) dan aan het begin van de VM. Een rollback
    # hoort precies die toestand terug te zetten.
    before = dovecot_manifest()
    flag = os.path.join(WORK, "blokkeer-start")
    hook = 'if [ -e %s ]; then echo "vmtest: start geblokkeerd" >&2; exit 1; fi' % flag
    with StartHook(hook):
        rc, out = sh(install_cmd("--observe", "5"), timeout=1800)
        sc.check(rc == 0, "opnieuw geïnstalleerd vanaf de overschreven toestand (rc %d)" % rc)
        # a. Beschadigde back-up: het terugzetten weigert en verandert niets.
        arch = os.path.join(state().get("back-up", ""), "files.tar.gz")
        data = bytearray(open(arch, "rb").read())
        keep = bytes(data)
        data[len(data) // 2] ^= 0x55
        open(arch, "wb").write(bytes(data))
        pid = master_pid()
        try:
            rc, out1 = installed_script("rollback-da8-security.sh", "--apply", "--yes")
        finally:
            open(arch, "wb").write(keep)
        sc.check(rc == 2 and "beschadigd" in out1 and "Er is niets gewijzigd" in out1,
                 "beschadigde back-up: rollback weigert met een verwijzing naar de volgende herstelstap (rc %d)" % rc)
        sc.check(master_pid() == pid and version() == NEW_VERSION and active(),
                 "de nieuwe build draait ongestoord door")
        # b. Het terugzetten zelf lukt, maar Dovecot start daarna niet.
        open(flag, "w").close()
        try:
            rc, out2 = installed_script("rollback-da8-security.sh", "--apply", "--yes")
        finally:
            os.unlink(flag)
        sc.check(rc == 4, "rollback mislukt en meldt dat (exitcode 4, kreeg %d)" % rc)
        sc.check("KRITIEK" in out2 and "Handmatig ingrijpen" in out2, "duidelijke kritieke melding met instructies")
        sc.check(state().get("status") == "rollback-mislukt", "status 'rollback-mislukt'")
        rc, pre = script("preflight-da8.sh")
        sc.check(rc == 2 and "niet afgerond" in pre, "preflight blokkeert zolang de rollback niet is afgerond")
        # c. Oorzaak weg: een nieuwe rollback maakt het af.
        rc, out3 = installed_script("rollback-da8-security.sh", "--apply", "--yes")
        sc.check(rc == 0, "nieuwe rollback na het verhelpen van de oorzaak geslaagd (rc %d)" % rc)
    restored(sc, "herstelde rollback", base=before)
    return "\n".join((out, out1, out2, out3))


run_scenario("custombuild-overschrijft", "CustomBuild installeert de ongepatchte build opnieuw", sc_overwrite,
             kind="gesimuleerd")
run_scenario("rollback-mislukt", "Beschadigde back-up, en een rollback die zelf mislukt en daarna wordt hersteld",
             sc_rollback_fails, kind="gesimuleerd", start=None)

# ---------------------------------------------------------------------------
# 6. Stroomuitval in vier fasen. De VM wordt zonder sync en zonder afsluiten
#    herstart (sysrq 'b'): wat niet met fsync is vastgelegd, kan weg zijn.
#    Elke fase bestaat uit 'stroom-voor' (voorbereiden en uitschakelen) en,
#    na de herstart, 'stroom-na' (controleren en herstellen).

POWER = {
    "voorbereiden": "Stroomuitval tijdens het klaarzetten van de nieuwe bestanden (vóór de omschakeling)",
    "omschakelen": "Stroomuitval halverwege het vervangen van bestanden",
    "na-installatie": "Stroomuitval direct na een geslaagde installatie",
    "terugzetten": "Stroomuitval halverwege het terugzetten",
}
RESULT_JSON = os.path.join(OUT, "resultaat.json")


def boot_id():
    return open("/proc/sys/kernel/random/boot_id").read().strip()


def power_off_now(p=None):
    """Direct herstarten zonder sync. Bewust geen fsync vlak hiervoor: dat
    zou ook de openstaande wijzigingen van het script vastleggen."""
    log("    stroomuitval: sysrq b")
    with open("/proc/sysrq-trigger", "w") as f:
        f.write("b")
    time.sleep(60)


POWER_BASE = os.path.join(WORK, "stroom-basis.json")


def inode(path):
    try:
        return os.lstat(path).st_ino
    except OSError:
        return None


def power_base():
    """De toestand van de Dovecot-bestanden vlak voor de eerste stroomuitval.
    Dat is niet de uitgangssituatie van de VM: het hoofddeel eindigt met de
    door 'CustomBuild' overschreven build (andere labels, en de bestanden die
    alleen de nieuwe build heeft staan er nog)."""
    try:
        return json.load(open(POWER_BASE, encoding="utf-8"))["S"]
    except (IOError, OSError, ValueError, KeyError):
        return S0


def power_before(case):
    attach = None
    if case == "terugzetten":
        if not (version() == NEW_VERSION and state().get("status") == "geïnstalleerd"):
            log("    de nieuwe build is niet geïnstalleerd (versie %s, status '%s'); geen stroomuitval opgewekt"
                % (version(), state().get("status")))
            return 1
    else:
        if not at_reference():
            log("    LET OP: de VM staat niet in de uitgangstoestand (versie %s, status '%s'); eerst terugzetten"
                % (version(), state().get("status")))
            rc, out = sh(rollback_cmd(), timeout=1800)
            if not at_reference():
                log("    uitgangstoestand niet hersteld (rc %d); geen stroomuitval opgewekt" % rc)
                log(out[-3000:])
                return 1
        if not os.path.exists(POWER_BASE):
            durable_write(POWER_BASE, json.dumps({"S": dovecot_manifest()}))
    marker = os.path.join(WORK, "stroom-%s.json" % case)
    durable_write(marker, json.dumps({"boot_id": boot_id(), "geval": case}))
    LOG.flush()
    os.sync()
    off = power_off_now
    if case == "voorbereiden":
        # Zodra de eerste tijdelijke bestanden in de bibliotheekmap staan.
        cmd, cond, after = install_cmd(), (lambda p: bool(glob.glob(LIBDIR + "/.da8new.*"))), 0.2
    elif case == "omschakelen":
        # strace houdt het script 15 s op bij een bibliotheek halverwege: een
        # deel van de bibliotheken is dan vervangen, niets daarvan is al met
        # fsync vastgelegd. Eén seconde later valt de stroom uit.
        cmd, cond, after = install_cmd(), (lambda p: master_gone() and held_in(p, "rename")), 1.0
        attach = (MIDDLE, RENAME, "delay_enter=15000000")

        def off_if_held(p=None):
            if not (ATTACH.get("gekoppeld") and held_in(p, "rename")):
                log("    het script wordt niet opgehouden bij de bibliotheek halverwege (strace gekoppeld: %s); "
                    "geen stroomuitval opgewekt" % ATTACH.get("gekoppeld"))
                return
            power_off_now()
        off = off_if_held
    elif case == "na-installatie":
        rc, out = sh(install_cmd("--observe", "5", *TEST_ACCOUNT), timeout=1800)
        if rc == 0:
            power_off_now()
        log("    installatie mislukt (rc %d); geen stroomuitval opgewekt" % rc)
        log(out[-3000:])
        return 1
    elif case == "terugzetten":
        # Midden in het terugpakken: zodra tar de bibliotheek halverwege heeft
        # vervangen (ander inodenummer). Een deel van de bestanden is dan
        # teruggezet, de rest nog niet, en niets is al met fsync vastgelegd.
        ino0 = inode(MIDDLE)
        cmd, cond, after = rollback_cmd(), (lambda p: master_gone() and inode(MIDDLE) not in (None, ino0)), 0.0
    else:
        raise SystemExit("onbekend geval: %s" % case)
    rc, out, fired = run_trigger(cmd, cond, off, after=after, timeout=900, attach=attach)
    log("    het moment voor de stroomuitval is niet bereikt (rc %d)" % rc)
    log(out[-3000:])
    return 1


def wait_boot(want_active):
    """Wacht tot systemd klaar is met opstarten (en Dovecot, waar dat hoort)."""
    t_end = time.time() + 180
    while time.time() < t_end:
        st = sh(["systemctl", "is-system-running"])[1].strip()
        if st in ("running", "degraded") and (not want_active or active()):
            return st
        time.sleep(2)
    return sh(["systemctl", "is-system-running"])[1].strip()


def recover(sc, outs):
    """De vaste herstelstap na een stroomuitval: het bewaarde rollback-script."""
    path = os.path.join(STATE, "deploy", "rollback-da8-security.sh")
    sc.check(os.path.isfile(path), "het rollback-script staat duurzaam op de server (%s)" % path)
    rc, out = sh([path, "--apply", "--yes", *TEST_ACCOUNT], timeout=1800)
    outs.append(out)
    return rc, out


def power_after(case):
    sc = Scenario("stroom-" + case, POWER[case], "gesimuleerd")
    log("")
    log("=== %s: %s" % (sc.sid, sc.title))
    t0, outs = time.time(), []
    LOG_OFFSETS.clear()
    LOG_OFFSETS.update(log_offsets())
    try:
        info = json.load(open(os.path.join(WORK, "stroom-%s.json" % case), encoding="utf-8"))
        base = power_base()
        sc.check(boot_id() != info["boot_id"], "de VM is hard herstart (ander boot-id)")
        booted = wait_boot(case in ("voorbereiden", "na-installatie"))
        st = state()
        log("    systemd na de herstart: %s; status '%s'; masterprogramma %s" % (
            booted, st.get("status"), "aanwezig" if os.path.lexists(MASTER) else "ontbreekt"))
        if case == "voorbereiden":
            sc.check(st.get("status") == "voorbereiden" and not st.get("omgeschakeld"),
                     "status 'voorbereiden' duurzaam vastgelegd (%s)" % st.get("status"))
            sc.check(active() and version() == REF_VERSION, "Dovecot is bij het opstarten gestart met de oude build")
            d = fl.diff_manifest(base, fl.manifest(sorted(base)))
            sc.check(not d, "geen enkel Dovecot-bestand vervangen %s" % ["%s: %s" % x for x in d[:5]])
            pid = master_pid()
            rc2, out2 = script("preflight-da8.sh")
            outs.append(out2)
            sc.check(rc2 == 2 and "niet afgerond" in out2, "preflight blokkeert: vorige poging niet afgerond")
            rc, out = recover(sc, outs)
            sc.check(rc == 0 and "vóór het omschakelen afgebroken" in out, "rollback ruimt alleen op (rc %d)" % rc)
            sc.check(master_pid() == pid, "Dovecot daarbij niet herstart")
            stray = fl.find_stray_temps(TEMP_DIRS) + glob.glob(os.path.join(STATE, "staging-*"))
            sc.check(not stray, "tijdelijke bestanden en het uitgepakte artifact opgeruimd %s" % stray[:5])
            restored(sc, "opruimen", base=base)
        elif case == "omschakelen":
            sc.check(st.get("status") == "omschakelen" and st.get("omgeschakeld") is True,
                     "status 'omschakelen' duurzaam vastgelegd (%s)" % st.get("status"))
            sc.check(not os.path.lexists(MASTER), "het masterprogramma ontbreekt: bij het opstarten kon niets een "
                                                  "half vervangen set starten")
            new, old = never_mixed(sc)
            log("    op schijf na de stroomuitval: %d nieuw, %d oud van %d gewijzigde bestanden" % (new, old, len(CHANGED)))
            rc2, out2 = script("preflight-da8.sh")
            outs.append(out2)
            sc.check(rc2 == 2 and "niet afgerond" in out2, "preflight blokkeert: vorige poging niet afgerond")
            rc, out = recover(sc, outs)
            sc.check(rc == 0, "rollback na de herstart geslaagd (rc %d)" % rc)
            restored(sc, "rollback na stroomuitval", base=base)
        elif case == "na-installatie":
            sc.check(st.get("status") == "geïnstalleerd", "status 'geïnstalleerd' duurzaam vastgelegd (%s)" % st.get("status"))
            sc.check(active() and version() == NEW_VERSION, "na de herstart draait de nieuwe build (%s)" % version())
            live = fl.manifest(ARTO.files)
            bad = [r for r in ARTO.files if not dinst._matches(live.get(r), ARTO, r)]
            sc.check(not bad, "elk bestand op schijf is gelijk aan het artifact %s" % bad[:5])
            rc, mon = installed_script("monitor-da8-security.sh")
            outs.append(mon)
            sc.check(rc in (0, 1) and not re.search(r'(?m)^\[FAIL', mon), "bewaking zonder fouten (rc %d)" % rc)
            try:
                sc.check(True, mail_check())
            except Exception as e:  # noqa
                sc.check(False, "maildienst na de herstart: %s" % e)
            d = diff(P0, protected_manifest())
            sc.check(not d, "configuratie, certificaten en maildata ongewijzigd " + "; ".join(d))
        elif case == "terugzetten":
            sc.check(st.get("status") == "terugzetten", "status 'terugzetten' duurzaam vastgelegd (%s)" % st.get("status"))
            sc.check(not os.path.lexists(MASTER), "het masterprogramma ontbreekt: bij het opstarten kon niets een "
                                                  "half teruggezette set starten")
            new, old = never_mixed(sc)
            log("    op schijf na de stroomuitval: %d nieuw, %d oud van %d gewijzigde bestanden" % (new, old, len(CHANGED)))
            rc, out = recover(sc, outs)
            sc.check(rc == 0, "rollback na de herstart geslaagd (rc %d)" % rc)
            restored(sc, "rollback na stroomuitval", base=base)
            d = fl.diff_manifest(CAROL0, fl.manifest(sorted(CAROL0)))
            sc.check(not d, "bestaande mailbox bit voor bit gelijk na alle stroomuitvallen (%d bestanden)" % len(CAROL0))
    except Exception as e:  # noqa
        import traceback
        sc.check(False, "uitzondering: %s: %s" % (type(e).__name__, e))
        outs.append(traceback.format_exc())
        log(outs[-1])
    sc.done(t0, "\n".join(outs))


def load_results():
    try:
        return json.load(open(RESULT_JSON, encoding="utf-8")).get("scenarios", [])
    except (IOError, OSError, ValueError):
        return []


def write_results(results):
    ok = bool(results) and all(r["status"] == "PASS" for r in results)
    summary = {"job": "vm-installatie", "ok": ok, "artifact": os.path.basename(ART), "sha256": SHA,
               "nieuwe_versie": NEW_VERSION, "referentieversie": REF_VERSION,
               "omgeving": {"os": open("/etc/almalinux-release").read().strip(), "systemd": True,
                            "selinux": sh(["getenforce"])[1].strip(), "kernel": os.uname().release},
               "functioneel_referentie": {"geslaagd": len(BASE_PASS), "mislukt": BASE_FAIL},
               "scenarios": results}
    durable_write(RESULT_JSON, json.dumps(summary, indent=1, ensure_ascii=False))
    md = ["# Installatie, rollback en foutscenario's in een AlmaLinux 8-VM\n\n"]
    md.append("Omgeving: %s, systemd, SELinux %s, DirectAdmin 2.4-configuratie, referentiebuild %s; "
              "artifact `%s` (sha256 `%s`).\n\n" % (summary["omgeving"]["os"], summary["omgeving"]["selinux"],
                                                     REF_VERSION, os.path.basename(ART), SHA))
    md.append("| Scenario | Soort | Resultaat | Controles | Duur |\n|---|---|---|---|---|\n")
    for r in results:
        bad = [c["wat"] for c in r["controles"] if not c["ok"]]
        md.append("| %s | %s | %s | %d/%d%s | %.0f s |\n" % (
            r["titel"], r["soort"], r["status"], sum(1 for c in r["controles"] if c["ok"]), len(r["controles"]),
            ("; mislukt: " + "; ".join(bad))[:400].replace("|", "/") if bad else "", r["duur_s"]))
    md.append("\n'Gesimuleerd' betekent dat de fout of het tijdstip van buitenaf is opgewekt: met strace (fout, "
              "vertraging of SIGKILL bij één systeemaanroep), een tijdelijke systemd-drop-in, een proces dat op het "
              "juiste moment start, nagebootst CustomBuild-gedrag of sysrq. De scripts en Dovecot zelf zijn echt en "
              "bevatten geen testhaken.\n")
    durable_write(os.path.join(OUT, "resultaat.md"), "".join(md))
    return ok


if MODE == "hoofd":
    ok = write_results(RESULTS)
    log("")
    log("TUSSENSTAND: %s (%d scenario's, %d mislukt)" % ("PASS" if ok else "FAIL", len(RESULTS),
                                                        sum(1 for r in RESULTS if r["status"] != "PASS")))
    sys.exit(0 if ok else 1)
elif MODE == "stroom-voor":
    sys.exit(power_before(CASE))
elif MODE == "stroom-na":
    power_after(CASE)
    ok = write_results(load_results() + RESULTS)
    sys.exit(0 if RESULTS and RESULTS[-1]["status"] == "PASS" else 1)
elif MODE == "afronden":
    results = load_results()
    missing = [c for c in POWER if not any(r["id"] == "stroom-" + c for r in results)]
    for c in missing:
        results.append({"id": "stroom-" + c, "titel": POWER[c], "soort": "gesimuleerd", "status": "FAIL",
                        "controles": [{"ok": False, "wat": "niet uitgevoerd"}], "duur_s": 0})
    ok = write_results(results)
    log("")
    log("TOTAAL: %s (%d scenario's, %d mislukt)" % ("PASS" if ok else "FAIL", len(results),
                                                   sum(1 for r in results if r["status"] != "PASS")))
    sys.exit(0 if ok else 1)
else:
    raise SystemExit("onbekende fase: %s" % MODE)
