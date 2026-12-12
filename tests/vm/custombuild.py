# -*- coding: utf-8 -*-
"""Herstel via CustomBuild (docs/rollback.md, stap 3), uitgevoerd als root in
de tijdelijke test-VM (tests/vm/provision.sh heeft daar een DirectAdmin-
achtige server met de referentiebuild ingericht).

Gebruik: platform-python -I -B custombuild.py <artifact.tar.gz> <uitvoermap>

De opdrachten komen letterlijk uit docs/rollback.md. Elk blok dat daar met
<!-- test: naam --> is gemarkeerd, wordt regel voor regel uitgevoerd zoals een
beheerder de regels in een root-shell plakt: een interactieve bash met de
aliassen die root op AlmaLinux standaard heeft (rm -i, cp -i, mv -i). Wijkt
de documentatie af van wat hier is getest, dan faalt deze test.

Verloop:
  1. uitgangssituatie: de referentiebuild draait; bronarchieven in de cache;
  2. custom_versions.txt vastzetten en terugzetten in vier uitgangssituaties;
  3. controle van de bronarchieven, ook beschadigd en ontbrekend;
  4. de patches van DirectAdmin op proef toepassen op de bron van 2.4.1-4;
  5. de gepatchte build installeren; de back-up onbruikbaar maken: de
     rollback weigert en verwijst naar deze herstelstap;
  6. variant 3b: de originele Dovecot en Pigeonhole compileren uit de cache
     met de patch en de configure-opties van DirectAdmin en in een aparte
     map installeren, terwijl de gepatchte build doordraait; daarna de
     controles vooraf en de omschakeling;
  7. de controles uit de documentatie en onafhankelijke controles van het
     resultaat tegen de referentiebuild van de CI;
  8. instellingen terugzetten, de installatie afsluiten, en daarna een
     nieuwe preflight, installatie en rollback op de herstelde server;
  9. benadering van 3a: een rechtstreekse 'make install' van dezelfde
     herbouw over een nieuwe installatie van de gepatchte build.

NIET getest: wat 'da build dovecot' zelf doet. De buildlogica van CustomBuild
zit in het programma van DirectAdmin; dat wordt hier niet uitgevoerd en niet
ingezien (licentie). Zie de tabel in docs/rollback.md."""
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time

ART = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
REPO = "/opt/da8/repo"
IN = "/opt/da8/in"
WORK = "/opt/da8/work-cb"
STATE = "/var/lib/da8-security"
CB = "/usr/local/directadmin/custombuild"
CACHE = CB + "/cache"
CV = CB + "/custom_versions.txt"
H = "/root/da8-herstel"
ADMIN_DIR = "/root/da8"
DOC = os.path.join(REPO, "docs/rollback.md")
SHA = open(ART + ".sha256").read().split()[0]
TEST_ACCOUNT = ["--test-account", "da8test@example.test", "--test-password-file", "/root/da8test.pass"]
CARS = "/home/da-owner/imap/example.test/carol"
PROTECTED = ["/etc/dovecot", "/etc/virtual", "/etc/pam.d/dovecot", "/etc/exim.cert", "/etc/exim.key",
             "/etc/systemd/system/dovecot.service", CARS]
ARCHIVES = ("dovecot-2.4.1-4.tar.gz", "dovecot-pigeonhole-2.4.1-4.tar.gz")

os.makedirs(OUT, exist_ok=True)
if os.path.exists(WORK):
    shutil.rmtree(WORK)
os.makedirs(WORK)
LOG = open(os.path.join(OUT, "custombuild-log.txt"), "w", encoding="utf-8")
STEPS = []
TIMES = {}


def log(msg):
    print(msg, flush=True)
    LOG.write(msg + "\n")
    LOG.flush()


def sh(cmd, env=None, timeout=900, cwd=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, shell=isinstance(cmd, str), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=e, timeout=timeout, cwd=cwd)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class Step(object):
    def __init__(self, sid, title):
        self.sid, self.title, self.checks, self.t0 = sid, title, [], time.time()
        log("")
        log("=== %s: %s" % (sid, title))

    def check(self, ok, what):
        self.checks.append((bool(ok), what))
        log("    [%s] %s" % ("ok" if ok else "FOUT", what))
        return ok

    def ok(self):
        return all(c[0] for c in self.checks)

    def done(self):
        ok = all(c[0] for c in self.checks) and bool(self.checks)
        STEPS.append({"id": self.sid, "titel": self.title, "status": "PASS" if ok else "FAIL",
                      "controles": [{"ok": c[0], "wat": c[1]} for c in self.checks],
                      "duur_s": round(time.time() - self.t0, 1)})
        log("==> %s: %s (%.0f s)" % (self.sid, "PASS" if ok else "FAIL", time.time() - self.t0))
        return ok


def step(sid, title, fn):
    st = Step(sid, title)
    try:
        fn(st)
    except Exception as e:  # noqa: B902 - elke fout telt als mislukte stap
        import traceback
        st.check(False, "uitzondering: %s: %s" % (type(e).__name__, e))
        log(traceback.format_exc())
    return st.done()


# --- de gedocumenteerde opdrachten -----------------------------------------
def doc_blocks():
    blocks, name, inside = {}, None, False
    for line in open(DOC, encoding="utf-8").read().splitlines():
        m = re.match(r'^<!-- test: ([a-z0-9-]+) -->$', line.strip())
        if m and not inside:
            name = m.group(1)
            continue
        if inside:
            if line.startswith("```"):
                inside, name = False, None
            else:
                blocks[name].append(line)
        elif name:
            if line.startswith("```"):
                inside = True
                blocks[name] = []
            elif line.strip():
                name = None
    return blocks


BLOCKS = doc_blocks()
# Een root-shell zoals op AlmaLinux 8 (pakket rootfiles): deze aliassen maken
# rm, cp en mv interactief. Een opdracht uit de documentatie die daar niet
# tegen kan, blijft hier hangen op een vraag en mislukt dus.
RC = os.path.join(WORK, "rootrc")
with open(RC, "w") as _f:
    _f.write("alias rm='rm -i'\nalias cp='cp -i'\nalias mv='mv -i'\n")
# Meldingen van een interactieve bash zonder terminal; geen uitvoer van de
# opdracht zelf.
NOISE = re.compile(r'^bash: (cannot set terminal process group|no job control in this shell'
                   r'|\[\d+: \d+ \(\d+\)\] tcsetattr: )')


def paste(line, timeout=3600):
    """Voert één regel uit zoals geplakt in een interactieve root-shell."""
    rc, out = sh(["bash", "--rcfile", RC, "-i", "-c", line], env={"HOME": "/root", "LANG": "C.UTF-8"},
                 timeout=timeout, cwd="/root")
    out = "\n".join(l for l in out.splitlines() if not NOISE.match(l))
    return rc, out


def run_doc(name, timeout=3600, quiet=False):
    """Voert een gemarkeerd blok uit. Geeft [(regel, exitcode, uitvoer, duur)]."""
    res = []
    for line in BLOCKS[name]:
        if not line.strip():
            continue
        t = time.time()
        rc, out = paste(line, timeout)
        res.append((line, rc, out, time.time() - t))
        if not quiet:
            log("    $ %s" % (line if len(line) <= 150 else line[:147] + "..."))
            shown = out.strip().splitlines()
            for l in shown[-8:]:
                log("      | " + l[:220])
            log("      (exitcode %d, %.0f s%s)" % (rc, time.time() - t,
                                                  ", %d regels uitvoer" % len(shown) if len(shown) > 8 else ""))
    return res


def lines(out):
    return [l for l in out.strip().splitlines() if l.strip()]


# --- het artifact en de scripts, zoals een beheerder ze neerzet -------------
with tarfile.open(ART, "r:gz") as _tf:
    TOP = _tf.getmembers()[0].name.split("/")[0]
os.makedirs(ADMIN_DIR, exist_ok=True)
ADMIN_ART = os.path.join(ADMIN_DIR, os.path.basename(ART))
shutil.copy2(ART, ADMIN_ART)
shutil.copy2(ART + ".sha256", ADMIN_ART + ".sha256")
sh(["tar", "-xzf", ADMIN_ART, "-C", ADMIN_DIR, TOP + "/deploy", TOP + "/artifact.json"])
DEPLOY = os.path.join(ADMIN_DIR, TOP, "deploy")
META = json.load(open(os.path.join(ADMIN_DIR, TOP, "artifact.json"), encoding="utf-8"))
NEW_VERSION = META["versie"]
REF_VERSION = META["referentieversies"][0]
sys.path.insert(0, DEPLOY)
from da8 import files as fl  # noqa: E402
from da8 import install as dinst  # noqa: E402
from da8 import inventory as inv  # noqa: E402
from da8.artifact import Artifact  # noqa: E402

ARTO = Artifact(ADMIN_ART)
ARTO.verify_digest(SHA)
ARTO.scan()
ARTO.inspect()
INSTALL_CMD = [os.path.join(DEPLOY, "install-da8-security.sh"), "--artifact", ADMIN_ART, "--sha256", SHA, "--apply",
               "--yes", "--allow-warnings"] + TEST_ACCOUNT
CODE_PATHS = ("/usr/sbin/dovecot /usr/bin/doveadm /usr/bin/doveconf /usr/bin/dovecot-sysreport "
              "/usr/bin/sieve* /usr/lib64/dovecot /usr/libexec/dovecot")


def version():
    """Versie van het masterprogramma, of None als het ontbreekt of niet start."""
    try:
        rc, out = sh(["/usr/sbin/dovecot", "--version"])
    except OSError:
        return None
    return out.strip() if rc == 0 else None


def active():
    return sh(["systemctl", "is-active", "dovecot"])[1].strip() == "active"


def master_pid():
    try:
        return int(open("/var/run/dovecot/master.pid").read().strip())
    except (IOError, OSError, ValueError):
        return None


def state():
    try:
        return json.load(open(os.path.join(STATE, "state.json"), encoding="utf-8"))
    except (IOError, OSError, ValueError):
        return {}


def tree(extra=()):
    """Alle paden van de Dovecot-installatie: wat er staat, plus wat het
    artifact zou plaatsen (ook handleidingen en dergelijke)."""
    return fl.manifest(sorted(set(dinst.live_tree_files()) | set(ARTO.files) | set(extra)))


def present(man):
    return dict((r, m) for r, m in man.items() if m is not None)


def elf_files(man):
    """De gecompileerde bestanden (programma's, bibliotheken en modules) in
    een manifest van aanwezige paden."""
    return [rel for rel in sorted(man) if man[rel]["type"] == "f" and inv.is_elf("/" + rel)]


def protected():
    """Configuratie, certificaten en de bestaande mailbox: de paden zelf en
    alles eronder."""
    rels = []
    for p in PROTECTED:
        if os.path.lexists(p):
            rels.append(p.lstrip("/"))
        if os.path.isdir(p) and not os.path.islink(p):
            for dp, dns, fns in os.walk(p):
                for n in fns + dns:
                    rels.append(os.path.relpath(os.path.join(dp, n), "/"))
    return fl.manifest(sorted(set(rels)))


def stage_members(path, prefix):
    """De bestanden en koppelingen in een stage-archief:
    {pad: (soort, rechten, doel, sha256)}. Een harde koppeling telt als het
    bestand waarnaar ze verwijst: zo staat ze na het uitpakken ook op schijf."""
    res, hard = {}, {}

    def strip(name):
        name = name[2:] if name.startswith("./") else name
        return name[len(prefix):] if name.startswith(prefix) else None

    with tarfile.open(path, "r:gz") as tf:
        for m in tf:
            rel = strip(m.name)
            if m.isdir() or rel is None:
                continue
            if m.issym():
                res[rel] = ("l", None, m.linkname, None)
            elif m.isreg():
                res[rel] = ("f", m.mode & 0o7777, None, hashlib.sha256(tf.extractfile(m).read()).hexdigest())
            elif m.islnk():
                hard[rel] = strip(m.linkname)
            else:
                res[rel] = ("o", m.mode & 0o7777, None, None)
    for rel, target in hard.items():
        res[rel] = res.get(target, ("o", None, target, None))
    return res


def pigeonhole_version(path="/usr/lib64/dovecot/libdovecot-sieve.so"):
    try:
        data = open(path, "rb").read()
    except (IOError, OSError):
        return None
    found = re.findall(rb"2\.4\.1-4 \([0-9a-f]*[^)\x00-\x1f\x7f-\xff]*\)", data)
    found = sorted(set(m.decode("ascii") for m in found))
    return "\n".join(found) or None


def build_options():
    try:
        return sh(["/usr/sbin/dovecot", "--build-options"])[1].strip()
    except OSError:
        return None


FUNC_OFFSETS = {}
LOG_FILES = ("/var/log/dovecot.log", "/var/log/dovecot-lmtp-errors.log", "/var/log/dovecot-sieve-errors.log")


def mark_logs():
    """De logcontrole van de functionele tests kijkt alleen naar wat hierna
    is gelogd."""
    FUNC_OFFSETS.clear()
    for lf in LOG_FILES:
        try:
            FUNC_OFFSETS[lf] = os.path.getsize(lf)
        except OSError:
            FUNC_OFFSETS[lf] = 0


def functional(label, expect_new):
    out = os.path.join(OUT, "functioneel-" + label)
    env = {"EXPECT_REVISION": META["revisie"]} if expect_new else {}
    env["DA8_LOG_OFFSETS"] = json.dumps(FUNC_OFFSETS)
    sh(["/usr/libexec/platform-python", "-I", os.path.join(REPO, "tests/functional/dovecot_tests.py"), out],
       env=env, timeout=1800)
    try:
        res = json.load(open(os.path.join(out, "functional-results.json"), encoding="utf-8"))
    except (IOError, OSError, ValueError):
        res = []
    passed = sorted(r["test"] for r in res if r["status"] == "PASS")
    failed = sorted(r["test"] for r in res if r["status"] != "PASS")
    log("    functioneel %s: %d geslaagd, %d mislukt %s" % (label, len(passed), len(failed), failed))
    return passed, failed


def imap_greets():
    try:
        s = socket.create_connection(("127.0.0.1", 143), 2)
        s.settimeout(2)
        ok = s.recv(64).startswith(b"* OK")
        s.close()
        return ok
    except (OSError, socket.error):
        return False


def wait_imap(seconds):
    end = time.time() + seconds
    while time.time() < end:
        if imap_greets():
            return True
        time.sleep(0.5)
    return False


class Probe(threading.Thread):
    """Meet hoe lang IMAP (poort 143) geen begroeting geeft."""

    def __init__(self):
        threading.Thread.__init__(self)
        self.daemon = True
        self.stop = threading.Event()
        self.samples = []

    def run(self):
        while not self.stop.is_set():
            t = time.time()
            self.samples.append((t, imap_greets()))
            self.stop.wait(0.1)

    def finish(self):
        time.sleep(2)
        self.stop.set()
        self.join(10)
        bad = [t for t, ok in self.samples if not ok]
        if not bad:
            return 0.0
        after = [t for t, ok in self.samples if ok and t > bad[-1]]
        return round((after[0] if after else self.samples[-1][0]) - bad[0], 1)


def stale_processes():
    """Dovecot-processen waarvan het programma of een eigen bibliotheek op
    schijf is vervangen."""
    return [p for p in inv.dovecot_processes() if p[2]]


def tail_logs(names, n=25):
    for name in names:
        p = os.path.join(H, name + ".log")
        if os.path.exists(p):
            log("    --- einde van %s.log ---" % name)
            for l in open(p, encoding="utf-8", errors="replace").read().splitlines()[-n:]:
                log("    | " + l[:300])


def label(m):
    x = (m or {}).get("xattrs", {}).get("security.selinux")
    try:
        return bytes.fromhex(x).decode("utf-8", "replace").rstrip("\0") if x else None
    except ValueError:
        return x


def label_type(m):
    """Het type uit een SELinux-label (gebruiker:rol:type:niveau)."""
    parts = (label(m) or "").split(":")
    return parts[2] if len(parts) > 2 else label(m)


# ---------------------------------------------------------------------------
log("Artifact %s (sha256 %s), nieuw %s, referentie %s" % (os.path.basename(ART), SHA, NEW_VERSION, REF_VERSION))
BASE = {}
NEED = ["cb-bronarchieven", "cb-veiligstellen", "cb-toestand", "cb-vastzetten", "cb-da-build", "cb-hand-bouwen",
        "cb-hand-stage", "cb-hand-vooraf", "cb-hand-installeren", "cb-controle", "cb-rechten-herstellen", "cb-resten",
        "cb-resten-verwijderen", "cb-terugzetten", "cb-afsluiten"]
LINES = {"cb-toestand": 3, "cb-vastzetten": 2, "cb-hand-bouwen": 4, "cb-hand-stage": 1, "cb-hand-vooraf": 5,
         "cb-hand-installeren": 1, "cb-controle": 8, "cb-afsluiten": 2}


def s_start(st):
    missing = [n for n in NEED if not BLOCKS.get(n)]
    st.check(not missing, "docs/rollback.md bevat alle gemarkeerde opdrachtblokken (%d; ontbreekt: %s)" % (
        len(NEED), missing or "niets"))
    odd = ["%s (%d)" % (n, len(BLOCKS.get(n, []))) for n, c in sorted(LINES.items()) if len(BLOCKS.get(n, [])) != c]
    st.check(not odd, "de blokken hebben het aantal opdrachten waar deze test van uitgaat (afwijkend: %s)" % (
        ", ".join(odd) or "geen"))
    st.check([l.strip() for l in BLOCKS.get("cb-da-build", [])] == ["da build dovecot"],
             "variant 3a in de documentatie is precies 'da build dovecot' (hier niet uit te voeren)")
    text = open(DOC, encoding="utf-8").read()
    flat = " ".join(text.split())
    st.check(("`%s`" % BO_CMD) in flat, "de vergelijking van de build-opties staat letterlijk in de documentatie")
    st.check(os.path.basename(ART) in text and ("/root/da8/" + os.path.basename(ART)) in text,
             "de documentatie noemt het artifact met de naam van deze build (%s)" % os.path.basename(ART))
    st.check(version() == REF_VERSION and active(), "de referentiebuild draait (%s)" % version())
    # De referentiebuild van de CI: de maat voor het resultaat van de herbouw.
    BASE["ref"] = stage_members(os.path.join(IN, "stage-vanilla.tar.gz"), "stage/")
    st.check(len(BASE["ref"]) > 900 and ("aantal bestanden: %d." % len(BASE["ref"])) in flat,
             "de documentatie noemt het aantal bestanden van de referentiebuild (%d)" % len(BASE["ref"]))
    # De bronarchieven zoals ze op DA01 in de cache staan. De runner heeft ze
    # opgehaald met scripts/fetch-upstream.sh (handtekening en hashes).
    os.makedirs(CACHE, exist_ok=True)
    lock = dict((l.split()[1], l.split()[0]) for l in open(os.path.join(REPO, "sources/sha256sums.lock"))
                if len(l.split()) == 2)
    for a in ARCHIVES:
        shutil.copy2(os.path.join(IN, "bron", a), os.path.join(CACHE, a))
        h = sha256(os.path.join(CACHE, a))
        st.check(h == lock.get(a) and ("%s " % h) in flat and META.get("bronarchieven", {}).get(a) == h,
                 "%s: SHA-256 gelijk aan sources/sha256sums.lock, aan artifact.json en aan de waarde in de "
                 "documentatie" % a)
    # De bestanden van DirectAdmin op de plaats waar ze op een DirectAdmin-
    # server staan (alleen in deze tijdelijke VM; uit het officiële pakket).
    for sub in ("patches", "configure/dovecot"):
        dst = os.path.join(CB, sub)
        if os.path.isdir(dst):
            shutil.rmtree(dst)
        shutil.copytree(os.path.join(IN, "da", sub), dst)
    st.check(os.path.isfile(CB + "/patches/dovecot-log-pid.patch") and
             os.path.isfile(CB + "/configure/dovecot/configure.dovecot"),
             "patch en configure-bestand van DirectAdmin staan op hun plaats in de VM")
    vt = inv.da_versions("versions.txt")
    names = sorted(set(l.split(":")[0] for l in open(CB + "/versions.txt", encoding="utf-8", errors="replace")
                       if re.match(r'^[A-Za-z0-9_.-]*(dovecot|pigeonhole)[A-Za-z0-9_.-]*:', l)))
    log("    versions.txt van DirectAdmin: dovecot %s; regels met 'dovecot' of 'pigeonhole' in de naam: %s" % (
        vt.get("dovecot"), ", ".join(names) or "geen"))
    st.check("pigeonhole" not in vt and not [n for n in names if "pigeonhole" in n],
             "versions.txt heeft geen aparte regel voor Pigeonhole (zoals de documentatie zegt)")
    BASE["tree"] = tree(BASE["ref"])
    BASE["prot"] = protected()
    BASE["pigeonhole"] = pigeonhole_version()
    BASE["build_options"] = build_options()
    st.check(text.count("exact `%s`" % REF_VERSION) >= 2 and text.count("exact `%s`" % BASE["pigeonhole"]) >= 2,
             "de documentatie noemt de versie-aanduidingen van deze referentiebuild: Dovecot %s, Pigeonhole %s" % (
                 REF_VERSION, BASE["pigeonhole"]))
    here = present(BASE["tree"])
    st.check(sorted(here) == sorted(BASE["ref"]),
             "de VM begint met precies de bestanden van de referentiebuild (%d; alleen in de build: %s; alleen in de "
             "VM: %s)" % (len(here), sorted(set(BASE["ref"]) - set(here))[:4] or "geen",
                          sorted(set(here) - set(BASE["ref"]))[:4] or "geen"))
    mark_logs()
    BASE["pass"], BASE["fail"] = functional("referentie", False)
    st.check(len(BASE["pass"]) >= 20, "functionele tests op de referentiebuild: %d geslaagd, %d mislukt" % (
        len(BASE["pass"]), len(BASE["fail"])))
    log("    uitgangssituatie: %d bestanden, Pigeonhole %s" % (len(here), BASE["pigeonhole"]))


VARIANTS = [
    ("geen bestand", None, None),
    ("leeg bestand", b"", 0o644),
    ("andere regels, zonder afsluitende regelovergang", b"exim:4.98.2:\nroundcubemail:1.6.11:", 0o644),
    ("bestaande regel voor Dovecot, commentaar, rechten 0600",
     b"# eigen versies\nphp84:8.4.20:\ndovecot:2.4.1:\nexim:4.98.2:\n", 0o600),
]


def cv_meta():
    try:
        s = os.stat(CV)
    except OSError:
        return None
    return (s.st_mode & 0o7777, s.st_uid, s.st_gid)


def clean_saved():
    for n in ("custom_versions.txt.oorspronkelijk", "custom_versions.txt.bestond-niet", "custom_versions.txt.herstel"):
        try:
            os.unlink(os.path.join(H, n))
        except OSError:
            pass


def set_variant(content, mode):
    if os.path.lexists(CV):
        os.unlink(CV)
    if content is not None:
        with open(CV, "wb") as f:
            f.write(content)
        os.chmod(CV, mode)


def s_pin(st):
    for title, content, mode in VARIANTS:
        clean_saved()
        set_variant(content, mode)
        meta0 = cv_meta()
        r = run_doc("cb-vastzetten", quiet=True)
        now = open(CV, "rb").read().decode()
        dv = [l for l in now.splitlines() if l.startswith("dovecot:")]
        other0 = [l for l in (content or b"").decode().splitlines() if not l.startswith("dovecot:")]
        other1 = [l for l in now.splitlines() if not l.startswith("dovecot:")]
        ok = all(x[1] == 0 for x in r) and dv == ["dovecot:2.4.1-4:"] and other0 == other1 and now.endswith("\n")
        if meta0 is not None:
            ok = ok and cv_meta() == meta0
        st.check(ok, "%s: vastgezet op 'dovecot:2.4.1-4:', de andere %d regels ongewijzigd en in dezelfde volgorde%s" % (
            title, len(other0), "" if meta0 is None else ", rechten en eigenaar behouden"))
        # Nogmaals vastzetten mag de bewaarde kopie niet overschrijven.
        run_doc("cb-vastzetten", quiet=True)
        r = run_doc("cb-terugzetten", quiet=True)
        if content is None:
            ok = all(x[1] == 0 for x in r) and not os.path.lexists(CV)
        else:
            ok = all(x[1] == 0 for x in r) and open(CV, "rb").read() == content and cv_meta() == meta0
        st.check(ok, "%s: teruggezet, %s" % (title, "het bestand is weer weg" if content is None
                                             else "byte voor byte gelijk, rechten en eigenaar gelijk"))
    # Voor het vervolg: de uitgangssituatie met een bestaande vastzetting.
    clean_saved()
    set_variant(VARIANTS[3][1], VARIANTS[3][2])
    BASE["cv"] = (VARIANTS[3][1], cv_meta())


def preflight():
    return sh([os.path.join(DEPLOY, "preflight-da8.sh"), "--artifact", ADMIN_ART, "--sha256", SHA])


def s_archives(st):
    title = "Bronarchieven voor herstel via CustomBuild"
    r = run_doc("cb-bronarchieven")
    st.check(len(r) == 1 and r[0][1] == 0 and r[0][2].count(": OK") == 2,
             "beide bronarchieven in de cache goedgekeurd (exitcode %d)" % r[0][1])
    a = os.path.join(CACHE, ARCHIVES[0])
    keep = os.path.join(WORK, ARCHIVES[0] + ".goed")
    shutil.move(a, keep)
    try:
        data = bytearray(open(keep, "rb").read())
        data[len(data) // 2] ^= 0x55
        with open(a, "wb") as f:
            f.write(bytes(data))
        r = run_doc("cb-bronarchieven", quiet=True)
        st.check(r[0][1] != 0 and "FAILED" in r[0][2],
                 "één gewijzigde byte in een archief wordt afgekeurd (exitcode %d)" % r[0][1])
        rc, out = preflight()
        st.check(re.search(r'(?m)^\[WARNING\] ' + title, out) is not None
                 and ("%s: WIJKT AF" % ARCHIVES[0]) in out and ("%s: aanwezig" % ARCHIVES[1]) in out,
                 "de preflight waarschuwt bij het beschadigde archief en keurt het andere goed")
        os.unlink(a)
        r = run_doc("cb-bronarchieven", quiet=True)
        st.check(r[0][1] != 0, "een ontbrekend archief wordt afgekeurd (exitcode %d)" % r[0][1])
        rc, out = preflight()
        st.check(re.search(r'(?m)^\[WARNING\] ' + title, out) is not None and ("%s: ONTBREEKT" % ARCHIVES[0]) in out,
                 "de preflight waarschuwt bij het ontbrekende archief")
    finally:
        if os.path.lexists(a):
            os.unlink(a)
        shutil.move(keep, a)
    rc, out = preflight()
    st.check(re.search(r'(?m)^\[PASS *\] ' + title, out) is not None,
             "de preflight keurt de ongeschonden archieven goed")
    r = run_doc("cb-veiligstellen")
    st.check(all(x[1] == 0 for x in r) and all(sha256(os.path.join(H, x)) == sha256(os.path.join(CACHE, x))
                                                 for x in ARCHIVES),
             "kopieën buiten de cache gemaakt en gecontroleerd (%s)" % H)
    r = run_doc("cb-veiligstellen", quiet=True)
    st.check(all(x[1] == 0 for x in r), "veiligstellen mag herhaald worden (geen vraag, geen fout)")


def s_patches(st):
    """Past elke Dovecot-patch van DirectAdmin op proef toe op de originele
    bron. Alleen 'past' of 'past niet' en de namen van de bestanden die een
    patch wijzigt komen in het log, nooit de inhoud van een patch."""
    text = open(DOC, encoding="utf-8").read()
    doc = dict(re.findall(r'(?m)^\| `(dovecot-[A-Za-z0-9._-]+\.patch)` \| (ja|nee) \|', text))
    pdir = os.path.join(CB, "patches")
    have = sorted(f for f in os.listdir(pdir) if f.startswith("dovecot-") and f.endswith(".patch"))
    st.check(sorted(doc) == have, "de documentatie noemt precies de Dovecot-patches uit het pakket van DirectAdmin "
             "(%s)" % ", ".join(have))
    src = os.path.join(WORK, "patchproef")
    os.makedirs(src)
    rc, out = sh(["tar", "-xzf", os.path.join(CACHE, ARCHIVES[0]), "-C", src])
    top = os.path.join(src, "dovecot-2.4.1-4")
    st.check(rc == 0 and os.path.isdir(top), "originele bron uitgepakt voor de proef")
    for name in have:
        targets = []
        for l in open(os.path.join(pdir, name), encoding="utf-8", errors="replace"):
            m = re.match(r'^\+\+\+ (\S+)', l)
            if m and m.group(1) != "/dev/null":
                targets.append(m.group(1).split("/", 1)[1] if "/" in m.group(1) else m.group(1))
        rc, out = sh(["patch", "-d", top, "-p1", "--dry-run", "--batch", "--forward", "--fuzz=0", "-i",
                      os.path.join(pdir, name)])
        fits = rc == 0
        absent = [t for t in targets if not os.path.exists(os.path.join(top, t))]
        log("    %s: %s op 2.4.1-4; wijzigt %d bestand(en): %s%s" % (
            name, "past" if fits else "past NIET", len(targets), ", ".join(targets[:6]) or "?",
            "; niet aanwezig in deze bron: %s" % ", ".join(absent[:6]) if absent else ""))
        st.check(doc.get(name) == ("ja" if fits else "nee"), "%s: de documentatie zegt '%s', de proef geeft '%s'" % (
            name, doc.get(name), "ja" if fits else "nee"))
    shutil.rmtree(src)


def s_install(st):
    rc, out = sh(INSTALL_CMD, timeout=1800)
    with open(os.path.join(OUT, "uitvoer-installatie.txt"), "w", encoding="utf-8") as f:
        f.write(out)
    st.check(rc == 0 and version() == NEW_VERSION and active(), "gepatchte build geïnstalleerd (rc %d, %s)" % (
        rc, version()))
    if rc != 0:
        for l in out.strip().splitlines()[-40:]:
            log("    | " + l[:300])
    BASE["installed"] = tree(BASE["ref"])
    # Positieve controle voor de vergelijking na de herbouw: nu moet ELK
    # gecompileerd bestand de inhoud van het artifact hebben. Zo is bewezen
    # dat die vergelijking gepatchte code herkent, en ligt vast om welke
    # bestanden het gaat (geen vast getal in de test).
    inst = present(BASE["installed"])
    BASE["elf"] = elf_files(inst)
    same = [rel for rel in BASE["elf"] if ARTO.manifest.get(rel) == inst[rel].get("sha256")]
    st.check(bool(BASE["elf"]) and same == BASE["elf"],
             "na de installatie heeft elk programma, elke bibliotheek en elke module de inhoud van het artifact "
             "(%d ELF-bestanden, %d gelijk aan het artifact)" % (len(BASE["elf"]), len(same)))
    bdir = state().get("back-up", "")
    plan = fl.load_json(os.path.join(bdir, "plan.json"))
    BASE["added"] = sorted(plan.get("toegevoegd", []))
    log("    door de installatie toegevoegd: %s" % ", ".join(BASE["added"]))
    st.check(len(BASE["added"]) == 4 and all(a.startswith("usr/include/dovecot/") for a in BASE["added"])
             and not any(inv.is_code(a) for a in BASE["added"]),
             "de installatie voegt vier headerbestanden toe en geen uitvoerbare code (zoals de documentatie zegt)")
    # De back-up onbruikbaar: stap 2 van de herstelvolgorde kan niet meer.
    arch = os.path.join(bdir, "files.tar.gz")
    data = bytearray(open(arch, "rb").read())
    data[len(data) // 2] ^= 0x55
    with open(arch, "wb") as f:
        f.write(bytes(data))
    rc, out = sh([os.path.join(STATE, "deploy", "rollback-da8-security.sh"), "--apply", "--yes"], timeout=1800)
    with open(os.path.join(OUT, "uitvoer-rollback-geweigerd.txt"), "w", encoding="utf-8") as f:
        f.write(out)
    st.check(rc == 2 and "Er is niets gewijzigd" in out and "CustomBuild" in out,
             "beschadigde back-up: de rollback weigert en verwijst naar herstel via CustomBuild (rc %d)" % rc)
    if not (rc == 2 and "CustomBuild" in out):
        for l in out.strip().splitlines()[-25:]:
            log("    | " + l[:300])
    st.check(version() == NEW_VERSION and active() and not fl.diff_manifest(BASE["installed"], tree(BASE["ref"])),
             "er is niets gewijzigd: de gepatchte build draait door")


def s_prepare(st):
    d = fl.diff_manifest(BASE["prot"], protected())
    st.check(not d, "de installatie van de gepatchte build heeft configuratie, certificaten en de bestaande mailbox "
             "niet gewijzigd (%d paden%s)" % (len(BASE["prot"]), "" if not d else "; %s" % d[:5]))
    # Strakker dan wat een rechtstreekse 'make install' op de map zet (755):
    # zo is zichtbaar of een herstelvariant de rechten van de map aanraakt.
    os.chmod("/etc/dovecot", 0o751)
    BASE["prot"] = protected()
    r = run_doc("cb-toestand")
    st.check(all(x[1] == 0 for x in r) and os.path.isfile(H + "/begin") and os.path.isdir(H + "/etc-dovecot.voor")
             and open(H + "/versie.voor").read().strip() == NEW_VERSION
             and (os.stat(H + "/etc-dovecot.voor").st_mode & 0o7777) == 0o751,
             "toestand vastgelegd: beginmarkering, kopie van /etc/dovecot met dezelfde rechten, versie %s" % NEW_VERSION)
    m0 = os.stat(H + "/begin").st_mtime
    time.sleep(1.2)
    run_doc("cb-toestand", quiet=True)
    st.check(os.stat(H + "/begin").st_mtime > m0 and not os.path.exists(H + "/etc-dovecot.voor/dovecot"),
             "herhalen vóór de herbouw ververst de beginmarkering en maakt geen tweede kopie van de configuratie")
    r = run_doc("cb-vastzetten")
    st.check(all(x[1] == 0 for x in r) and "dovecot:2.4.1-4:" in open(CV).read().splitlines(),
             "Dovecot vastgezet op 2.4.1-4 in custom_versions.txt")
    # De controles moeten een niet-herbouwde installatie herkennen.
    r = run_doc("cb-controle", quiet=True)
    o = [x[2].strip() for x in r] + ["?"] * 8
    st.check(o[0] == NEW_VERSION and "+da8-security" in o[1] and len(lines(o[2])) > 80,
             "vóór de herbouw herkennen de controles de gepatchte build (versie, Pigeonhole met +da8-security, "
             "%d niet-herbouwde codebestanden)" % len(lines(o[2])))
    st.check(o[4] == "configuratie ongewijzigd" and o[5] == "rechten ongewijzigd",
             "de controles van configuratie en rechten zijn schoon vóór de herbouw")
    for name in ("cb-resten", "cb-resten-verwijderen"):
        r = run_doc(name, quiet=True)
        st.check("NIET UITGEVOERD" in r[0][2] and all(os.path.lexists("/" + a) for a in BASE["added"]),
                 "%s weigert zolang de herbouw niet is geïnstalleerd; er is niets verwijderd" % name)
    st.check(not fl.diff_manifest(BASE["installed"], tree(BASE["ref"])), "de voorbereiding heeft geen bestand van de "
             "installatie gewijzigd")


def code_checks(st, what, full_labels=True):
    """Onafhankelijk van de opdrachten uit de documentatie: wat staat er nu
    op schijf, vergeleken met de referentiebuild van de CI en het artifact.

    full_labels=False vergelijkt van het SELinux-label alleen het type. Het
    programma 'install', waarmee 'make install' bestanden plaatst, geeft elk
    bestand zelf het label uit het beleid, met system_u als SELinux-
    gebruiker; een bestand dat tar uitpakt, houdt de gebruiker van de sessie.
    Het beleid van AlmaLinux 8 (targeted) beslist op het type."""
    ref = BASE["ref"]
    b = present(tree(ref))
    absent, extra = sorted(set(ref) - set(b)), sorted(set(b) - set(ref))
    st.check(not absent and not extra, "%s: op de server staat precies de bestandenlijst van de referentiebuild "
             "(%d bestanden%s)" % (what, len(b), "" if not absent and not extra else "; ontbreekt: %s; extra: %s" % (
                 absent[:6], extra[:6])))
    diffs = []
    for rel in sorted(set(ref) & set(b)):
        typ, mode, target, _ = ref[rel]
        m = b[rel]
        if m["type"] != typ:
            diffs.append("%s: soort %s in plaats van %s" % (rel, m["type"], typ))
        elif typ == "f" and m["mode"] != mode:
            diffs.append("%s: rechten %o in plaats van %o" % (rel, m["mode"], mode))
        elif typ == "l" and m.get("target") != target:
            diffs.append("%s: koppeling naar %s in plaats van %s" % (rel, m.get("target"), target))
        if m["uid"] != 0 or m["gid"] != 0:
            diffs.append("%s: eigenaar %d:%d" % (rel, m["uid"], m["gid"]))
    for d in diffs[:12]:
        log("      verschil: " + d)
    st.check(not diffs, "%s: soort, rechten, eigenaar en koppelingen gelijk aan de referentiebuild (%d verschillen)" % (
        what, len(diffs)))
    a = present(BASE["tree"])
    both = sorted(set(a) & set(b))
    pick = label if full_labels else label_type
    lab = [rel for rel in both if pick(a[rel]) != pick(b[rel])]
    for rel in lab[:8]:
        log("      SELinux-label verschilt: %s (%s, was %s)" % (rel, label(b[rel]), label(a[rel])))
    rest = [rel for rel in both if rel not in lab and label(a[rel]) != label(b[rel])]
    if rest:
        log("      bij %d bestanden is het type gelijk en verschilt de rest van het label (bijvoorbeeld %s: %s, was %s)" % (
            len(rest), rest[0], label(b[rest[0]]), label(a[rest[0]])))
    st.check(not lab, "%s: SELinux-%s gelijk aan de uitgangssituatie (%d bestanden, %d verschillen)" % (
        what, "labels" if full_labels else "typen", len(both), len(lab)))
    files = [rel for rel in sorted(b) if b[rel]["type"] == "f"]
    elf = elf_files(b)
    patched = [rel for rel in elf if ARTO.manifest.get(rel) == b[rel].get("sha256")]
    odd = sorted(set(elf) ^ set(BASE.get("elf", ())))
    st.check(bool(elf) and not odd and not patched,
             "%s: dezelfde %d programma's, bibliotheken en modules als na de installatie van de gepatchte build "
             "(verschil: %s), en geen ervan heeft nog de inhoud van die build (gelijk aan het artifact: %s)" % (
                 what, len(elf), odd[:5] or "geen", patched[:5] or "geen"))
    mark = os.stat(H + "/begin").st_mtime
    old = [rel for rel in sorted(b) if inv.is_code(rel) and os.lstat("/" + rel).st_mtime <= mark]
    st.check(not old, "%s: elk bestand in de mappen met code is opnieuw geschreven sinds de beginmarkering "
             "(%d niet: %s)" % (what, len(old), old[:5] or "geen"))
    plain = [rel for rel in files if rel in ref and ref[rel][0] == "f" and rel not in elf
             and not rel.endswith((".la", ".a"))]
    differ = [rel for rel in plain if ref[rel][3] != b[rel]["sha256"]]
    for rel in differ[:10]:
        log("      inhoud wijkt af van de referentiebuild: " + rel)
    st.check(not differ, "%s: bestanden zonder gecompileerde code (kopbestanden, documentatie, handleidingen, scripts) "
             "hebben dezelfde inhoud als in de referentiebuild (%d vergeleken, %d verschillen; de .la-bestanden van "
             "libtool bevatten het bouwpad en tellen niet mee)" % (what, len(plain), len(differ)))
    st.check(not stale_processes(), "%s: geen Dovecot-proces draait nog op vervangen programma's of bibliotheken" % what)
    return b


# De vergelijking van de build-opties staat in 3.6 als losse opdracht in de
# tekst; s_start controleert dat ze daar letterlijk zo staat.
BO_CMD = ('/usr/sbin/dovecot --build-options | diff /root/da8-herstel/build-options.voor - '
          '&& echo "build-opties gelijk"')


def controle(st, title):
    """Voert de acht controles uit 3.6 uit en geeft hun uitvoer."""
    r = run_doc("cb-controle")
    o = [x[2].strip() for x in r] + ["?"] * 8
    st.check(o[0] == REF_VERSION, "%s, controle 1: versie exact %s (%s)" % (title, REF_VERSION, o[0]))
    st.check(o[1] == BASE["pigeonhole"] and "+da8" not in o[1],
             "%s, controle 2: Pigeonhole exact als in de referentie (%s)" % (title, o[1]))
    st.check(o[2] == "", "%s, controle 3: geen enkel codebestand is blijven staan (%d genoemd)" % (title, len(lines(o[2]))))
    st.check(o[3] == "4", "%s, controle 4: vier compressiebibliotheken gekoppeld (%s)" % (title, o[3]))
    st.check(o[4] == "configuratie ongewijzigd", "%s, controle 5: de inhoud van /etc/dovecot is ongewijzigd" % title)
    st.check(o[6] == "configuratie leesbaar", "%s, controle 7: doveconf -n leest de configuratie" % title)
    st.check(o[7] == "active", "%s, controle 8: de service is actief" % title)
    rc, out = paste(BO_CMD)
    st.check(rc == 0 and "build-opties gelijk" in out and build_options() == BASE["build_options"],
             "%s: build-opties gelijk aan die van de gepatchte build en van de referentie" % title)
    return o


def s_build(st):
    ref = BASE["ref"]
    pid0 = master_pid()
    t = time.time()
    r = run_doc("cb-hand-bouwen", timeout=5400)
    TIMES["compileren_s"] = round(time.time() - t)
    done = len(r) == 4 and all(x[1] == 0 for x in r)
    if not done:
        tail_logs(("configure-dovecot", "make-dovecot", "configure-pigeonhole", "make-pigeonhole"))
    st.check(done, "uitpakken, patch van DirectAdmin, configureren en compileren geslaagd (%d s, %d CPU's)" % (
        TIMES["compileren_s"], os.cpu_count() or 0))
    st.check(done and "Dovecot gecompileerd met %s/configure/dovecot/configure.dovecot" % CB in r[2][2]
             and "Pigeonhole gecompileerd" in r[3][2], "beide slotmeldingen verschenen")
    if not st.ok():
        return
    # De configure-opties van DirectAdmin tegenover build/build.env. Bij een
    # verschil komen alleen de namen van de opties in het log.
    env = {}
    for l in open(os.path.join(REPO, "build/build.env"), encoding="utf-8"):
        m = re.match(r'^([A-Z_]+)="?(.*?)"?$', l.strip())
        if m:
            env[m.group(1)] = m.group(2)
    rc, cfg = sh(["./config.status", "--config"], cwd=H + "/bouw/dovecot-2.4.1-4")
    got = sorted(a.strip("'") for a in cfg.split())
    want = sorted(env.get("DA_CONFIGURE_ARGS", "").split())
    st.check(rc == 0 and got == want, "het configure-bestand van DirectAdmin geeft precies de opties van de "
             "referentiebuild in build/build.env (%d opties%s)" % (
                 len(want), "" if got == want else "; namen die verschillen: %s" % sorted(
                     set(x.split("=")[0] for x in set(got) ^ set(want)))))
    rc, cfg = sh(["./config.status", "--config"], cwd=H + "/bouw/dovecot-pigeonhole-2.4.1-4")
    got = sorted(a.strip("'") for a in cfg.split() if not a.strip("'").startswith("--with-dovecot="))
    want = sorted(env.get("PIGEONHOLE_CONFIGURE_ARGS", "").split())
    st.check(rc == 0 and got == want, "Pigeonhole is geconfigureerd met de opties van de referentiebuild "
             "(%s)" % " ".join(want))

    t = time.time()
    r = run_doc("cb-hand-stage", timeout=3600)
    TIMES["stage_s"] = round(time.time() - t)
    try:
        n = int(lines(r[0][2])[-1])
    except (ValueError, IndexError):
        n = -1
    if r[0][1] != 0:
        tail_logs(("install-dovecot", "install-pigeonhole"))
    st.check(r[0][1] == 0 and n == len(ref), "in een aparte map geïnstalleerd en ingepakt: %d bestanden; de "
             "referentiebuild heeft er %d (%d s)" % (n, len(ref), TIMES["stage_s"]))
    if r[0][1] != 0:
        return
    new = stage_members(H + "/origineel.tar.gz", "")
    only_ref, only_new = sorted(set(ref) - set(new)), sorted(set(new) - set(ref))
    st.check(not only_ref and not only_new, "de herbouw levert precies de bestandenlijst van de referentiebuild "
             "(alleen in de referentie: %s; alleen in de herbouw: %s)" % (only_ref[:6] or "geen", only_new[:6] or "geen"))
    st.check(version() == NEW_VERSION and active() and master_pid() == pid0
             and not fl.diff_manifest(BASE["installed"], tree(ref)) and not fl.diff_manifest(BASE["prot"], protected()),
             "tijdens het compileren en het installeren in de aparte map is er niets gewijzigd: de gepatchte build "
             "draait ongestoord door")

    r = run_doc("cb-hand-vooraf")
    o = [x[2].strip() for x in r] + ["?"] * 5
    st.check(o[0] == REF_VERSION, "vooraf 1: de herbouw meldt exact %s (%s)" % (REF_VERSION, o[0]))
    st.check(o[1] == "build-opties gelijk", "vooraf 2: build-opties van de herbouw gelijk aan die van de build die "
             "er nu staat")
    st.check(o[2] == "", "vooraf 3: elk bestand van de herbouw staat nu al op dezelfde plaats op de server "
             "(%d genoemd)" % len(lines(o[2])))
    st.check(o[3] == "4", "vooraf 4: vier compressiebibliotheken gekoppeld (%s)" % o[3])
    st.check(o[4] == BASE["pigeonhole"], "vooraf 5: Pigeonhole in de herbouw exact als in de referentie (%s)" % o[4])
    if not st.ok():
        log("    de controles vooraf zijn niet geslaagd: er wordt niet omgeschakeld (zoals de documentatie voorschrijft)")
        return

    # Draait er na het stoppen nog een Dovecot-proces, dan mag er geen
    # bestand worden vervangen: oude en nieuwe code zouden door elkaar
    # draaien. Een proces met de naam van een Dovecot-dienst, buiten de
    # service om gestart, blijft hier bewust staan.
    before = tree(ref)
    stray = subprocess.Popen(["dovecot/imap", "-c", "read x"], executable="/bin/bash", stdin=subprocess.PIPE)
    try:
        time.sleep(0.5)
        t = time.time()
        r = run_doc("cb-hand-installeren", timeout=1800)
        st.check("NIET OMGESCHAKELD" in r[0][2] and "active" not in lines(r[0][2])
                 and not fl.diff_manifest(before, tree(ref)) and not active(),
                 "de omschakeling weigert zolang er nog een Dovecot-proces draait (na %.0f s wachten): Dovecot is "
                 "gestopt en er is geen bestand gewijzigd" % (time.time() - t))
    finally:
        stray.kill()
        stray.wait()
    sh(["systemctl", "start", "dovecot"])
    st.check(wait_imap(60) and version() == NEW_VERSION, "daarna start de ongewijzigde gepatchte build weer")

    probe = Probe()
    probe.start()
    time.sleep(1)
    t = time.time()
    r = run_doc("cb-hand-installeren", timeout=1800)
    TIMES["omschakelen_s"] = round(time.time() - t, 1)
    TIMES["imap_onbereikbaar_s"] = probe.finish()
    st.check("INSTALLEREN MISLUKT" not in r[0][2] and lines(r[0][2])[-2:] == ["active", REF_VERSION],
             "omgeschakeld en gestart: %s (opdracht %.1f s, waarvan 5 s wachten; IMAP %.1f s onbereikbaar)" % (
                 version(), TIMES["omschakelen_s"], TIMES["imap_onbereikbaar_s"]))


def s_verify(st):
    o = controle(st, "3b")
    st.check(o[5] == "rechten ongewijzigd" and (os.stat("/etc/dovecot").st_mode & 0o7777) == 0o751,
             "3b, controle 6: rechten en eigenaars in /etc/dovecot ongewijzigd; de map staat nog op 751")
    # Is de markering na de herbouw opnieuw gezet (3.3 herhaald), dan zou het
    # opruimen bestanden van de herbouw zelf aanzien voor resten.
    bst = os.stat(H + "/begin")
    before = tree(BASE["ref"])
    os.utime(H + "/begin", None)
    r = run_doc("cb-resten-verwijderen", quiet=True)
    st.check("NIET UITGEVOERD" in r[0][2] and not fl.diff_manifest(before, tree(BASE["ref"])),
             "het opruimen weigert als de beginmarkering na de herbouw opnieuw is gezet; er is niets verwijderd of "
             "gewijzigd")
    os.utime(H + "/begin", ns=(bst.st_atime_ns, bst.st_mtime_ns))
    # Resten van de gepatchte build: precies wat de installatie had toegevoegd.
    r = run_doc("cb-resten")
    left = sorted(l.lstrip("/") for l in lines(r[0][2]) if l.startswith("/"))
    odd = sorted(set(left) ^ set(BASE["added"]))[:8]
    st.check(left == BASE["added"], "de restencontrole noemt precies de %d toegevoegde bestanden (%s)" % (
        len(BASE["added"]), "gelijk" if not odd else "verschil: %s" % odd))
    run_doc("cb-resten-verwijderen")
    gone = not any(os.path.lexists("/" + a) for a in BASE["added"])
    r2 = run_doc("cb-resten", quiet=True)
    st.check(gone and not lines(r2[0][2]), "na het verwijderen zijn ze weg en is de restencontrole leeg")
    code_checks(st, "3b")
    d = fl.diff_manifest(BASE["prot"], protected())
    st.check(not d, "configuratie, PAM, systemd-unit, certificaten en de bestaande mailbox ongewijzigd "
             "(%d paden%s)" % (len(BASE["prot"]), "" if not d else "; %s" % d[:5]))
    mark_logs()
    passed, failed = functional("na-herbouw", False)
    st.check(passed == BASE["pass"] and failed == BASE["fail"],
             "functionele tests gelijk aan de uitgangssituatie (%d geslaagd; verschil: %s)" % (
                 len(passed), sorted(set(passed) ^ set(BASE["pass"])) or "geen"))
    rc, out = sh([os.path.join(STATE, "deploy", "monitor-da8-security.sh")])
    st.check(rc == 4 and "overschreven" in out, "de bewaking meldt dat de gepatchte build is overschreven (rc %d)" % rc)


def s_finish(st):
    r = run_doc("cb-terugzetten")
    content, meta = BASE["cv"]
    st.check(r[0][1] == 0 and open(CV, "rb").read() == content and cv_meta() == meta,
             "custom_versions.txt byte voor byte terug, met dezelfde rechten en eigenaar")
    r = run_doc("cb-afsluiten")
    moved = [d for d in os.listdir("/var/lib") if d.startswith("da8-security.afgesloten-")]
    st.check(r[0][1] == 0 and not os.path.exists(STATE) and len(moved) == 1,
             "de gegevens van de installatie zijn opzijgezet (%s)" % ", ".join(moved))
    st.check(len(r) == 2 and lines(r[1][2]) == [], "geen achtergebleven tijdelijke bestanden")
    rc, out = preflight()
    with open(os.path.join(OUT, "uitvoer-preflight-na-herstel.txt"), "w", encoding="utf-8") as f:
        f.write(out)
    fails = re.findall(r'(?m)^\[FAIL *\] (.*)$', out)
    st.check(rc in (0, 1) and not fails, "preflight op de herstelde server zonder FAIL (rc %d%s)" % (
        rc, "" if not fails else "; %s" % fails[:4]))
    rebuilt = tree(BASE["ref"])
    rc, out = sh(INSTALL_CMD, timeout=1800)
    with open(os.path.join(OUT, "uitvoer-herinstallatie.txt"), "w", encoding="utf-8") as f:
        f.write(out)
    st.check(rc == 0 and version() == NEW_VERSION, "nieuwe installatie op de herstelde server geslaagd (rc %d)" % rc)
    if rc != 0:
        for l in out.strip().splitlines()[-40:]:
            log("    | " + l[:300])
    rc, out = sh([os.path.join(STATE, "deploy", "rollback-da8-security.sh"), "--apply", "--yes"] + TEST_ACCOUNT,
                 timeout=1800)
    with open(os.path.join(OUT, "uitvoer-rollback-na-herstel.txt"), "w", encoding="utf-8") as f:
        f.write(out)
    d = fl.diff_manifest(rebuilt, tree(BASE["ref"]))
    st.check(rc == 0 and version() == REF_VERSION and not d,
             "rollback daarna geslaagd: elk bestand weer gelijk aan de herbouwde installatie (rc %d, %d verschillen)" % (
                 rc, len(d)))
    if rc != 0 or d:
        for l in out.strip().splitlines()[-40:]:
            log("    | " + l[:300])


# Wat een build op de server zelf doet: 'make install' rechtstreeks over de
# installatie. Geen opdracht uit de documentatie (3a is daar 'da build
# dovecot'); of CustomBuild het zo doet is niet bekend.
DIRECT = ("systemctl stop dovecot; "
          "if make -C {b}/dovecot-2.4.1-4 install > {h}/direct-dovecot.log 2>&1 "
          "&& make -C {b}/dovecot-pigeonhole-2.4.1-4 install > {h}/direct-pigeonhole.log 2>&1 && ldconfig; "
          "then r=0; else r=1; fi; "
          "restorecon -RF " + CODE_PATHS + " > /dev/null 2>&1; systemctl daemon-reload; "
          "systemctl reset-failed dovecot > /dev/null 2>&1; [ $r = 0 ] && systemctl restart dovecot; sleep 5; exit $r")


def s_direct(st):
    rc, out = sh(INSTALL_CMD, timeout=1800)
    st.check(rc == 0 and version() == NEW_VERSION and active(), "gepatchte build opnieuw geïnstalleerd (rc %d)" % rc)
    if rc != 0:
        for l in out.strip().splitlines()[-40:]:
            log("    | " + l[:300])
        return
    st.check((os.stat("/etc/dovecot").st_mode & 0o7777) == 0o751, "uitgangssituatie: de map /etc/dovecot staat op 751")
    prot0 = protected()
    shutil.rmtree(H + "/etc-dovecot.voor", ignore_errors=True)
    r = run_doc("cb-toestand", quiet=True)
    st.check(all(x[1] == 0 for x in r) and open(H + "/versie.voor").read().strip() == NEW_VERSION,
             "toestand opnieuw vastgelegd (3.3)")
    time.sleep(1.2)
    probe = Probe()
    probe.start()
    time.sleep(1)
    t = time.time()
    rc, out = sh(["bash", "-c", DIRECT.format(b=H + "/bouw", h=H)], timeout=3600)
    TIMES["make_install_s"] = round(time.time() - t)
    TIMES["imap_onbereikbaar_make_install_s"] = probe.finish()
    if rc != 0:
        tail_logs(("direct-dovecot", "direct-pigeonhole"))
    st.check(rc == 0 and version() == REF_VERSION and active(),
             "rechtstreekse 'make install' van Dovecot en Pigeonhole over de gepatchte build, met Dovecot gestopt "
             "(%d s; IMAP %.0f s onbereikbaar)" % (TIMES["make_install_s"], TIMES["imap_onbereikbaar_make_install_s"]))
    if rc != 0:
        return
    o = controle(st, "make install")
    mode = os.stat("/etc/dovecot").st_mode & 0o7777
    changed = [l for l in lines(o[5]) if l[:2] in ("< ", "> ")]
    st.check(mode == 0o755 and changed == ["< 751 root:root .", "> 755 root:root ."],
             "make install, controle 6 meldt precies één wijziging: de rechten van de map /etc/dovecot zelf "
             "(751 -> %o), zoals de documentatie zegt" % mode)
    if changed != ["< 751 root:root .", "> 755 root:root ."]:
        for l in lines(o[5])[:12]:
            log("      | " + l[:200])
    r = run_doc("cb-rechten-herstellen")
    line6 = [l for l in BLOCKS["cb-controle"] if "rechten ongewijzigd" in l]
    rc2, out2 = paste(line6[0]) if line6 else (1, "")
    st.check(r[0][1] == 0 and out2.strip() == "rechten ongewijzigd"
             and (os.stat("/etc/dovecot").st_mode & 0o7777) == 0o751,
             "de opdracht uit de documentatie zet de rechten van de map terug (751)")
    d = fl.diff_manifest(prot0, protected())
    st.check(not d, "make install: daarna zijn configuratie, PAM, systemd-unit, certificaten en de bestaande mailbox "
             "gelijk aan de toestand ervoor (%d paden%s)" % (len(prot0), "" if not d else "; %s" % d[:5]))
    r = run_doc("cb-resten")
    left = sorted(l.lstrip("/") for l in lines(r[0][2]) if l.startswith("/"))
    st.check(left == BASE["added"], "make install: de restencontrole noemt weer precies de %d toegevoegde bestanden" % (
        len(BASE["added"])))
    run_doc("cb-resten-verwijderen", quiet=True)
    code_checks(st, "make install", full_labels=False)


ok = step("uitgangssituatie", "Referentiebuild, bronarchieven in de cache, bestanden van DirectAdmin", s_start)
ok = step("custom-versions", "custom_versions.txt vastzetten en terugzetten in vier uitgangssituaties", s_pin) and ok
ok = step("bronarchieven", "Bronarchieven controleren en veiligstellen", s_archives) and ok
ok = step("patches", "Patches van DirectAdmin op proef toepassen op de bron van 2.4.1-4", s_patches) and ok
if step("installatie", "Gepatchte build installeren; de back-up raakt beschadigd", s_install):
    ok = step("voorbereiden", "Toestand vastleggen en Dovecot vastzetten", s_prepare) and ok
    if step("herbouw", "Variant 3b: compileren, apart installeren, controleren en omschakelen", s_build):
        ok = step("controle", "Controles uit de documentatie en onafhankelijke controles", s_verify) and ok
        ok = step("afronden", "Instellingen terugzetten, afsluiten, opnieuw installeren en terugzetten", s_finish) and ok
        ok = step("make-install", "Benadering van 3a: rechtstreekse 'make install' over de gepatchte build",
                  s_direct) and ok
    else:
        ok = False
else:
    ok = False

res = {"artifact": os.path.basename(ART), "sha256": SHA, "nieuw": NEW_VERSION, "referentie": REF_VERSION,
       "stappen": STEPS, "tijden": TIMES, "toegevoegd": BASE.get("added"), "cpus": os.cpu_count(),
       "ok": bool(ok)}
with open(os.path.join(OUT, "resultaat.json"), "w", encoding="utf-8") as f:
    json.dump(res, f, indent=1, ensure_ascii=False)
total = sum(len(s["controles"]) for s in STEPS)
good = sum(1 for s in STEPS for c in s["controles"] if c["ok"])
md = ["# Herstel via CustomBuild in een AlmaLinux 8-VM (nagebootst)", "",
      "Artifact `%s` (sha256 `%s`). Referentie `%s`." % (os.path.basename(ART), SHA, REF_VERSION), "",
      "De opdrachten komen letterlijk uit `docs/rollback.md`. `da build dovecot` zelf is niet uitgevoerd: de "
      "buildlogica van CustomBuild zit in het programma van DirectAdmin (licentie).", "",
      "| Stap | Resultaat | Controles | Duur |", "|---|---|---|---|"]
for s in STEPS:
    md.append("| %s | %s | %d/%d | %.0f s |" % (s["titel"], "✅" if s["status"] == "PASS" else "❌",
                                               sum(1 for c in s["controles"] if c["ok"]), len(s["controles"]),
                                               s["duur_s"]))
md += ["", "**%s**: %d van %d controles geslaagd." % ("Geslaagd" if ok else "NIET geslaagd", good, total), ""]
if TIMES:
    md += ["Gemeten in de VM (%s CPU's): compileren %s s; in een aparte map installeren en inpakken %s s; "
           "omschakelen %s s, IMAP daarbij %s s onbereikbaar. Rechtstreekse `make install`: %s s, IMAP %s s "
           "onbereikbaar." % (os.cpu_count(), TIMES.get("compileren_s", "-"), TIMES.get("stage_s", "-"),
                              TIMES.get("omschakelen_s", "-"), TIMES.get("imap_onbereikbaar_s", "-"),
                              TIMES.get("make_install_s", "-"), TIMES.get("imap_onbereikbaar_make_install_s", "-")), ""]
bad = [(s["titel"], c["wat"]) for s in STEPS for c in s["controles"] if not c["ok"]]
if bad:
    md += ["Mislukte controles:", ""] + ["- %s: %s" % b for b in bad] + [""]
with open(os.path.join(OUT, "resultaat.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(md))
log("")
log("TIJDEN %s" % json.dumps(TIMES, sort_keys=True))
log("%s: %d van %d controles geslaagd" % ("GESLAAGD" if ok else "NIET GESLAAGD", good, total))
sys.exit(0 if ok else 1)
