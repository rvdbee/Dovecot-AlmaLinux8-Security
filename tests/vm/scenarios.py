# -*- coding: utf-8 -*-
"""Scenario's voor preflight, installatie, rollback en bewaking, uitgevoerd
als root in de tijdelijke test-VM (tests/vm/provision.sh heeft daar een
DirectAdmin-achtige server met de referentiebuild ingericht).

Gebruik: platform-python -I -B scenarios.py <artifact.tar.gz> <uitvoermap>

Elk scenario controleert de exitcode van het script en de toestand daarna:
Dovecot-bestanden (inhoud, rechten, eigenaar, SELinux-labels, xattrs),
configuratie, certificaten en maildata, de draaiende versie en, waar dat
hoort, of Dovecot niet is herstart. Resultaten: resultaat.json en
resultaat.md in de uitvoermap."""
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import time

ART = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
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
LOG = open(os.path.join(OUT, "scenario-log.txt"), "w", encoding="utf-8")


def log(msg):
    print(msg, flush=True)
    LOG.write(msg + "\n")
    LOG.flush()


def sh(cmd, env=None, timeout=900, check=False):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, shell=isinstance(cmd, str), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, env=e, timeout=timeout)
    if check and p.returncode != 0:
        raise AssertionError("mislukt (%d): %s\n%s" % (p.returncode, cmd, p.stdout[-3000:]))
    return p.returncode, p.stdout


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
sys.path.insert(0, DEPLOY)
from da8 import files as fl  # noqa: E402
from da8 import install as dinst  # noqa: E402


def script(name, *args, env=None, timeout=1800):
    rc, out = sh([os.path.join(DEPLOY, name)] + list(args), env=env, timeout=timeout)
    return rc, out


def installed_script(name, *args, env=None):
    return sh([os.path.join(STATE, "deploy", name)] + list(args), env=env, timeout=1800)


def version():
    rc, out = sh(["/usr/sbin/dovecot", "--version"])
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
    # Eerdere scenario's veroorzaken bewust Fatal-meldingen (testhaken); de
    # logcontrole kijkt daarom alleen naar wat sinds het begin van dit
    # scenario is gelogd (installatie of rollback inbegrepen).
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


def run_scenario(sid, title, fn, kind="echt"):
    log("")
    log("=== %s: %s" % (sid, title))
    sc = Scenario(sid, title, kind)
    t0 = time.time()
    output = ""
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

log("Artifact %s (sha256 %s), nieuw %s, referentie %s" % (os.path.basename(ART), SHA, NEW_VERSION, REF_VERSION))
assert version() == REF_VERSION, "VM draait niet de referentiebuild: %s" % version()
S0 = dovecot_manifest()
P0 = protected_manifest()
CAROL0 = fl.manifest(sorted(os.path.relpath(os.path.join(dp, n), "/") for dp, dns, fns in os.walk(CARS)
                            for n in fns + dns))
BASE_PASS, BASE_FAIL, _ = functional("referentie", False)
log("uitgangssituatie: %d Dovecot-bestanden, %d beschermde paden" % (len(S0), len(P0)))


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
    need = {"os", "bibliotheken", "directadmin", "custombuild-opties", "custombuild-versies", "automatische-updates",
            "custombuild-actief", "dovecot-versie", "build-opties", "configuratie", "pigeonhole", "libdir", "plugins",
            "modules", "fts", "auth-drivers", "runtime", "exim", "roundcube", "systemd", "selinux", "poorten",
            "schijfruimte", "beveiliging", "installatiestatus"}
    sc.check(need <= ids, "alle inventarisatiepunten aanwezig; ontbreekt: %s" % sorted(need - ids))
    st = dict((c["id"], c["status"]) for c in d.get("controles", []))
    sc.check(st.get("custombuild-versies") == "WARNING", "waarschuwt voor vastgezette dovecot 2.4.1 in custom_versions.txt")
    sc.check(st.get("plugins") == "PASS" and st.get("fts") == "PASS", "plugins aanwezig, FTS niet in gebruik")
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
    return blocked(sc, art, h, expect_text=r"(ontbrek|not found|niet gevonden)[^\n]*libdovecot-storage|"
                                           r"libdovecot-storage[^\n]*(ontbrek|not found|niet gevonden)")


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
# 3. Mislukte installaties: automatische rollback


def failing_install(sc, env, expect_text):
    rc, out = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                     "--allow-warnings", "--observe", "5", *TEST_ACCOUNT, env=env)
    sc.check(rc == 3, "installatie mislukt en automatisch teruggezet (exitcode 3, kreeg %d)" % rc)
    sc.check(re.search(expect_text, out) is not None, "oorzaak gemeld: %s" % expect_text)
    sc.check("de oorspronkelijke installatie is automatisch teruggezet" in out, "duidelijke melding")
    st = json.load(open(os.path.join(STATE, "state.json"), encoding="utf-8"))
    sc.check(st.get("status") == "teruggezet", "status 'teruggezet' (%s)" % st.get("status"))
    restored(sc, "automatische rollback")
    return out


LIBDIR = "/" + META.get("libdir", "usr/lib64/dovecot")


def sc_no_start(sc):
    hook = "truncate -s 100 %s/libdovecot.so.0" % LIBDIR
    return failing_install(sc, {"DA8_TEST_BEFORE_START": hook}, "Dovecot start niet|Dovecot-service actief|niet actief")


def sc_lmtp(sc):
    hook = "rm -f /usr/libexec/dovecot/lmtp"
    return failing_install(sc, {"DA8_TEST_BEFORE_START": hook}, "LMTP")


def sc_auth(sc):
    hook = "rm -f /usr/libexec/dovecot/auth"
    return failing_install(sc, {"DA8_TEST_BEFORE_START": hook}, "Authenticatie|auth")


def sc_replace_error(sc):
    sh(["chattr", "+i", "/usr/bin/doveconf"], check=True)
    try:
        return failing_install(sc, {}, "Fout tijdens het vervangen van bestanden")
    finally:
        sh(["chattr", "-i", "/usr/bin/doveconf"])


run_scenario("start-mislukt", "Nieuwe build start niet (beschadigde bibliotheek na het omschakelen)", sc_no_start,
             kind="gesimuleerd")
run_scenario("lmtp-mislukt", "LMTP-aflevering werkt niet na de installatie", sc_lmtp, kind="gesimuleerd")
run_scenario("auth-mislukt", "Authenticatie werkt niet na de installatie", sc_auth, kind="gesimuleerd")
run_scenario("vervangen-mislukt", "Fout tijdens het vervangen van bestanden (onveranderbaar bestand)",
             sc_replace_error)


def sc_interrupted(sc):
    rc, out = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                     "--allow-warnings", env={"DA8_TEST_KILL_AFTER_RENAMES": "25"})
    sc.check(rc in (-9, 137), "installatie halverwege het vervangen afgebroken (kill -9), rc %d" % rc)
    st = json.load(open(os.path.join(STATE, "state.json"), encoding="utf-8"))
    sc.check(st.get("status") == "omschakelen", "status 'omschakelen' vastgelegd (%s)" % st.get("status"))
    rc2, out2 = script("preflight-da8.sh")
    sc.check(rc2 == 2 and "niet afgerond" in out2, "preflight blokkeert na een afgebroken installatie")
    rc3, out3 = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                       "--allow-warnings")
    sc.check(rc3 == 2, "nieuwe installatie geweigerd zolang de vorige niet is teruggezet (rc %d)" % rc3)
    rc4, out4 = installed_script("rollback-da8-security.sh", "--apply", "--yes")
    sc.check(rc4 == 0, "rollback met het op de server bewaarde script geslaagd (rc %d)" % rc4)
    restored(sc, "rollback na onderbreking")
    return "\n".join((out, out2, out3, out4))


run_scenario("onderbroken-installatie", "Installatie onderbroken tijdens het vervangen (proces gedood)",
             sc_interrupted, kind="gesimuleerd")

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
run_scenario("installatie-herhaald", "Tweede keer installeren", sc_install_again)
run_scenario("bewaking", "Bewaking: nieuwe officiële versie en gewijzigde bestanden", sc_monitor, kind="gesimuleerd")
run_scenario("rollback", "Rollback naar de referentiebuild", sc_rollback)
run_scenario("rollback-herhaald", "Tweede keer terugzetten", sc_rollback_again)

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
    rc, out = script("install-da8-security.sh", "--artifact", ART, "--sha256", SHA, "--apply", "--yes",
                     "--allow-warnings", "--observe", "5")
    sc.check(rc == 0, "opnieuw geïnstalleerd vanaf de overschreven toestand (rc %d)" % rc)
    blocker = ("setsid nohup /usr/libexec/platform-python -c 'import socket,time; s=socket.socket(); "
               "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"0.0.0.0\", 143)); s.listen(); "
               "time.sleep(900)' >/dev/null 2>&1 &")
    rc, out2 = installed_script("rollback-da8-security.sh", "--apply", "--yes",
                                env={"DA8_TEST_ROLLBACK_BEFORE_START": blocker})
    sc.check(rc == 4, "rollback mislukt en meldt dat (exitcode 4, kreeg %d)" % rc)
    sc.check("KRITIEK" in out2 and "Handmatig ingrijpen" in out2, "duidelijke kritieke melding met instructies")
    st = json.load(open(os.path.join(STATE, "state.json"), encoding="utf-8"))
    sc.check(st.get("status") == "rollback-mislukt", "status 'rollback-mislukt'")
    sh("pkill -f 'bind\\(\\(\"0.0.0.0\", 143\\)\\)'")
    time.sleep(1)
    rc, out3 = installed_script("rollback-da8-security.sh", "--apply", "--yes")
    sc.check(rc == 0, "nieuwe rollback na het verhelpen van de oorzaak geslaagd (rc %d)" % rc)
    restored(sc, "herstelde rollback", base=before)
    return "\n".join((out, out2, out3))


run_scenario("custombuild-overschrijft", "CustomBuild installeert de ongepatchte build opnieuw", sc_overwrite,
             kind="gesimuleerd")
run_scenario("rollback-mislukt", "Rollback die zelf mislukt (poort bezet) en daarna wordt hersteld",
             sc_rollback_fails, kind="gesimuleerd")

# ---------------------------------------------------------------------------
ok = all(r["status"] == "PASS" for r in RESULTS)
summary = {"job": "vm-installatie", "ok": ok, "artifact": os.path.basename(ART), "sha256": SHA,
           "nieuwe_versie": NEW_VERSION, "referentieversie": REF_VERSION,
           "omgeving": {"os": open("/etc/almalinux-release").read().strip(), "systemd": True,
                        "selinux": sh(["getenforce"])[1].strip(), "kernel": os.uname().release},
           "functioneel_referentie": {"geslaagd": len(BASE_PASS), "mislukt": BASE_FAIL},
           "scenarios": RESULTS}
json.dump(summary, open(os.path.join(OUT, "resultaat.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
with open(os.path.join(OUT, "resultaat.md"), "w", encoding="utf-8") as f:
    f.write("# Installatie, rollback en foutscenario's in een AlmaLinux 8-VM\n\n")
    f.write("Omgeving: %s, systemd, SELinux %s, DirectAdmin 2.4-configuratie, referentiebuild %s; "
            "artifact `%s` (sha256 `%s`).\n\n" % (summary["omgeving"]["os"], summary["omgeving"]["selinux"],
                                                   REF_VERSION, os.path.basename(ART), SHA))
    f.write("| Scenario | Soort | Resultaat | Controles | Duur |\n|---|---|---|---|---|\n")
    for r in RESULTS:
        bad = [c["wat"] for c in r["controles"] if not c["ok"]]
        f.write("| %s | %s | %s | %d/%d%s | %.0f s |\n" % (
            r["titel"], r["soort"], r["status"], sum(1 for c in r["controles"] if c["ok"]), len(r["controles"]),
            ("; mislukt: " + "; ".join(bad))[:400].replace("|", "/") if bad else "", r["duur_s"]))
    f.write("\n'Gesimuleerd' betekent dat de fout kunstmatig is opgewekt (testhaak of nagebootst "
            "CustomBuild-gedrag); de scripts en Dovecot zelf zijn echt.\n")
log("")
log("TOTAAL: %s (%d scenario's, %d mislukt)" % ("PASS" if ok else "FAIL", len(RESULTS),
                                               sum(1 for r in RESULTS if r["status"] != "PASS")))
sys.exit(0 if ok else 1)
