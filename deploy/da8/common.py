# -*- coding: utf-8 -*-
"""Gedeelde hulpfuncties voor de da8-security-scripts.

Draait met /usr/libexec/platform-python (Python 3.6) op AlmaLinux 8. Gebruikt
alleen de standaardbibliotheek. Python 3.7+-functies worden bewust vermeden.
"""
import datetime
import errno
import fcntl
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time

STATE_DIR = "/var/lib/da8-security"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
LOCK_FILE = "/run/da8-security.lock"
# Alleen in de geïsoleerde CI-omgeving aanwezig: schakelt de testhaken in
# (zie test_hook). Op een productieserver bestaat dit bestand niet.
CI_MARKER = "/etc/da8-security-ci-test"

DOVECOT = "/usr/sbin/dovecot"
DOVECONF = "/usr/bin/doveconf"
DOVEADM = "/usr/bin/doveadm"

PASS, WARN, FAIL, INFO, SKIP = "PASS", "WARNING", "FAIL", "INFO", "SKIP"
_ORDER = {SKIP: 0, INFO: 0, PASS: 1, WARN: 2, FAIL: 3}

# Exitcodes (gelijk voor alle scripts)
EXIT_OK = 0          # gelukt / niets aan de hand
EXIT_WARN = 1        # waarschuwingen (preflight, bewaking)
EXIT_BLOCKED = 2     # geweigerd door een controle; er is niets gewijzigd
EXIT_ROLLED_BACK = 3 # installatie mislukt, automatisch teruggezet
EXIT_CRITICAL = 4    # installatie én rollback mislukt: handmatig ingrijpen
EXIT_USAGE = 5


class Abort(Exception):
    """Stopt een opdracht met een melding en exitcode."""

    def __init__(self, message, code=EXIT_BLOCKED):
        Exception.__init__(self, message)
        self.code = code


def now_iso():
    return datetime.datetime.now().astimezone().replace(microsecond=0).isoformat()


def stamp():
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


_out = sys.stdout


def say(msg=""):
    _out.write(msg + "\n")
    _out.flush()


def step(msg):
    say("==> " + msg)


def run(cmd, timeout=120, env=None, input=None, cwd=None):
    """Voert een commando uit zonder shell. Geeft (rc, stdout, stderr).

    rc 127: programma niet gevonden; rc 124: tijdslimiet overschreden.
    """
    e = dict(os.environ)
    e["LC_ALL"] = "C"
    e.pop("LANGUAGE", None)
    if env:
        e.update(env)
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           input=input, timeout=timeout, env=e, cwd=cwd,
                           universal_newlines=True)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "%s: niet gevonden" % cmd[0]
    except subprocess.TimeoutExpired as ex:
        out = ex.stdout if isinstance(ex.stdout, str) else ""
        return 124, out or "", "tijdslimiet van %d s overschreden" % timeout
    except OSError as ex:
        return 126, "", str(ex)


def which(name, extra=("/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/bin", "/usr/local/sbin")):
    for d in os.environ.get("PATH", "").split(":") + list(extra):
        p = os.path.join(d, name)
        if d and os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def sha256_file(path, bufsize=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def read_text(path, default=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except (IOError, OSError):
        return default


def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def write_atomic(path, data, mode=0o600):
    """Schrijft een bestand atomair (tijdelijk bestand + rename + fsync)."""
    d = os.path.dirname(path)
    tmp = os.path.join(d, ".%s.tmp-%d" % (os.path.basename(path), os.getpid()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data.encode("utf-8") if isinstance(data, str) else data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)
    fsync_dir(d)


# ---------------------------------------------------------------------------
# Rapportage

class Check(object):
    def __init__(self, cid, title, status, detail=None):
        self.id = cid
        self.title = title
        self.status = status
        if detail is None:
            detail = []
        elif isinstance(detail, str):
            detail = [l for l in detail.splitlines()] if detail else []
        self.detail = list(detail)


class Report(object):
    def __init__(self, title):
        self.title = title
        self.checks = []
        self.notes = []

    def add(self, cid, title, status, detail=None):
        c = Check(cid, title, status, detail)
        self.checks.append(c)
        return c

    def worst(self):
        w = PASS
        for c in self.checks:
            if _ORDER[c.status] > _ORDER[w]:
                w = c.status
        return w

    def count(self, status):
        return sum(1 for c in self.checks if c.status == status)

    def failed(self):
        return [c for c in self.checks if c.status == FAIL]

    def render(self):
        lines = ["", "# " + self.title, ""]
        w = max([len(c.status) for c in self.checks] + [7])
        for c in self.checks:
            lines.append("[%-*s] %s" % (w, c.status, c.title))
            for d in c.detail:
                lines.append(" " * (w + 3) + d)
        lines.append("")
        lines.append("Totaal: %d PASS, %d WARNING, %d FAIL, %d INFO" % (
            self.count(PASS), self.count(WARN), self.count(FAIL), self.count(INFO)))
        for n in self.notes:
            lines.append(n)
        return "\n".join(lines) + "\n"

    def as_dict(self):
        return {"titel": self.title, "resultaat": self.worst(),
                "controles": [{"id": c.id, "titel": c.title, "status": c.status, "details": c.detail}
                              for c in self.checks],
                "opmerkingen": self.notes}


# ---------------------------------------------------------------------------
# Anonimisering

_IPV4 = re.compile(r'(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.])')
_IPV6 = re.compile(r'(?<![\w:])((?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:'
                   r'(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?)(?![\w:])')
_EMAIL = re.compile(r'[A-Za-z0-9._%+=-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+')
_SECRET = re.compile(r'(?i)\b([\w.-]*(?:password|passwd|secret|token|api[_-]?key|des_key|license|licence)[\w.-]*)'
                     r'(\s*[=:]\s*)(\S+)')
_PEM = re.compile(r'-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----', re.S)
_KEEP_IPV4 = ("127.", "0.0.0.0", "255.255.255.255")
_KEEP_IPV6 = ("::1", "::")


def _is_ipv6(s):
    """Alleen echte IPv6-adressen (geen tijden als 10:31:22 of MAC-adressen)."""
    if s.count(":") < 2:
        return False
    try:
        socket.inet_pton(socket.AF_INET6, s)
        return True
    except (OSError, ValueError):
        return False


class Sanitizer(object):
    """Vervangt IP-adressen, domeinnamen, hostnamen, gebruikersnamen,
    e-mailadressen, wachtwoorden, tokens en certificaatgegevens door
    neutrale aanduidingen. Dezelfde waarde krijgt binnen één rapport steeds
    dezelfde aanduiding."""

    def __init__(self):
        self.known = {}      # waarde (lowercase) -> aanduiding
        self.counter = {}
        self.ipmap = {}

    def _token(self, kind):
        self.counter[kind] = self.counter.get(kind, 0) + 1
        return "<%s-%d>" % (kind, self.counter[kind])

    def add(self, value, kind):
        if not value:
            return
        v = value.strip().strip(".").lower()
        if len(v) < 3 or v in self.known:
            return
        # Nooit generieke woorden of paden vervangen.
        if v in ("localhost", "localdomain", "root", "mail", "dovecot", "dovenull", "nobody",
                 "admin", "example.com", "example.test", "mail.example.test"):
            return
        self.known[v] = self._token(kind) if kind != "host" else "<hostnaam>"

    def collect(self):
        """Verzamelt gevoelige waarden van deze server (alleen lezen)."""
        hn = socket.gethostname()
        self.add(hn, "host")
        try:
            self.add(socket.getfqdn(), "host")
        except Exception:
            pass
        self.add(read_text("/etc/hostname").strip(), "host")
        if "." in hn:
            self.add(hn.split(".", 1)[1], "domein")
        for line in read_text("/etc/virtual/domains").splitlines():
            self.add(line.split("#", 1)[0].strip(), "domein")
        for line in read_text("/etc/virtual/domainowners").splitlines():
            if ":" in line:
                d, u = line.split(":", 1)
                self.add(d.strip(), "domein")
                self.add(u.strip(), "gebruiker")
        try:
            for n in os.listdir("/etc/virtual"):
                if "." in n and os.path.isdir(os.path.join("/etc/virtual", n)):
                    self.add(n, "domein")
        except OSError:
            pass
        try:
            for n in os.listdir("/usr/local/directadmin/data/users"):
                self.add(n, "gebruiker")
                for line in read_text("/usr/local/directadmin/data/users/%s/domains.list" % n).splitlines():
                    self.add(line.strip(), "domein")
        except OSError:
            pass
        for line in read_text("/etc/passwd").splitlines():
            f = line.split(":")
            if len(f) > 3 and f[2].isdigit() and 1000 <= int(f[2]) < 60000:
                self.add(f[0], "gebruiker")
        rc, out, _ = run(["ip", "-o", "addr", "show"], timeout=10)
        if rc == 0:
            for m in re.finditer(r'\sinet6?\s+([0-9a-fA-F.:]+)/', out):
                self._ip(m.group(1))

    def add_domains_from_config(self, text):
        for m in re.finditer(r'(?m)^\s*local_name\s+"?([^\s{"]+)"?', text):
            for d in m.group(1).split():
                self.add(d.lstrip("*."), "domein")

    def _ip(self, ip):
        if ip.startswith(_KEEP_IPV4) or ip in _KEEP_IPV6 or ip.lower().startswith("fe80:"):
            return ip
        if ip not in self.ipmap:
            self.ipmap[ip] = self._token("ip")
        return self.ipmap[ip]

    def __call__(self, text):
        if not text:
            return text
        text = _PEM.sub("<certificaat/sleutel verwijderd>", text)
        text = _SECRET.sub(lambda m: m.group(1) + m.group(2) + "<verwijderd>", text)
        # E-mailadressen eerst, zodat ook het deel vóór de @ verdwijnt.
        text = _EMAIL.sub("<e-mailadres>", text)
        # Bekende waarden: langste eerst, hoofdletterongevoelig, alleen als
        # geheel woord/domeinlabel.
        for v in sorted(self.known, key=len, reverse=True):
            text = re.sub(r'(?i)(?<![\w-])' + re.escape(v) + r'(?![\w-])', self.known[v], text)
        text = _IPV4.sub(lambda m: self._ip(m.group(0)) if all(int(x) < 256 for x in m.groups()) else m.group(0), text)
        text = _IPV6.sub(lambda m: self._ip(m.group(0)) if _is_ipv6(m.group(0)) else m.group(0), text)
        return text

    def leaks(self, text):
        """Geeft de soorten gevoelige waarden die nog in de tekst staan."""
        low = text.lower()
        found = set()
        for v, tok in self.known.items():
            if re.search(r'(?<![\w-])' + re.escape(v) + r'(?![\w-])', low):
                found.add(tok)
        for ip in self.ipmap:
            if ip in text:
                found.add(self.ipmap[ip])
        return sorted(found)


# ---------------------------------------------------------------------------
# Toestand en vergrendeling

def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (IOError, OSError, ValueError):
        return None


def save_state(state):
    if not os.path.isdir(STATE_DIR):
        os.makedirs(STATE_DIR, 0o700)
    state["bijgewerkt"] = now_iso()
    write_atomic(STATE_FILE, json.dumps(state, indent=1, sort_keys=True), 0o600)


def state_event(state, event, **kw):
    ev = {"tijd": now_iso(), "gebeurtenis": event}
    ev.update(kw)
    state.setdefault("geschiedenis", []).append(ev)


class Lock(object):
    """Exclusieve vergrendeling voor installatie en rollback."""

    held_here = False  # dit proces heeft de vergrendeling (zie lock_held)

    def __init__(self):
        self.fd = None

    def __enter__(self):
        self.fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (IOError, OSError) as e:
            os.close(self.fd)
            self.fd = None
            if e.errno in (errno.EAGAIN, errno.EACCES):
                raise Abort("Een andere installatie of rollback is bezig (%s is vergrendeld)." % LOCK_FILE)
            raise
        Lock.held_here = True
        return self

    def __exit__(self, *a):
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None
        Lock.held_here = False
        return False


def lock_held():
    """Alleen-lezen controle of een ANDER proces een installatie of rollback
    uitvoert. De preflight binnen een installatie draait terwijl dit proces
    de vergrendeling zelf heeft; dat telt niet."""
    if Lock.held_here:
        return False
    if not os.path.exists(LOCK_FILE):
        return False
    try:
        fd = os.open(LOCK_FILE, os.O_RDONLY)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except (IOError, OSError):
        return True
    finally:
        os.close(fd)


def test_hook(name):
    """Testhaken voor de foutscenario's in CI. Alleen actief als het
    CI-markeringsbestand bestaat; op productie doen ze niets."""
    if not os.path.exists(CI_MARKER):
        return None
    return os.environ.get("DA8_TEST_" + name)


def require_root():
    if os.geteuid() != 0:
        raise Abort("Dit script moet als root draaien.", EXIT_USAGE)


def confirm(prompt, expected):
    if not sys.stdin.isatty():
        raise Abort("Geen terminal voor bevestiging; gebruik --yes om zonder vraag door te gaan.", EXIT_USAGE)
    sys.stdout.write("%s\nTyp %s om door te gaan: " % (prompt, expected))
    sys.stdout.flush()
    ans = sys.stdin.readline().strip()
    if ans != expected:
        raise Abort("Niet bevestigd; er is niets gewijzigd.", EXIT_BLOCKED)


def wait_until(fn, timeout, interval=0.5):
    end = time.time() + timeout
    while True:
        r = fn()
        if r:
            return r
        if time.time() >= end:
            return r
        time.sleep(interval)
