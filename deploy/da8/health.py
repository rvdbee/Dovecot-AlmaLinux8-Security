# -*- coding: utf-8 -*-
"""Gezondheidscontroles na het starten van Dovecot (en vooraf, als
nulmeting met de huidige build). Zonder testaccount worden alleen
protocolbegroetingen, TLS, LMTP (LHLO, geen aflevering) en de
authenticatiedienst (een bewust mislukte login van een niet-bestaande
gebruiker) gecontroleerd. Met een testaccount ook echte logins en een
afgeleverd en weer verwijderd testbericht. Klantaccounts worden nooit
gebruikt."""
import os
import re
import secrets
import signal
import socket
import ssl
import time

from . import inventory as inv
from .common import DOVEADM, DOVECOT, FAIL, PASS, WARN, Report, run, wait_until

CRASH = re.compile(r'(Panic:|Fatal:|killed with signal (4|6|7|8|11)\b|segfault|core dumped)')


class Service(object):
    """Dovecot starten/stoppen via systemd; zonder systemd (alleen in
    testcontainers) rechtstreeks."""

    def __init__(self):
        self.systemd = os.path.isdir("/run/systemd/system")

    def active(self):
        if self.systemd:
            rc, out, _ = run(["systemctl", "is-active", "dovecot"], timeout=20)
            return out.strip() == "active"
        return inv.master_pid() is not None

    def stop(self, timeout=90, allow_commands=False):
        """Stopt de service en wacht tot er geen enkel proces meer is dat
        Dovecot-code uitvoert (ook geen doveadm of dsync buiten de service).
        Geeft (gestopt, melding).

        Processen van de service krijgen 30 seconden (systemd beëindigt ze
        zelf al na zijn eigen wachttijd). Een losse opdracht buiten de
        service wordt nooit door dit script beëindigd: die krijgt daarna nog
        10 seconden om klaar te zijn. Draait ze dan nog, dan is het stoppen
        mislukt en wordt er niets vervangen. Alleen bij het terugzetten
        (allow_commands) houdt zo'n opdracht het stoppen niet tegen: de
        dienst terugkrijgen gaat dan voor. De opdracht wordt wel gemeld."""
        if self.systemd:
            rc, out, err = run(["systemctl", "stop", "dovecot"], timeout=timeout)
        else:
            rc, out, err = run([DOVEADM, "stop"], timeout=timeout)
        gone = wait_until(lambda: not inv.service_processes(), 30)
        if not gone:
            # Buiten systemd om gestart, of systemd kreeg het masterproces niet
            # gestopt: het masterproces zelf vragen te stoppen. Andere
            # processen worden nooit door dit script beëindigd.
            mp = inv.master_pid()
            if mp:
                try:
                    os.kill(mp, signal.SIGTERM)
                except OSError:
                    pass
                gone = wait_until(lambda: not inv.service_processes(), 20)
        left = inv.service_processes()
        if left:
            return False, "nog actief: %s%s" % (inv.describe_processes(left),
                                                ("; " + (err or out).strip()[:300]) if (err or out).strip() else "")
        if not wait_until(lambda: not inv.dovecot_processes(), 10):
            cmds = inv.dovecot_processes()
            if cmds:
                msg = "losse opdrachten draaien nog en zijn niet gestopt: %s" % inv.describe_processes(cmds)
                return bool(allow_commands), msg
        return True, ""

    def start(self, timeout=90):
        if self.systemd:
            # Een mislukte start van buitenaf (bijvoorbeeld de servicebewaking
            # van DirectAdmin terwijl de programma's ontbraken) kan de unit op
            # 'start-limit-hit' zetten; dat zou onze eigen start blokkeren.
            run(["systemctl", "reset-failed", "dovecot"], timeout=30)
            rc, out, err = run(["systemctl", "start", "dovecot"], timeout=timeout)
        else:
            rc, out, err = run([DOVECOT], timeout=timeout)
        return rc == 0, (err or out).strip()

    def daemon_reload(self):
        """Geeft (gelukt, melding)."""
        if not self.systemd:
            return True, ""
        rc, out, err = run(["systemctl", "daemon-reload"], timeout=60)
        return rc == 0, (err or out).strip()

    def journal_since(self, since_epoch):
        if not self.systemd:
            return ""
        rc, out, _ = run(["journalctl", "-u", "dovecot", "--since", "@%d" % int(since_epoch),
                          "--no-pager", "-o", "cat"], timeout=60)
        return out if rc == 0 else ""


class LogWatch(object):
    """Leest wat na een bepaald moment aan de Dovecot-logs is toegevoegd."""

    def __init__(self, extra_files=()):
        self.files = set(["/var/log/maillog", "/var/log/dovecot.log", "/var/log/dovecot-info.log",
                          "/var/log/dovecot-lmtp-errors.log", "/var/log/dovecot-lmtp.log",
                          "/var/log/dovecot-sieve-errors.log", "/var/log/dovecot-sieve.log"])
        self.files.update(extra_files)
        self.pos = {}
        self.t0 = time.time()

    def mark(self):
        self.t0 = time.time()
        self.pos = {}
        for f in self.files:
            try:
                self.pos[f] = os.path.getsize(f)
            except OSError:
                self.pos[f] = 0

    def new_text(self, service=None):
        chunks = []
        for f in sorted(self.files):
            try:
                with open(f, "rb") as fh:
                    size = os.path.getsize(f)
                    start = self.pos.get(f, 0)
                    if size < start:
                        start = 0
                    fh.seek(start)
                    chunks.append(fh.read().decode("utf-8", "replace"))
            except (IOError, OSError):
                pass
        if service is not None:
            chunks.append(service.journal_since(self.t0))
        text = "\n".join(chunks)
        # alleen Dovecot-regels uit maillog/journal
        return "\n".join(l for l in text.splitlines() if "dovecot" in l.lower() or "lmtp" in l.lower()
                         or "imap" in l.lower() or "pop3" in l.lower() or "sieve" in l.lower())

    def crashes(self, service=None):
        return [l for l in self.new_text(service).splitlines() if CRASH.search(l)]


def log_files_from_config(entries):
    res = set()
    for path, k, v in entries:
        if k in ("log_path", "info_log_path", "debug_log_path") and v and v.startswith("/"):
            res.add(v)
    return res


# ---------------------------------------------------------------------------
# Protocolcontroles

def _ctx():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


class Line(object):
    def __init__(self, sock):
        self.s = sock
        self.buf = b""

    def readline(self, timeout=15):
        self.s.settimeout(timeout)
        while b"\n" not in self.buf:
            d = self.s.recv(4096)
            if not d:
                raise IOError("verbinding gesloten")
            self.buf += d
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("utf-8", "replace").rstrip("\r")

    def send(self, text):
        self.s.sendall(text.encode("utf-8") + b"\r\n")


def _connect(port, tls=False, host="127.0.0.1"):
    s = socket.create_connection((host, port), timeout=15)
    if tls:
        s = _ctx().wrap_socket(s)
    return s


def probe_imap(port, implicit_tls, user=None, password=None):
    s = _connect(port, implicit_tls)
    try:
        c = Line(s)
        g = c.readline()
        if not g.startswith("* OK"):
            return False, "begroeting: %s" % g[:80]
        c.send("a CAPABILITY")
        caps = ""
        while True:
            l = c.readline()
            if l.startswith("* CAPABILITY"):
                caps = l
            if l.startswith("a "):
                break
        if not implicit_tls and "STARTTLS" in caps:
            c.send("b STARTTLS")
            l = c.readline()
            if not l.startswith("b OK"):
                return False, "STARTTLS: %s" % l[:80]
            s = _ctx().wrap_socket(s)
            c = Line(s)
        if user:
            c.send('c LOGIN "%s" "%s"' % (user, password))
            while True:
                l = c.readline()
                if l.startswith("c "):
                    break
            if not l.startswith("c OK"):
                return False, "LOGIN testaccount mislukt"
            c.send("d SELECT INBOX")
            while True:
                l = c.readline()
                if l.startswith("d "):
                    break
            if not l.startswith("d OK"):
                return False, "SELECT INBOX mislukt"
        c.send("z LOGOUT")
        return True, "begroeting, CAPABILITY%s%s" % ("" if implicit_tls else ", STARTTLS",
                                                    ", LOGIN en SELECT met testaccount" if user else "")
    finally:
        try:
            s.close()
        except Exception:
            pass


def probe_pop3(port, implicit_tls, user=None, password=None):
    s = _connect(port, implicit_tls)
    try:
        c = Line(s)
        g = c.readline()
        if not g.startswith("+OK"):
            return False, "begroeting: %s" % g[:80]
        if not implicit_tls:
            c.send("STLS")
            l = c.readline()
            if l.startswith("+OK"):
                s = _ctx().wrap_socket(s)
                c = Line(s)
        if user:
            c.send("USER %s" % user)
            c.readline()
            c.send("PASS %s" % password)
            if not c.readline().startswith("+OK"):
                return False, "PASS testaccount mislukt"
            c.send("STAT")
            if not c.readline().startswith("+OK"):
                return False, "STAT mislukt"
        c.send("QUIT")
        return True, "begroeting%s%s" % ("" if implicit_tls else ", STLS", ", login met testaccount" if user else "")
    finally:
        try:
            s.close()
        except Exception:
            pass


def probe_sieve(port, user=None, password=None):
    import base64
    s = _connect(port)
    try:
        c = Line(s)
        caps = []
        while True:
            l = c.readline()
            caps.append(l)
            if l.startswith("OK") or l.startswith("NO") or l.startswith("BYE"):
                break
        if not caps[-1].startswith("OK"):
            return False, "begroeting: %s" % caps[-1][:80]
        if any('"STARTTLS"' in l for l in caps):
            c.send("STARTTLS")
            l = c.readline()
            if not l.startswith("OK"):
                return False, "STARTTLS: %s" % l[:80]
            s = _ctx().wrap_socket(s)
            c = Line(s)
            while True:
                l = c.readline()
                if l.startswith("OK") or l.startswith("NO") or l.startswith("BYE"):
                    break
        if user:
            tok = base64.b64encode(("\0%s\0%s" % (user, password)).encode()).decode()
            c.send('AUTHENTICATE "PLAIN" "%s"' % tok)
            l = c.readline()
            if not l.startswith("OK"):
                return False, "AUTHENTICATE testaccount mislukt"
            c.send("LISTSCRIPTS")
            while True:
                l = c.readline()
                if l.startswith("OK") or l.startswith("NO"):
                    break
            if not l.startswith("OK"):
                return False, "LISTSCRIPTS mislukt"
        c.send("LOGOUT")
        return True, "begroeting, STARTTLS%s" % (", AUTHENTICATE en LISTSCRIPTS met testaccount" if user else "")
    finally:
        try:
            s.close()
        except Exception:
            pass


def probe_lmtp(path, deliver_to=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(15)
    s.connect(path)
    try:
        c = Line(s)
        g = c.readline()
        if not g.startswith("220"):
            return False, "begroeting: %s" % g[:80], None
        c.send("LHLO da8-healthcheck")
        while True:
            l = c.readline()
            if not l.startswith("250-"):
                break
        if not l.startswith("250"):
            return False, "LHLO: %s" % l[:80], None
        msgid = None
        if deliver_to:
            msgid = "<da8-healthcheck-%s@localhost>" % secrets.token_hex(8)
            c.send("MAIL FROM:<>")
            if not c.readline().startswith("250"):
                return False, "MAIL FROM geweigerd", None
            c.send("RCPT TO:<%s>" % deliver_to)
            l = c.readline()
            if not l.startswith("250"):
                return False, "RCPT TO testaccount geweigerd: %s" % l[:80], None
            c.send("DATA")
            if not c.readline().startswith("354"):
                return False, "DATA geweigerd", None
            body = ("From: da8-healthcheck@localhost\r\nTo: <%s>\r\nSubject: da8 healthcheck\r\n"
                    "Message-ID: %s\r\n\r\nAutomatische controle na installatie; wordt direct verwijderd.\r\n."
                    % (deliver_to, msgid))
            c.send(body)
            l = c.readline()
            if not l.startswith("250"):
                return False, "aflevering mislukt: %s" % l[:80], None
        c.send("QUIT")
        return True, "begroeting, LHLO" + (", aflevering aan testaccount" if deliver_to else ""), msgid
    finally:
        s.close()


def remove_test_message(user, msgid):
    """Verwijdert het testbericht weer uit de testmailbox."""
    rc, out, err = run([DOVEADM, "expunge", "-u", user, "mailbox", "INBOX", "header", "Message-ID", msgid],
                       timeout=60)
    return rc == 0


def auth_probe(user=None, password=None):
    if user:
        rc, out, err = run([DOVEADM, "auth", "test", "-x", "service=imap", user, password], timeout=30)
        return rc == 0 and "succeeded" in (out + err), "doveadm auth test met testaccount"
    # Bewust mislukte login met een niet-bestaande systeemgebruiker: bewijst
    # dat het auth-proces werkt zonder een echt account te gebruiken.
    u = "da8-healthcheck-%s" % secrets.token_hex(3)
    rc, out, err = run([DOVEADM, "auth", "test", "-x", "service=imap", u, secrets.token_hex(12)], timeout=30)
    text = out + err
    ok = "auth failed" in text.lower() or "auth failed" in text or rc == 77
    if "connect(" in text or "unavailable" in text.lower():
        ok = False
    return ok, "authenticatiedienst antwoordt (bewust mislukte login, rc=%d)" % rc


TCP = {143: ("imap", False), 993: ("imap", True), 110: ("pop3", False), 995: ("pop3", True), 4190: ("sieve", False)}


def check(expected_version, ports, sockets, service, logwatch, test_account=None, test_password=None,
          observe=30, title="Gezondheidscontrole", tick=None):
    """'tick' wordt elke seconde van het observatievenster aangeroepen (de
    installatie gebruikt dat als controlepunt voor een onderbreking)."""
    rep = Report(title)
    t_end = time.time() + 30
    if not wait_until(service.active, 30):
        rep.add("service", "Dovecot-service actief", FAIL, "service is niet actief")
        return rep
    rep.add("service", "Dovecot-service actief", PASS)
    pid = wait_until(inv.master_pid, max(1, t_end - time.time()))
    v = inv.dovecot_version()
    if expected_version and v != expected_version:
        rep.add("versie", "Versie", FAIL, "verwacht %s, gevonden %s" % (expected_version, v))
    else:
        rep.add("versie", "Versie", PASS, v)

    def listening_ok():
        p, s = inv.listening()
        return set(ports) <= set(p) and all(os.path.exists(x) for x in sockets)
    if not wait_until(listening_ok, 30):
        p, s = inv.listening()
        rep.add("poorten", "Luisterende poorten en sockets", FAIL,
                "ontbreekt: %s" % ", ".join([str(x) for x in sorted(set(ports) - set(p))] +
                                            [x for x in sockets if not os.path.exists(x)]))
    else:
        rep.add("poorten", "Luisterende poorten en sockets", PASS,
                ", ".join([str(x) for x in ports] + list(sockets)))
    for port in ports:
        if port not in TCP:
            continue
        proto, tls = TCP[port]
        try:
            if proto == "imap":
                ok, msg = probe_imap(port, tls, test_account, test_password)
            elif proto == "pop3":
                ok, msg = probe_pop3(port, tls, test_account, test_password)
            else:
                ok, msg = probe_sieve(port, test_account, test_password)
        except Exception as e:
            ok, msg = False, "%s: %s" % (type(e).__name__, e)
        rep.add("proto-%d" % port, "%s op poort %d" % (proto.upper() if proto != "sieve" else "ManageSieve", port),
                PASS if ok else FAIL, msg)
    lmtp = [x for x in sockets if x.endswith("/lmtp")]
    if lmtp:
        try:
            ok, msg, msgid = probe_lmtp(lmtp[0], test_account)
            if ok and msgid:
                if remove_test_message(test_account, msgid):
                    msg += ", testbericht verwijderd"
                else:
                    msg += ", testbericht NIET verwijderd (doveadm expunge mislukt)"
        except Exception as e:
            ok, msg = False, "%s: %s" % (type(e).__name__, e)
        rep.add("lmtp", "LMTP via %s" % lmtp[0], PASS if ok else FAIL, msg)
    ok, msg = auth_probe(test_account, test_password)
    rep.add("auth", "Authenticatie", PASS if ok else FAIL, msg)
    # Observatievenster: master blijft dezelfde, geen crashes in de logs.
    t_obs = time.time() + max(0, observe)
    while time.time() < t_obs:
        time.sleep(min(1.0, max(0.05, t_obs - time.time())))
        if tick is not None:
            tick()
    pid2 = inv.master_pid()
    if pid is None or pid2 != pid or not service.active():
        rep.add("stabiel", "Stabiel gedurende %d s" % observe, FAIL,
                "masterproces %s -> %s" % (pid, pid2))
    else:
        rep.add("stabiel", "Stabiel gedurende %d s" % observe, PASS, "masterproces %d" % pid)
    cr = logwatch.crashes(service)
    rep.add("logs", "Geen Panic/Fatal/crash in de logs sinds de start", FAIL if cr else PASS, cr[:10])
    # Wat draait moet zijn wat op schijf staat: een proces dat is gestart
    # vóór of tijdens het vervangen draait met oude code (en zou later een
    # nieuwe module kunnen laden). De versiecontrole hierboven ziet dat niet,
    # want die vraagt het programma op schijf.
    old = [p for p in inv.dovecot_processes() if p[2]]
    svc_old = inv.service_processes(old)
    rep.add("processen", "Alle Dovecot-processen gebruiken de bestanden die nu op schijf staan",
            FAIL if svc_old else (WARN if old else PASS),
            ("draait met vervangen of verwijderde bestanden: " + inv.describe_processes(svc_old or old) +
             ("" if svc_old else " (losse opdracht buiten de service; beëindig of herhaal die opdracht)")) if old else "")
    return rep


def exim_queue():
    ex = inv.exim_info()
    if ex.get("binary"):
        return ex.get("queue")
    return None
