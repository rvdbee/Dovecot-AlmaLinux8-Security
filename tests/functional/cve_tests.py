#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gedragsgerichte CVE-regressietests tegen de lokale testinstantie.

Draait tegen zowel de referentiebuild (vanilla, zoals DA01 nu) als de
gepatchte build. Alleen localhost, alleen synthetische accounts.
Per test wordt het waargenomen gedrag vastgelegd; in de gepatchte build moet
elke test 'niet kwetsbaar' opleveren, anders faalt de job.

Gebruik: cve_tests.py <uitvoermap> <patched|vanilla>
"""
import io
import json
import os
import re
import socket
import ssl
import sys
import time

HOST = "127.0.0.1"
CA = "/etc/dovecot/test-ca/ca.crt"
USER = ("alice@example.test", "VirtTest-Only-alice")
LOGS = ["/var/log/dovecot.log", "/var/log/dovecot-sieve-errors.log", "/var/log/dovecot-lmtp-errors.log"]
TESTS = []


def utf8_stdio():
    """Python 3.6 (AlmaLinux 8) schrijft in een C-locale ASCII naar stdout;
    de testnamen bevatten Nederlandse tekens."""
    if (sys.stdout.encoding or "").lower().replace("-", "") != "utf8":
        sys.stdout.flush()
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8",
                                      errors="replace", line_buffering=True)


def cve(ids, title):
    def deco(fn):
        fn._cve = (ids, title)
        TESTS.append(fn)
        return fn
    return deco


def ctx():
    c = ssl.create_default_context(cafile=CA)
    c.check_hostname = False
    return c


def log_size():
    return {lf: (os.path.getsize(lf) if os.path.exists(lf) else 0) for lf in LOGS}


def new_log_lines(before):
    out = []
    for lf, size in before.items():
        if os.path.exists(lf):
            with open(lf, "rb") as f:
                f.seek(size)
                out += f.read().decode(errors="replace").splitlines()
    return out


def panics(lines):
    return [l for l in lines if re.search(r"Panic|Fatal|segfault|killed with signal|Assertion", l)]


class Imap:
    def __init__(self, timeout=20):
        s = socket.create_connection((HOST, 993), timeout=timeout)
        self.s = ctx().wrap_socket(s)
        self.f = self.s.makefile("rb")
        self.f.readline()
        self.n = 0

    def cmd(self, line, timeout=20):
        self.n += 1
        tag = b"t%d" % self.n
        self.s.settimeout(timeout)
        self.s.sendall(tag + b" " + line + b"\r\n")
        resp = []
        while True:
            l = self.f.readline()
            if not l:
                raise ConnectionError("verbinding gesloten")
            resp.append(l)
            if l.startswith(tag + b" "):
                return resp

    def login(self):
        r = self.cmd(b'LOGIN "%s" "%s"' % (USER[0].encode(), USER[1].encode()))
        assert r[-1].split()[1] == b"OK", r

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


def timed(fn):
    start = time.time()
    try:
        r = fn()
        return r, time.time() - start, None
    except Exception as e:  # noqa
        return None, time.time() - start, e


def send_big(s, data):
    """Verstuurt een groot commando. Een server die de verbinding tijdens het
    versturen sluit (BYE + close, of RST) is geen testfout maar een afwijzing;
    die wordt als exceptie teruggegeven in plaats van opgegooid."""
    try:
        s.sendall(data)
        return None
    except (OSError, ssl.SSLError) as e:
        return e


# ------------------------------------------------------------------- tests

@cve(["CVE-2026-33607"], "IMAP LIST-patroon met exponentiële backtracking")
def c_list_redos():
    c = Imap()
    c.login()
    name = b"a" * 48
    c.cmd(b'CREATE "' + name + b'"')
    pattern = b"%a" * 24 + b"b"
    r, dur, err = timed(lambda: c.cmd(b'LIST "" "' + pattern + b'"', timeout=15))
    c.close()
    vulnerable = err is not None or dur > 5
    return vulnerable, "LIST duurde %.2fs%s" % (dur, (" (%s)" % type(err).__name__) if err else "")


def id_command_time(npairs):
    s = socket.create_connection((HOST, 993), timeout=120)
    s = ctx().wrap_socket(s)
    f = s.makefile("rb")
    f.readline()
    pairs = b" ".join(b'"k%d" "v"' % i for i in range(npairs))
    start = time.time()
    closed = send_big(s, b"i1 ID (" + pairs + b")\r\n")
    resp, err = b"", None
    try:
        while closed is None:
            l = f.readline()
            resp += l
            if not l or l.startswith(b"i1 "):
                break
    except Exception as e:  # noqa
        err = e
    dur = time.time() - start
    s.close()
    return dur, closed, err


@cve(["CVE-2026-42391"], "Pre-login ID met zeer veel parameters (CPU/geheugen)")
def c_id_params():
    """De kwetsbare code is kwadratisch in het aantal parameters; de fix maakt
    de verwerking lineair. Gemeten bij 10.000 en 80.000 paren (8x): lineair
    geeft ongeveer 8x de tijd, kwadratisch ongeveer 64x."""
    before = log_size()
    t_small, _, err1 = id_command_time(10000)
    t_big, closed, err2 = id_command_time(80000)
    time.sleep(1)
    bad = panics(new_log_lines(before))
    ratio = t_big / max(t_small, 0.05)
    timeout = isinstance(err1, socket.timeout) or isinstance(err2, socket.timeout)
    vulnerable = timeout or bool(bad) or (t_big > 3 and ratio > 20)
    return vulnerable, "10.000 paren: %.2fs, 80.000 paren: %.2fs (factor %.0f; lineair ~8, kwadratisch ~64)%s%s" % (
        t_small, t_big, ratio, "; server sloot verbinding" if closed else "",
        "; log: " + bad[0][:160] if bad else "")


@cve(["CVE-2026-27857", "CVE-2026-42006"], "Pre-login commando met extreem veel geneste lijsten")
def c_nesting():
    s = socket.create_connection((HOST, 993), timeout=30)
    s = ctx().wrap_socket(s)
    f = s.makefile("rb")
    f.readline()
    before = log_size()
    closed = send_big(s, b"n1 NOOP " + b"(" * 200000 + b"\r\n")
    resp = b""
    try:
        while True:
            l = f.readline()
            resp += l
            if not l or l.startswith(b"n1 ") or l.startswith(b"* BYE"):
                break
    except Exception:
        pass
    s.close()
    time.sleep(1)
    bad = panics(new_log_lines(before))
    limited = re.search(rb"Too many '\('", resp) is not None or closed is not None
    return (not limited) or bool(bad), "antwoord: %r%s%s" % (
        resp[-160:], "; server sloot verbinding tijdens verzenden" if closed else "",
        "; log: " + bad[0][:160] if bad else "")


@cve(["CVE-2026-33605"], "ManageSieve-login: losse CR in pre-auth commando")
def c_managesieve_cr():
    """Kwetsbaar: managesieve-login ziet een losse CR als regeleinde en roept
    daarna voor de ontbrekende LF i_unreached() aan (panic, pre-auth). Met de
    fix volgt een foutmelding 'CR sent without LF' en blijft het proces heel."""
    before = log_size()
    s = socket.create_connection((HOST, 4190), timeout=15)
    f = s.makefile("rb")
    while True:
        l = f.readline()
        if not l or l.startswith(b"OK"):
            break
    s.sendall(b"NOOP\rX")
    s.settimeout(5)
    try:
        data = s.recv(4096)
    except Exception:
        data = b""
    s.close()
    time.sleep(1)
    bad = panics(new_log_lines(before))
    return bool(bad), "antwoord %r; %s" % (data[:120], ("log: " + bad[0][:200]) if bad else "geen panic in log")


@cve(["CVE-2026-40019"], "ManageSieve-login: afgekapt quoted argument (alleen >= 2.4.3)")
def c_managesieve_truncated():
    s = socket.create_connection((HOST, 4190), timeout=15)
    f = s.makefile("rb")
    while True:
        l = f.readline()
        if not l or l.startswith(b"OK"):
            break
    s.sendall(b'NOOP "abc')
    time.sleep(1)
    s.close()
    time.sleep(2)
    out = os.popen("ps -eo pcpu,comm | grep managesieve-lo | sort -rn | head -1").read().strip()
    cpu = float(out.split()[0]) if out else 0.0
    return cpu > 50, "hoogste CPU managesieve-login na afbreken: %.1f%%" % cpu


@cve(["CVE-2026-52687"], "IMAP COMPRESS met een ander algoritme dan het geadverteerde DEFLATE")
def c_compress_algos():
    """Kwetsbaar: COMPRESS accepteert elk ingebouwd algoritme (bijv. ZSTD,
    met een veel groter geheugenvenster), ook al wordt alleen DEFLATE
    geadverteerd. Met de fix wordt alleen DEFLATE geaccepteerd."""
    c = Imap()
    c.login()
    caps = b"".join(c.cmd(b"CAPABILITY"))
    algos = re.findall(rb"COMPRESS=(\w+)", caps)
    r = c.cmd(b"COMPRESS ZSTD")
    c.close()
    last = r[-1].strip()
    accepted = last.split()[1:2] == [b"OK"]
    others = [a for a in algos if a.upper() != b"DEFLATE"]
    return accepted or bool(others), "geadverteerd: %s; COMPRESS ZSTD -> %r" % (
        b",".join(algos).decode(), last[:80])


@cve(["CVE-2026-40014", "CVE-2026-40017"], "IMAP THREAD met kwaadaardige References-headers")
def c_thread_refs():
    import smtplib
    refs = " ".join("<r%d@x>" % i for i in range(20000))
    body = ("From: a@example.test\r\nTo: alice@example.test\r\nSubject: thr\r\n"
            "Message-ID: <thr%d@x>\r\nReferences: %s\r\n\r\nx\r\n")
    l = smtplib.LMTP("/var/run/dovecot/lmtp")
    l.ehlo("t")
    for i in range(5):
        l.sendmail("a@example.test", [USER[0]], body % (i, refs))
    l.quit()
    c = Imap()
    c.login()
    c.cmd(b"SELECT INBOX")
    r, dur, err = timed(lambda: c.cmd(b"THREAD REFERENCES UTF-8 ALL", timeout=30))
    c.close()
    return (err is not None or dur > 10), "THREAD duurde %.2fs%s" % (
        dur, (" (%s: %s)" % (type(err).__name__, err)) if err else "")


# Alleen tekens uit het base64-alfabet, maar vijf tekens: het laatste blok is
# onvolledig, dus base64_decode() in de auth-server weigert de invoer.
BAD_B64 = b"QUJDR"


@cve(["CVE-2025-59028"], "SASL: ongeldige base64 mag de auth-verbinding van het login-proces niet verbreken")
def c_sasl_base64():
    """Kwetsbaar gedrag: de auth-server verbreekt bij ongeldige base64 in een
    SASL-vervolgantwoord de verbinding met het login-proces, waardoor andere
    aanmeldingen via dat proces mislukken.

    De test stuurt de volgende aanmelding (a2 LOGIN) in dezelfde schrijfactie
    mee als de ongeldige base64. Het login-proces verwerkt a2 dan direct na
    het FAIL-antwoord van de auth-server, in dezelfde ioloop-ronde, en ziet
    het EOF van de verbroken verbinding pas in de volgende ronde
    (connection_input_default leest één keer per ronde; io_loop_call_pending
    draait vóór de volgende epoll_wait). In de kwetsbare build gaat a2
    daardoor altijd verloren ('Temporary authentication failure', en in het
    log 'Auth connection closed with 1 pending requests'); in de gepatchte
    build slaagt a2. Wie a2 pas na het antwoord op a1 stuurt, ziet het lek
    maar soms: een login-proces dat al langer dan 5 s bestaat, maakt meteen
    opnieuw verbinding. Drie pogingen, elk op een nieuwe verbinding.

    De ongeldige invoer bestaat alleen uit tekens van het base64-alfabet, met
    een onvolledig blok van vier tekens. Tekens buiten het alfabet houdt de
    patch voor CVE-2026-33603 al in het login-proces tegen ('Invalid base64 in
    response'); dan zou de reparatie in de auth-server zelf niet getest
    worden. De test controleert daarom dat het antwoord op a1 van de
    auth-server komt ('Invalid base64 data in continued response')."""
    before = log_size()
    tries = []
    for _ in range(3):
        s = socket.create_connection((HOST, 993), timeout=20)
        s = ctx().wrap_socket(s)
        f = s.makefile("rb")
        f.readline()
        s.sendall(b"a1 AUTHENTICATE PLAIN\r\n")
        f.readline()
        t0 = time.time()
        s.sendall(BAD_B64 + b"\r\n" + ('a2 LOGIN "%s" "%s"\r\n' % USER).encode())
        first, second, waiting = b"", b"", False
        try:
            while True:
                line = f.readline()
                if not line:
                    break
                if line.startswith(b"a1 "):
                    first = line
                elif b"Waiting for authentication" in line:
                    waiting = True
                elif line.startswith(b"a2 "):
                    second = line
                    break
        except (socket.timeout, OSError):
            pass
        tries.append((first, second, waiting, time.time() - t0))
        s.close()
        time.sleep(0.3)
    time.sleep(1)
    for first, _, _, _ in tries:
        if b"Invalid base64 data in continued response" not in first:
            raise RuntimeError("de ongeldige invoer bereikte de auth-server niet; antwoord op a1: %r"
                               % first.strip()[:80])
    lines = new_log_lines(before)
    disc = [l for l in lines if re.search(r"Auth connection closed with|Error sending request to auth server|"
                                         r"Disconnected from auth server|auth client \d+ disconnected with", l)]
    hits = [t for t in tries if t[2] or not t[1].startswith(b"a2 OK")]
    vulnerable = bool(hits) or bool(disc) or bool(panics(lines))
    first, second, waiting, took = (hits or tries)[0]
    return vulnerable, ("a2 verloren in %d van %d pogingen; na ongeldige base64: %r; a2: %r (%.2f s%s); "
                        "auth-verbreking in log: %d" % (len(hits), len(tries), first.strip()[:60],
                                                         second.strip()[:70], took,
                                                         ", wachtte op auth-server" if waiting else "", len(disc)))


def main():
    utf8_stdio()
    socket.setdefaulttimeout(60)  # ook voor smtplib.LMTP (Unix-socket)
    outdir, mode = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    results = []
    failures = 0
    for t in TESTS:
        ids, title = t._cve
        try:
            vulnerable, detail = t()
            status = "KWETSBAAR" if vulnerable else "niet kwetsbaar"
        except Exception as e:  # noqa
            vulnerable, detail, status = None, "%s: %s" % (type(e).__name__, e), "FOUT"
        if mode == "patched" and vulnerable is not False:
            failures += 1
        results.append({"cve": ids, "test": title, "build": mode, "resultaat": status, "detail": detail})
        print("[%s] %s %s: %s" % (status, ",".join(ids), title, detail), flush=True)
    with open(os.path.join(outdir, "cve-results-%s.json" % mode), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
