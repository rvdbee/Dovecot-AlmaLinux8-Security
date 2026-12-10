#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gedragsgerichte CVE-regressietests tegen de lokale testinstantie.

Draait tegen zowel de referentiebuild (vanilla, zoals DA01 nu) als de
gepatchte build. Alleen localhost, alleen synthetische accounts.
Per test wordt het waargenomen gedrag vastgelegd; in de gepatchte build moet
elke test 'niet kwetsbaar' opleveren, anders faalt de job.

Gebruik: cve_tests.py <uitvoermap> <patched|vanilla>
"""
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
    return vulnerable, "LIST duurde %.2fs%s" % (dur, " (time-out)" if err else "")


@cve(["CVE-2026-42391"], "Pre-login ID met zeer veel parameters (CPU/geheugen)")
def c_id_params():
    s = socket.create_connection((HOST, 993), timeout=60)
    s = ctx().wrap_socket(s)
    f = s.makefile("rb")
    f.readline()
    pairs = b" ".join(b'"k%d" "v"' % i for i in range(30000))
    start = time.time()
    s.sendall(b"i1 ID (" + pairs + b")\r\n")
    try:
        while True:
            l = f.readline()
            if not l or l.startswith(b"i1 "):
                break
        dur = time.time() - start
        err = None
    except Exception as e:  # noqa
        dur, err = time.time() - start, e
    s.close()
    vulnerable = err is not None or dur > 3
    return vulnerable, "ID met 30.000 paren: %.2fs%s" % (dur, " (time-out)" if err else "")


@cve(["CVE-2026-27857", "CVE-2026-42006"], "Pre-login commando met extreem veel geneste lijsten")
def c_nesting():
    s = socket.create_connection((HOST, 993), timeout=30)
    s = ctx().wrap_socket(s)
    f = s.makefile("rb")
    f.readline()
    s.sendall(b"n1 NOOP " + b"(" * 200000 + b"\r\n")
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
    limited = b"BAD" in resp or b"BYE" in resp or b"Too many" in resp
    return (not limited), "antwoord: %r" % resp[-160:]


@cve(["CVE-2026-33605"], "ManageSieve-login: losse CR in pre-auth commando")
def c_managesieve_cr():
    before = log_size()
    s = socket.create_connection((HOST, 4190), timeout=15)
    f = s.makefile("rb")
    while True:
        l = f.readline()
        if not l or l.startswith(b"OK"):
            break
    s.sendall(b'AUTHENTICATE "PLAIN" "a\rb"\r\nNOOP\r\n')
    s.settimeout(10)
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


@cve(["CVE-2026-52687"], "IMAP COMPRESS met andere algoritmen dan DEFLATE")
def c_compress_algos():
    c = Imap()
    c.login()
    r = c.cmd(b"CAPABILITY")
    caps = b"".join(r)
    algos = re.findall(rb"COMPRESS=(\w+)", caps)
    c.close()
    others = [a for a in algos if a.upper() != b"DEFLATE"]
    return bool(others), "geadverteerd: %s" % b",".join(algos).decode()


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
    return (err is not None or dur > 10), "THREAD duurde %.2fs%s" % (dur, " (time-out)" if err else "")


@cve(["CVE-2025-59028"], "SASL: ongeldige base64 mag de auth-verbinding van het login-proces niet verbreken")
def c_sasl_base64():
    """Kwetsbaar gedrag: de auth-server verbreekt bij ongeldige base64 in een
    SASL-vervolgantwoord de verbinding met het login-proces, waardoor andere
    aanmeldingen via dat proces mislukken. Gecontroleerd door na de ongeldige
    invoer op dezelfde verbinding opnieuw aan te melden en de logs na te gaan."""
    before = log_size()
    s = socket.create_connection((HOST, 993), timeout=20)
    s = ctx().wrap_socket(s)
    f = s.makefile("rb")
    f.readline()
    s.sendall(b"a1 AUTHENTICATE PLAIN\r\n")
    f.readline()
    s.sendall(b"!!!geen-base64!!!\r\n")
    first = f.readline()
    s.sendall(('a2 LOGIN "%s" "%s"\r\n' % USER).encode())
    second = b""
    try:
        while True:
            line = f.readline()
            if not line:
                break
            if line.startswith(b"a2 "):
                second = line
                break
    except (socket.timeout, OSError):
        pass
    s.close()
    time.sleep(1)
    lines = new_log_lines(before)
    disc = [l for l in lines if re.search(r"(?i)disconnected from auth|auth.*(connection|client).*(lost|disconnect)|"
                                         r"Authentication client .* (broken|sent)", l)]
    vulnerable = (not second.startswith(b"a2 OK")) or bool(disc) or bool(panics(lines))
    return vulnerable, "na ongeldige base64: %r; herhaalde login: %r; auth-verbreking in log: %d" % (
        first.strip()[:80], second.strip()[:80], len(disc))


def main():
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
    with open(os.path.join(outdir, "cve-results-%s.json" % mode), "w") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
