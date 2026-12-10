#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Functionele tests voor Dovecot/Pigeonhole in een geisoleerde container.

Alleen synthetische accounts op localhost. Python 3.6 (AlmaLinux 8), alleen
standaardbibliotheek. Resultaten als JSON en Markdown.

Gebruik: dovecot_tests.py <uitvoermap>
"""
import base64
import imaplib
import json
import os
import poplib
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import time
import zlib

HOST = "127.0.0.1"
CA = "/etc/dovecot/test-ca/ca.crt"
LMTP_SOCKET = "/var/run/dovecot/lmtp"
MAILHOME = "/home/da-owner/imap/example.test"
USERS = {
    "pam": ("da-pamuser", "PamTest-Only-123", "/home/da-pamuser"),
    "alice": ("alice@example.test", "VirtTest-Only-alice", MAILHOME + "/alice"),
    "bob": ("bob@example.test", "VirtTest-Only-bob", MAILHOME + "/bob"),
    "quota": ("quotauser@example.test", "VirtTest-Only-quotauser", MAILHOME + "/quotauser"),
}

RESULTS = []
TESTS = []


def ctx():
    c = ssl.create_default_context(cafile=CA)
    c.check_hostname = False  # certificaat is voor mail.example.test; we verbinden met 127.0.0.1
    return c


def test(name, area):
    def deco(fn):
        fn._test = (name, area)
        TESTS.append(fn)
        return fn
    return deco


def run(cmd, timeout=60, check=True):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=timeout, universal_newlines=True)
    if check and p.returncode != 0:
        raise AssertionError("commando mislukt (%d): %s\n%s" % (p.returncode, " ".join(cmd), p.stdout))
    return p.stdout


def msg(subject, body="Synthetisch testbericht.\r\n", extra=""):
    return ("From: tester@example.test\r\nTo: rcpt@example.test\r\n"
            "Subject: %s\r\nMessage-ID: <%s@example.test>\r\n%s\r\n%s" %
            (subject, str(time.time()).replace(".", ""), extra, body))


def lmtp_deliver(rcpt, data):
    s = smtplib.LMTP(LMTP_SOCKET)
    try:
        s.ehlo("tester.example.test")
        return s.sendmail("tester@example.test", [rcpt], data)
    finally:
        try:
            s.quit()
        except Exception:
            pass


def imaps_login(user):
    login, pw, _ = USERS[user]
    m = imaplib.IMAP4_SSL(HOST, 993, ssl_context=ctx())
    m.login(login, pw)
    return m


def wait_for(fn, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        r = fn()
        if r:
            return r
        time.sleep(0.2)
    return fn()


# ---------------------------------------------------------------- tests

@test("Configuratie valideert (doveconf -n)", "configuratie")
def t_config():
    out = run(["doveconf", "-n"])
    assert "auth_cache_size = 0" in out
    assert re.search(r"auth_mechanisms = plain", out)
    return "doveconf -n OK (%d regels)" % len(out.splitlines())


@test("Versie bevat eigen revisie-aanduiding", "build")
def t_version():
    out = run(["dovecot", "--version"]).strip()
    expected = os.environ.get("EXPECT_REVISION", "")
    if expected:
        assert expected in out, out
    return out


@test("Pigeonhole gebouwd tegen deze Dovecot (revisie en ABI)", "pigeonhole")
def t_pigeonhole_version():
    lib = "/usr/lib/dovecot/libdovecot-sieve.so.0"
    data = open(os.path.realpath(lib), "rb").read()
    m = re.search(rb"[0-9]+\.[0-9]+\.[0-9]+(-[0-9]+)? \([0-9a-f]+[^)]*\)", data)
    expected = os.environ.get("EXPECT_REVISION", "")
    if expected:
        assert expected.encode() in data, "revisie ontbreekt in %s" % lib
    log = open("/var/log/dovecot.log", errors="replace").read()
    assert "ABI version" not in log, "ABI-melding in log"
    return "Pigeonhole %s" % (m.group(0).decode() if m else "?")


@test("IMAP 143: plaintext-login geweigerd zonder TLS", "imap")
def t_imap_plain_refused():
    m = imaplib.IMAP4(HOST, 143)
    typ, caps = m.capability()
    capstr = caps[0].decode()
    assert "LOGINDISABLED" in capstr, capstr
    try:
        m.login(*USERS["alice"][:2])
        raise AssertionError("login zonder TLS werd geaccepteerd")
    except imaplib.IMAP4.error:
        pass
    m.logout()
    return "LOGINDISABLED vóór STARTTLS"


@test("IMAP 143 STARTTLS + login (passwd-file)", "imap")
def t_imap_starttls():
    m = imaplib.IMAP4(HOST, 143)
    m.starttls(ssl_context=ctx())
    typ, caps = m.capability()
    capstr = caps[0].decode()
    assert "AUTH=PLAIN" in capstr, capstr
    assert "AUTH=LOGIN" not in capstr and "AUTH=CRAM" not in capstr, capstr
    m.login(*USERS["alice"][:2])
    typ, _ = m.select("INBOX")
    assert typ == "OK"
    m.logout()
    return "alleen AUTH=PLAIN geadverteerd; login OK"


@test("IMAPS 993 login (PAM-systeemgebruiker)", "auth-pam")
def t_imaps_pam():
    m = imaps_login("pam")
    typ, data = m.list()
    m.logout()
    return "LIST: %d mappen" % len(data)


@test("Verkeerd wachtwoord geweigerd (PAM en passwd-file)", "auth")
def t_bad_password():
    for u in ("pam", "alice"):
        m = imaplib.IMAP4_SSL(HOST, 993, ssl_context=ctx())
        try:
            m.login(USERS[u][0], "fout-wachtwoord")
            raise AssertionError("verkeerd wachtwoord geaccepteerd voor %s" % u)
        except imaplib.IMAP4.error:
            pass
        m.shutdown()
    return "beide geweigerd"


@test("Special-use mappen uit DirectAdmin-namespace", "imap")
def t_special_use():
    m = imaps_login("alice")
    typ, data = m.list()
    names = b"\n".join(data).decode()
    for box in ("Drafts", "Sent", "Trash", "Junk"):
        assert box in names, names
    assert "\\Sent" in names and "\\Trash" in names
    m.logout()
    return "Drafts/Sent/Trash/Junk aanwezig met special-use"


@test("LMTP-aflevering via Unix-socket", "lmtp")
def t_lmtp():
    st = os.stat(LMTP_SOCKET)
    mode = oct(st.st_mode & 0o777)
    assert (st.st_mode & 0o777) == 0o660, mode
    for u in ("alice", "pam"):
        r = lmtp_deliver(USERS[u][0], msg("LMTP test %s" % u))
        assert not r, r
    m = imaps_login("alice")
    m.select("INBOX")
    typ, data = m.search(None, 'SUBJECT', '"LMTP test alice"')
    assert data[0].split(), "bericht niet gevonden"
    m.logout()
    return "socket mode %s; afgeleverd bij virtuele en PAM-gebruiker" % mode


@test("LMTP luistert niet op TCP", "lmtp")
def t_lmtp_no_tcp():
    out = run(["ss", "-ltnp"])
    assert ":24 " not in out, out
    return "geen TCP-poort 24"


@test("Maildir-opslag en mailcompressie (zstd)", "opslag")
def t_maildir_compress():
    lmtp_deliver(USERS["bob"][0], msg("Compressie", body="X" * 20000 + "\r\n"))
    home = USERS["bob"][2]
    files = []

    def find():
        found = []
        for sub in ("new", "cur"):
            d = os.path.join(home, "Maildir", sub)
            if os.path.isdir(d):
                found += [os.path.join(d, f) for f in os.listdir(d)]
        return found
    files = wait_for(find)
    assert files, "geen bestanden in Maildir"
    with open(files[-1], "rb") as f:
        head = f.read(4)
    assert head == b"\x28\xb5\x2f\xfd", "geen zstd-magic: %r" % head
    m = imaps_login("bob")
    m.select("INBOX")
    typ, data = m.search(None, 'SUBJECT', '"Compressie"')
    num = data[0].split()[-1]
    typ, data = m.fetch(num, "(BODY[TEXT])")
    assert b"XXXXXXXXXX" in data[0][1]
    m.logout()
    return "bestand zstd-gecomprimeerd op schijf, leesbaar via IMAP"


@test("IMAP COMPRESS=DEFLATE (netwerkcompressie)", "imap-compress")
def t_imap_compress():
    s = socket.create_connection((HOST, 993), timeout=15)
    s = ctx().wrap_socket(s)
    f = s.makefile("rb")
    f.readline()
    login, pw, _ = USERS["alice"]
    s.sendall(b'a LOGIN "%s" "%s"\r\n' % (login.encode(), pw.encode()))
    caps = b""
    while True:
        line = f.readline()
        caps += line
        if line.startswith(b"a "):
            assert b"a OK" in line, line
            break
    s.sendall(b"b CAPABILITY\r\n")
    capline = b""
    while True:
        line = f.readline()
        capline += line
        if line.startswith(b"b "):
            break
    assert b"COMPRESS=DEFLATE" in capline, capline
    s.sendall(b"c COMPRESS DEFLATE\r\n")
    line = f.readline()
    assert line.startswith(b"c OK"), line
    comp = zlib.compressobj(6, zlib.DEFLATED, -15)
    decomp = zlib.decompressobj(-15)
    s.sendall(comp.compress(b"d NOOP\r\n") + comp.flush(zlib.Z_SYNC_FLUSH))
    buf = b""
    end = time.time() + 10
    while b"d OK" not in buf and time.time() < end:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += decomp.decompress(chunk)
    assert b"d OK" in buf, buf
    s.close()
    advertised = re.findall(rb"COMPRESS=\w+", capline)
    return "NOOP via DEFLATE OK; geadverteerd: %s" % b" ".join(advertised).decode()


@test("POP3 110 STLS + login", "pop3")
def t_pop3():
    lmtp_deliver(USERS["alice"][0], msg("POP3 test"))
    p = poplib.POP3(HOST, 110, timeout=15)
    p.stls(context=ctx())
    p.user(USERS["alice"][0])
    p.pass_(USERS["alice"][1])
    count, size = p.stat()
    assert count >= 1
    resp, lines, octets = p.retr(1)
    uidl = p.uidl()
    p.quit()
    return "%d berichten; UIDL voorbeeld %s" % (count, uidl[1][0] if uidl[1] else "-")


@test("POP3S 995 login (PAM)", "pop3")
def t_pop3s():
    p = poplib.POP3_SSL(HOST, 995, context=ctx(), timeout=15)
    p.user(USERS["pam"][0])
    p.pass_(USERS["pam"][1])
    count, size = p.stat()
    p.quit()
    return "%d berichten" % count


@test("TLS: minimaal TLSv1.2, TLSv1.1 geweigerd", "tls")
def t_tls_versions():
    res = {}
    for flag in ("-tls1_1", "-tls1_2", "-tls1_3"):
        p = subprocess.run(["openssl", "s_client", "-connect", "%s:993" % HOST, flag,
                            "-CAfile", CA, "-servername", "mail.example.test"],
                           input="", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=20)
        ok = "Verify return code: 0 (ok)" in p.stdout and "Cipher is (NONE)" not in p.stdout
        res[flag] = ok
    assert not res["-tls1_1"], "TLSv1.1 werd geaccepteerd"
    assert res["-tls1_2"] and res["-tls1_3"], res
    return "TLSv1.1 geweigerd; TLSv1.2 en TLSv1.3 OK, certificaatketen geverifieerd"


@test("Quota: GETQUOTAROOT en weigering bij overschrijding", "quota")
def t_quota():
    m = imaps_login("quota")
    typ, data = m.getquotaroot("INBOX")
    text = repr(data)
    assert "STORAGE" in text, text
    m.logout()
    big = msg("Te groot", body=("Q" * 998 + "\r\n") * 100)  # ~100 kB > 64 kB quota
    try:
        r = lmtp_deliver(USERS["quota"][0], big)
        raise AssertionError("bericht boven quota werd geaccepteerd: %r" % (r,))
    except smtplib.SMTPRecipientsRefused as e:
        code = list(e.recipients.values())[0][0]
    except smtplib.SMTPDataError as e:
        code = e.smtp_code
    assert 500 <= code < 600, code
    out = run(["doveadm", "quota", "get", "-u", USERS["quota"][0]])
    assert "STORAGE" in out, out
    return "quota zichtbaar (%s); te groot bericht geweigerd met %d" % (text.strip()[:80], code)


def managesieve(user, commands):
    """Minimale ManageSieve-client (RFC 5804) met STARTTLS en AUTHENTICATE PLAIN."""
    s = socket.create_connection((HOST, 4190), timeout=15)
    f = s.makefile("rb")

    def read_resp():
        lines = []
        while True:
            line = f.readline()
            if not line:
                raise AssertionError("verbinding gesloten")
            lines.append(line)
            m = re.match(rb".*\{(\d+)\}\r\n$", line)
            if m:
                lines.append(f.read(int(m.group(1))))
                continue
            if re.match(rb"^(OK|NO|BYE)", line):
                return b"".join(lines)
    greet = read_resp()
    s.sendall(b"STARTTLS\r\n")
    r = read_resp()
    assert r.startswith(b"OK"), r
    s = ctx().wrap_socket(s)
    f = s.makefile("rb")
    caps = read_resp()  # capabilities na STARTTLS
    login, pw, _ = USERS[user]
    tok = base64.b64encode(b"\0" + login.encode() + b"\0" + pw.encode())
    s.sendall(b'AUTHENTICATE "PLAIN" "' + tok + b'"\r\n')
    r = read_resp()
    assert r.startswith(b"OK"), r
    out = []
    for c in commands:
        s.sendall(c)
        out.append(read_resp())
    s.sendall(b"LOGOUT\r\n")
    s.close()
    return greet + caps, out


def literal(script):
    b = script.encode()
    return b"{%d+}\r\n" % len(b) + b


@test("ManageSieve: STARTTLS, PUTSCRIPT, SETACTIVE, CHECKSCRIPT", "managesieve")
def t_managesieve():
    script = ('require ["fileinto", "mailbox"];\r\n'
              'if header :contains "subject" "SIEVE-JUNK" { fileinto :create "Junk"; stop; }\r\n'
              'if header :contains "subject" "SIEVE-NEW" { fileinto :create "Gefilterd"; stop; }\r\n')
    caps, out = managesieve("alice", [
        b'PUTSCRIPT "test" ' + literal(script) + b"\r\n",
        b'SETACTIVE "test"\r\n',
        b"LISTSCRIPTS\r\n",
        b"CHECKSCRIPT " + literal("require [\"onbekend\"];\r\n") + b"\r\n",
    ])
    assert b'"SIEVE"' in caps or b"SIEVE" in caps, caps
    assert out[0].startswith(b"OK"), out[0]
    assert out[1].startswith(b"OK"), out[1]
    assert b'"test" ACTIVE' in out[2], out[2]
    assert out[3].startswith(b"NO"), out[3]
    return "script geplaatst en actief; ongeldig script correct geweigerd"


@test("Sieve-filter bij LMTP-aflevering (fileinto, :create)", "sieve")
def t_sieve_filter():
    lmtp_deliver(USERS["alice"][0], msg("SIEVE-JUNK spamtest"))
    lmtp_deliver(USERS["alice"][0], msg("SIEVE-NEW nieuwe map"))
    m = imaps_login("alice")
    found = {}
    for box in ("Junk", "Gefilterd"):
        typ, _ = m.select(box)
        assert typ == "OK", "map %s ontbreekt" % box
        typ, data = m.search(None, "ALL")
        found[box] = len(data[0].split())
        assert found[box] >= 1, box
    m.logout()
    return "afgeleverd in %s" % found


@test("Sieve-hulpprogramma's (sievec, sieve-test)", "pigeonhole")
def t_sieve_tools():
    path = "/tmp/t.sieve"
    with open(path, "w") as f:
        f.write('require "fileinto";\nif header :is "x-test" "1" { fileinto "INBOX.test"; }\n')
    run(["sievec", path])
    assert os.path.exists("/tmp/t.svbin")
    with open("/tmp/m.eml", "w") as f:
        f.write("X-Test: 1\nSubject: s\n\nbody\n")
    out = run(["sieve-test", path, "/tmp/m.eml"])
    assert "INBOX.test" in out, out
    return "sievec en sieve-test OK"


@test("doveadm user/auth test", "auth")
def t_doveadm():
    out = run(["doveadm", "user", USERS["alice"][0]])
    assert "home" in out
    out = run(["doveadm", "auth", "test", USERS["pam"][0], USERS["pam"][1]])
    assert "succeeded" in out, out
    return "doveadm user/auth test OK"


@test("Reload en herstart", "service")
def t_reload_restart():
    run(["doveadm", "reload"])
    time.sleep(2)
    m = imaps_login("alice")
    m.logout()
    run(["doveadm", "stop"])

    def stopped():
        return subprocess.run(["pgrep", "-x", "dovecot"], stdout=subprocess.PIPE).returncode != 0
    assert wait_for(stopped, 15), "dovecot stopt niet"
    run(["dovecot"])
    assert wait_for(lambda: os.path.exists("/var/run/dovecot/master.pid"), 15)
    time.sleep(2)
    m = wait_for(lambda: _try_login(), 15)
    assert m, "na herstart geen login mogelijk"
    return "reload, stop en start OK"


def _try_login():
    try:
        m = imaps_login("alice")
        m.logout()
        return True
    except Exception:
        return False


@test("Geen panics/fatale fouten in logs", "stabiliteit")
def t_logs_clean():
    bad = []
    for lf in ("/var/log/dovecot.log", "/var/log/dovecot-lmtp-errors.log", "/var/log/dovecot-sieve-errors.log"):
        if os.path.exists(lf):
            for line in open(lf, errors="replace"):
                if re.search(r"Panic|Fatal|segfault|killed with signal", line):
                    bad.append(line.strip())
    assert not bad, "\n".join(bad[:20])
    return "geen Panic/Fatal"


def main():
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    tests = TESTS
    failed = 0
    for t in tests:
        name, area = t._test
        start = time.time()
        try:
            detail = t() or ""
            status = "PASS"
        except Exception as e:  # noqa
            detail = "%s: %s" % (type(e).__name__, e)
            status = "FAIL"
            failed += 1
        dur = time.time() - start
        RESULTS.append({"test": name, "gebied": area, "status": status, "detail": str(detail)[:2000], "duur_s": round(dur, 2)})
        print("[%s] %s (%.1fs) %s" % (status, name, dur, str(detail)[:300]), flush=True)
    with open(os.path.join(outdir, "functional-results.json"), "w") as f:
        json.dump(RESULTS, f, indent=2, ensure_ascii=False)
    with open(os.path.join(outdir, "functional-results.md"), "w") as f:
        f.write("# Functionele tests\n\n| Gebied | Test | Resultaat | Detail |\n|---|---|---|---|\n")
        for r in RESULTS:
            d = r["detail"].replace("|", "\\|").replace("\n", " ")[:300]
            f.write("| %s | %s | %s | %s |\n" % (r["gebied"], r["test"], r["status"], d))
        f.write("\nTotaal: %d tests, %d mislukt.\n" % (len(RESULTS), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
