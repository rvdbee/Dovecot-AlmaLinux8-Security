# -*- coding: utf-8 -*-
"""Mailstromen door de volledige DirectAdmin-achtige stack in de test-VM:
Exim (DirectAdmin-configuratie) -> LMTP -> Dovecot, IMAP/POP3, Roundcube
(login, versturen, Sieve-filter via de managesieve-plugin), doorsturen,
quota, herstarts en een Exim-wachtrij die na een Dovecot-storing wordt
afgeleverd. Alleen synthetische accounts.

Gebruik: platform-python -I -B mailflows.py <label> <uitvoermap>
(tests/vm/integration.py importeert ook de Roundcube-client hieruit.)"""
import http.cookiejar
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
import urllib.parse
import urllib.request
from email.mime.text import MIMEText

socket.setdefaulttimeout(30)
PW = dict((u, "VirtTest-Only-" + u) for u in ("alice", "bob", "quotauser"))
RC = "http://127.0.0.1/roundcube/"
CTX = ssl.SSLContext(ssl.PROTOCOL_TLS)
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
RESULTS = []
TAG = "onbekend"
MAILHOME = "/home/da-owner/imap/example.test"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def sh(cmd, timeout=120):
    p = subprocess.run(cmd, shell=isinstance(cmd, str), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=timeout)
    return p.returncode, p.stdout


# Exim citeert bij een fout soms de expansie uit exim.conf. Die komt uit het
# DirectAdmin-pakket en hoort niet in openbare logs: weglaten.
EXPANSION = re.compile(r'"[^"\n]*\$[^"\n]*"')


def redact(text):
    return EXPANSION.sub('"<expansie uit exim.conf weggelaten>"', text)


def exim_log(n=40):
    rc, path = sh(["/usr/sbin/exim", "-bP", "-n", "log_file_path"])
    base = (path.strip().split(":")[0] or "/var/spool/exim/log/%slog")
    res = []
    for kind in ("main", "reject", "panic"):
        p = base.replace("%s", kind).replace("%D", time.strftime("%Y%m%d"))
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                res.append("--- %s:\n%s" % (p, "".join(f.readlines()[-n:])))
        except (IOError, OSError):
            pass
    return redact("\n".join(res))


def roundcube_errors(n=15):
    """Staart van de Roundcube-, Apache- en PHP-foutlogs (alleen test-VM;
    synthetische accounts)."""
    out = []
    for p in ("/var/log/roundcube/errors.log", "/var/www/html/roundcube/logs/errors.log",
              "/var/log/roundcube/userlogins.log", "/var/log/httpd/error_log",
              "/var/log/php-fpm/www-error.log", "/var/log/php-fpm/error.log"):
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                out.append("--- %s:\n%s" % (p, "".join(f.readlines()[-n:])))
        except (IOError, OSError):
            pass
    return "\n".join(out) if out else "(geen Roundcube-, Apache- of PHP-foutlog)"


class _Redirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, hist):
        self.hist = hist

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hist.append("%s %d -> %s" % (req.get_method(), code, newurl))
        return urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)


def imap(user):
    m = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=CTX)
    m.login("%s@example.test" % user, PW[user])
    return m


def find(user, needle, mailbox="INBOX", timeout=45):
    """Wacht tot een bericht met 'needle' in het onderwerp in de map staat."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            m = imap(user)
            typ, _ = m.select('"%s"' % mailbox)
            if typ == "OK":
                typ, data = m.search(None, "SUBJECT", '"%s"' % needle)
                if data and data[0]:
                    num = data[0].split()[-1]
                    typ, msg = m.fetch(num, "(RFC822.HEADER)")
                    m.logout()
                    return msg[0][1].decode("utf-8", "replace")
            m.logout()
        except Exception:  # noqa
            pass
        time.sleep(1.5)
    return None


def smtp_send(rcpt, subject, body="testinhoud\r\n", port=25, sender="bob@example.test", size=0):
    msg = MIMEText(body + ("x" * 76 + "\n") * (size // 77), "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = rcpt
    msg["Message-ID"] = "<%s.%s@example.test>" % (re.sub(r'\W', '', subject), TAG)
    s = smtplib.SMTP("127.0.0.1", port, timeout=60)
    s.ehlo("client.example.test")
    s.sendmail(sender, [rcpt], msg.as_string())
    s.quit()


def queue_ids(needle=None):
    rc, out = sh(["/usr/sbin/exim", "-bp"])
    ids = re.findall(r'^\s*\S+\s+\S+\s+([0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4})', out, re.M)
    if needle is None:
        return ids
    res = []
    for i in ids:
        rc, hdr = sh(["/usr/sbin/exim", "-Mvh", i])
        if needle in hdr:
            res.append(i)
    return res


def flow(fid, title):
    def deco(fn):
        def run():
            t0 = time.time()
            try:
                detail = fn() or ""
                st = "PASS"
            except Exception as e:  # noqa
                detail = "%s: %s\n%s" % (type(e).__name__, e, exim_log(15))
                st = "FAIL"
            RESULTS.append({"id": fid, "titel": title, "status": st, "detail": str(detail)[:4000],
                            "duur_s": round(time.time() - t0, 1)})
            print("[%s] %s: %s" % (st, title, str(detail)[:600 if st == "PASS" else 3000]), flush=True)
        FLOWS.append(run)
        return run
    return deco


FLOWS = []


# ---------------------------------------------------------------------------
# Roundcube (HTTP, zoals een browser)

class Roundcube(object):
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.hist = []
        self.status = []
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), _Redirects(self.hist))
        self.token = None

    def req(self, query, data=None, ajax=False):
        url = RC + ("?" + urllib.parse.urlencode(query) if query else "")
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        r = urllib.request.Request(url, data=body)
        if ajax and self.token:
            r.add_header("X-Roundcube-Request", self.token)
        with self.op.open(r, timeout=60) as resp:
            text = resp.read().decode("utf-8", "replace")
            final = resp.geturl()
            self.status.append("%s %s" % ("POST" if body is not None else "GET", resp.getcode()))
        m = re.search(r'"request_token":"([^"]+)"', text) or re.search(r'name="_token" value="([^"]+)"', text)
        if m:
            self.token = m.group(1)
        return text, final

    def login(self, user):
        del self.hist[:], self.status[:]
        self.req({"_task": "login"})
        token = bool(self.token)
        text, final = self.req({"_task": "login"}, {
            "_token": self.token, "_task": "login", "_action": "login", "_timezone": "Europe/Amsterdam",
            "_url": "", "_user": "%s@example.test" % user, "_pass": PW[user]})
        if "_task=mail" not in final and '"task":"mail"' not in text:
            msg = re.findall(r'display_message\(([^)]{0,200})', text) or re.findall(
                r'class="[^"]*(?:error|warning)[^"]*"[^>]*>([^<]{0,200})', text)
            diag = {"http": self.status, "omleidingen": self.hist, "token_op_loginpagina": token,
                    "cookies": sorted(set(c.name for c in self.jar)),
                    "loginformulier": "rcmloginuser" in text,
                    "js": sorted(set(re.findall(r'rcmail\.([a-z_]+)\(', text)))[:25],
                    "task_in_env": re.findall(r'"task":"([a-z]+)"', text)[:3],
                    "titel": (re.findall(r'<title>([^<]{0,80})', text) or [""])[0],
                    "tekst": re.sub(r'\s+', ' ', re.sub(r'<[^>]*>', ' ', text)).strip()[:160]}
            raise AssertionError("Roundcube-login mislukt (eindigde op %s); melding: %s; diagnose: %s\n%s" % (
                final, msg[:2], json.dumps(diag, sort_keys=True), roundcube_errors()))
        return final

    def send(self, to, subject, body):
        text, final = self.req({"_task": "mail", "_action": "compose"})
        cid = re.search(r'_id=([0-9a-zA-Z]+)', final) or re.search(r'"compose_id":"([^"]+)"', text)
        ident = re.search(r'name="_from"[^>]*>\s*<option value="(\d+)"', text)
        assert cid and ident, "compose-scherm zonder compose-id of identiteit"
        text, final = self.req({"_task": "mail", "_unlock": "loading%d" % int(time.time()), "_framed": "1"}, {
            "_token": self.token, "_task": "mail", "_action": "send", "_id": cid.group(1),
            "_from": ident.group(1), "_to": to, "_cc": "", "_bcc": "", "_replyto": "", "_followupto": "",
            "_subject": subject, "editorSelector": "plain", "_priority": "0", "_store_target": "Sent",
            "_draft_saveid": "", "_draft": "", "_is_html": "0", "_framed": "1", "_message": body})
        if "sent_successfully" not in text:
            err = re.findall(r'display_message\((.{0,300}?)\);', text)
            raise AssertionError("Roundcube meldt geen verzending: %s" % err[:3])

    def sieve_raw(self, script):
        self.req({"_task": "settings", "_action": "plugin.managesieve"})
        text, _ = self.req({"_task": "settings", "_action": "plugin.managesieve-saveraw"}, {
            "_token": self.token, "_set": "roundcube", "rawsetcontent": script, "_framed": "1"})
        if "filtersaveerror" in text or "sieve_errors" in text:
            raise AssertionError("Sieve-script geweigerd: %s" % re.findall(r'sieve_errors[^;]{0,300}', text))
        text, _ = self.req({"_task": "settings", "_action": "plugin.managesieve-action", "_remote": "1"}, {
            "_token": self.token, "_act": "setact", "_set": "roundcube", "_remote": "1"}, ajax=True)
        if "activateerror" in text:
            raise AssertionError("activeren van de filterset mislukt")


# ---------------------------------------------------------------------------

def maildir_files(user):
    res = {}
    for sub in ("new", "cur"):
        d = os.path.join(MAILHOME, user, "Maildir", sub)
        if os.path.isdir(d):
            for n in os.listdir(d):
                res[n.split(":")[0]] = os.path.join(d, n)
    return res


@flow("exim-lmtp", "Ontvangst via Exim (SMTP poort 25), LMTP-aflevering en Maildir met compressie")
def f_receive():
    before = maildir_files("alice")
    subj = "EXIM-LMTP %s" % TAG
    smtp_send("alice@example.test", subj, body="Te comprimeren inhoud. " * 400 + "\r\n")
    hdr = find("alice", subj)
    assert hdr, "bericht niet afgeleverd"
    m = re.search(r'with \S+ \(Exim ([0-9.]+)\)', hdr)
    assert m, "geen Exim-Received-regel"
    new = [p for k, p in maildir_files("alice").items() if k not in before]
    assert new, "geen nieuw bestand in de Maildir van alice"
    plain = []
    for p in new:
        with open(p, "rb") as f:
            if f.read(4) != ZSTD_MAGIC:
                plain.append(os.path.basename(p))
    assert not plain, "niet gecomprimeerd opgeslagen: %s" % plain
    return "afgeleverd; Received door Exim %s; %d nieuw(e) Maildir-bestand(en), zstd-gecomprimeerd" % (
        m.group(1), len(new))


@flow("imap-pop3", "Lezen via IMAP en POP3")
def f_read():
    subj = "LEZEN %s" % TAG
    smtp_send("alice@example.test", subj, body="regel 1\r\nregel 2\r\n")
    assert find("alice", subj), "niet via IMAP gevonden"
    p = poplib.POP3_SSL("127.0.0.1", 995, context=CTX)
    p.user("alice@example.test")
    p.pass_(PW["alice"])
    n, size = p.stat()
    found = False
    for i in range(n, max(0, n - 10), -1):
        lines = p.top(i, 0)[1]
        if any(subj.encode() in l for l in lines):
            found = True
            break
    p.quit()
    assert found, "niet via POP3 gevonden"
    return "IMAP en POP3 (%d berichten in de POP3-inbox)" % n


@flow("roundcube-login", "Roundcube: inloggen (IMAP via Dovecot)")
def f_rc_login():
    rc = Roundcube()
    final = rc.login("alice")
    return "ingelogd (%s)" % final.split("?", 1)[-1][:60]


# Diagnose bij een geweigerde ontvanger. Alles hieronder drukt alleen vaste
# meldingen van Exim, router- en transportnamen, paden, foutcodes en
# bestandsrechten af: nooit tekst uit exim.conf of exim.pl (DirectAdmin).
ROUTE_KEEP = [re.compile(p) for p in (
    r'^[A-Za-z0-9_-]+ router (skipped: [a-z_ ]+|declined|called for \S+|forced address failure)',
    r'^routed by [A-Za-z0-9_-]+ router$',
    r'^calling [A-Za-z0-9_-]+ router$',
    r'^checking (domains|local_parts|senders|require_files|condition|for local user)$',
    r'^Starting Perl interpreter$',
    r'^no more routers$',
    r'^queued for [A-Za-z0-9_-]+ transport',
)]
RESULT_RE = re.compile(r'(is undeliverable: .*|router = [A-Za-z0-9_-]+, transport = [A-Za-z0-9_-]+|verified$|'
                       r'failed to verify: .*|cannot be resolved at this time: .*)')


def addr_result(out):
    """Alleen de uitkomstregel van exim -bt/-bv (vaste tekst en namen)."""
    hits = [m.group(1) for m in (RESULT_RE.search(l.strip()) for l in out.splitlines()) if m]
    if not hits:
        return "(geen uitkomst)"
    # Een eigen melding uit exim.conf (cannot_route_message, expansiefout)
    # kan tekst van DirectAdmin bevatten: alleen korte meldingen zonder
    # expansietekens tonen.
    head, sep, msg = hits[-1].partition(": ")
    if sep and (re.search(r'[${}"\'\\]', msg) or len(msg) > 60):
        msg = "(melding weggelaten)"
    return head + sep + msg


STRACE_SKIP = re.compile(r'^/(usr/(lib|lib64|libexec|share|local/(lib|lib64|share))|lib|lib64|proc|sys|dev|run/nscd|etc/exim[./]|etc/system-fips|'
                         r'etc/(ld\.so|localtime|nsswitch|host\.conf|resolv\.conf|gai\.conf|hosts|passwd|group|'
                         r'shadow|services|protocols|ssl|pki|crypto-policies|selinux|login\.defs)|var/lib/sss)')
STRACE_LINE = re.compile(r'^(?:\d+\s+)?([a-z0-9_]+)\((?:AT_FDCWD, |-?\d+, )?"([^"]*)"[^=]*=\s*(-1 ([A-Z]+)|\d+)')
CREDS_LINE = re.compile(r'^(?:\d+\s+)?(set(?:res)?[ug]id|setgroups)\(([^)]*)\)\s*=\s*0')


def strace_summary(path):
    """Uit een strace-bestand: mislukte bestandstoegang (systeemaanroep, pad,
    foutcode), gelezen paden buiten het systeem, en wisselingen van uid/gid."""
    fails, seen, creds = [], [], []
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError as e:
        return "strace: %s" % e
    for line in lines:
        m = CREDS_LINE.search(line)
        if m:
            c = "%s(%s)" % (m.group(1), m.group(2)[:40])
            if c not in creds:
                creds.append(c)
            continue
        m = STRACE_LINE.search(line)
        if not m or m.group(1) in ("execve", "readlink", "getcwd") or STRACE_SKIP.search(m.group(2) or "/"):
            continue
        p = m.group(2)
        if not p.startswith("/"):
            continue
        if m.group(4):
            e = "%s %s %s" % (m.group(1), p, m.group(4))
            if e not in fails:
                fails.append(e)
        elif p not in seen:
            seen.append(p)
    return ("uid/gid: %s\n    mislukt: %s\n    geopend: %s" % (
        " ".join(creds[-6:]) or "-", "; ".join(fails[:25]) or "-", " ".join(seen[:30]) or "-"))


PURE_VAR = re.compile(r'^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$')
DBG_ITEM = re.compile(r'(considering|value|result): (.*)$')


DECISION = re.compile(r'^([A-Za-z0-9_-]+ router (skipped: [a-z_ ]+$|skipped: verify [0-9 ]+$|declined for |passed for |'
                      r'forced address failure|called for )|[A-Za-z0-9_-]+ router: defer for |'
                      r'routed by [A-Za-z0-9_-]+ router|no more routers|"more" ?(=|is) ?false|'
                      r'DNS lookup of \S+ \([A-Z]+\) (gave [A-Za-z_]+|succeeded)|'
                      r'(lowest numbered MX record points to local host|remote host address is the local host)'
                      r'(: \S+: (passed to next router|configured to try delivery anyway|address failed|domain changed))?)')


def route_walk(args, max_vars=8):
    """De weg langs alle routers voor één adres: per router de enkelvoudige
    variabelen die de voorwaarden opvragen (naam=waarde, ook vanuit exim.pl),
    korte uitkomsten (yes/no/true/false) en de vaste beslisregels van Exim.
    Geen expansietekst, lijsten of meldingen uit exim.conf of exim.pl."""
    rcode, o = sh(["/usr/sbin/exim", "-d+route+expand"] + args)
    steps, cur, pending = [], None, None
    for raw in o.splitlines():
        line = re.sub(r'^\s*[0-9]+\s', '', raw).strip()
        m = re.search(r'-+> ([A-Za-z0-9_-]+) router <-+', line)
        if m:
            cur = {"r": m.group(1), "vars": [], "res": [], "dec": []}
            steps.append(cur)
            pending = None
            continue
        if cur is None:
            continue
        d = DECISION.search(line.lstrip("\u2500\u2502\u251c\u2570\u256d\u254e|\\/_- "))
        if d:
            cur["dec"].append(d.group(0).strip()[:80])
            continue
        m = DBG_ITEM.search(line)
        if not m:
            continue
        kind, val = m.group(1), m.group(2).strip()
        if kind == "considering":
            v = PURE_VAR.match(val)
            pending = v.group(1) if v else None
        elif kind == "value" and pending:
            pv = "%s=%s" % (pending, val[:50] if not re.search(r'[${}"\'\\]', val) else "(weggelaten)")
            if pv not in cur["vars"]:
                cur["vars"].append(pv)
            pending = None
        elif kind == "result" and re.match(r'^(yes|no|true|false|0|1)$', val):
            cur["res"].append(val)
    parts = []
    for st in steps:
        info = []
        if st["vars"]:
            info.append(" ".join(st["vars"][:max_vars]))
        if st["res"]:
            info.append("uitkomsten " + " ".join(st["res"][-6:]))
        parts.append("%s%s: %s" % (st["r"], " [%s]" % "; ".join(info) if info else "",
                                   " / ".join(st["dec"]) or "-"))
    return "rc %d, %s\n      " % (rcode, addr_result(o)) + "\n      ".join(parts)


def strace_cmd(cmd):
    out = "/var/tmp/da8-strace.txt"
    rc, o = sh(["strace", "-f", "-qq", "-o", out, "-e",
                "trace=%file,setuid,setgid,setresuid,setresgid,setgroups"] + cmd)
    return o, strace_summary(out)


def stat_line(p):
    import grp
    import pwd
    try:
        st = os.lstat(p)
    except OSError as e:
        return "%s: %s" % (p, e.strerror)
    def name(f, i):
        try:
            return f(i)[0]
        except KeyError:
            return str(i)
    return "%s %o %s:%s" % (p, st.st_mode & 0o7777, name(pwd.getpwuid, st.st_uid), name(grp.getgrgid, st.st_gid))


DIAG_DONE = []


def submission_diag(rcpt="bob@example.test", user="alice"):
    """Na een geweigerde ontvanger bij het verzenden: uitkomst van adrestests
    in verschillende vormen, bestandstoegang (strace) bij een mislukte en een
    geslaagde test en bij de echte inzending op poort 587, en rechten."""
    if DIAG_DONE:
        return "(diagnose: zie de eerste fase)"
    DIAG_DONE.append(1)
    me = "%s@example.test" % user
    out = ["== Diagnose: geweigerde ontvanger bij verzenden =="]
    # 1. Uitkomst per vorm (zonder en met debuguitvoer)
    ctx = (("-bt (afzender root)", ["-bt", rcpt]),
           ("-bt -f alice", ["-bt", "-f", me, rcpt]),
           ("-bv -f alice", ["-bv", "-f", me, rcpt]),
           ("-bt -f alice -oMai alice", ["-bt", "-f", me, "-oMai", me, rcpt]),
           ("-bt -f alice -oMa 127.0.0.1", ["-bt", "-f", me, "-oMa", "127.0.0.1", rcpt]),
           ("-bt -f alice -oMa 127.0.0.1 -oMai alice", ["-bt", "-f", me, "-oMa", "127.0.0.1", "-oMai", me, rcpt]),
           ("-bt -f bob -oMai bob", ["-bt", "-f", rcpt, "-oMai", rcpt, rcpt]),
           ("-bt -f onbekend@example.test", ["-bt", "-f", "onbekend@example.test", rcpt]),
           ("-bt -f iemand@extern.test", ["-bt", "-f", "iemand@extern.test", rcpt]),
           ("-bt -f root@localhost", ["-bt", "-f", "root@localhost", rcpt]))
    for label, args in ctx:
        rcode, o = sh(["/usr/sbin/exim"] + args)
        out.append("exim %s: rc %d, %s" % (label, rcode, addr_result(o)))
    for label, args in (ctx[3], ctx[1]):
        out.append("routers bij %s: %s" % (label, route_walk(args)))
    # 2. Bestandstoegang bij -bt zonder en met debug, en bij -bv
    if sh(["sh", "-c", "command -v strace"])[0] != 0:
        sh(["dnf", "-y", "-q", "install", "strace"], timeout=300)
    for label, args in (ctx[1], ctx[3], ctx[0]):
        o, summ = strace_cmd(["/usr/sbin/exim"] + args)
        out.append("strace exim %s (%s):\n    %s" % (label, addr_result(o), summ))
    # 3. De echte inzending op poort 587, met strace op de Exim-daemon
    rcode, pid = sh(["systemctl", "show", "-p", "MainPID", "--value", "exim"])
    pid = pid.strip()
    st = None
    if pid.isdigit() and pid != "0":
        st = subprocess.Popen(["strace", "-f", "-qq", "-o", "/var/tmp/da8-strace-587.txt", "-e",
                               "trace=%file,setuid,setgid,setresuid,setresgid,setgroups", "-p", pid],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
    for host in ("127.0.0.1",):
        try:
            sm = smtplib.SMTP(host, 587, timeout=30)
            sm.ehlo("client.example.test")
            tls = sm.has_extn("starttls")
            if tls:
                sm.starttls(context=CTX)
                sm.ehlo("client.example.test")
            sm.login(me, PW[user])
            sm.mail(me)
            code, msg = sm.rcpt(rcpt)
            sm.rset()
            sm.quit()
            out.append("poort 587 via %s (%s), AUTH als %s: RCPT %d %s" % (
                host, "STARTTLS" if tls else "zonder TLS", user, code, msg.decode("utf-8", "replace")[:120]))
        except Exception as e:  # noqa
            out.append("poort 587 via %s: %s: %s" % (host, type(e).__name__, str(e)[:160]))
    if st:
        time.sleep(2)
        st.send_signal(2)
        try:
            st.wait(timeout=10)
        except subprocess.TimeoutExpired:
            st.kill()
        out.append("strace Exim-daemon tijdens poort 587:\n    %s" % strace_summary("/var/tmp/da8-strace-587.txt"))
    # 4. Rechten en de Exim-gebruiker
    rcode, o = sh(["/usr/sbin/exim", "-bP", "exim_user", "exim_group"])
    out.append("exim: %s" % " ".join(l.strip() for l in o.splitlines() if re.match(r'^exim_(user|group) = \S+$', l.strip())))
    out.append("id mail: %s" % sh(["id", "mail"])[1].strip()[:200])
    out.append("rechten: %s" % "; ".join(stat_line(p) for p in (
        "/etc/exim.pl", "/etc/exim.conf", "/etc/virtual", "/etc/virtual/domains", "/etc/virtual/domainowners",
        "/etc/virtual/example.test", "/etc/virtual/example.test/passwd", "/home/da-owner", "/home/da-owner/imap",
        MAILHOME, MAILHOME + "/bob")))
    text = "\n".join(out)
    print(text, flush=True)
    return "diagnose afgedrukt in het log (alleen in de eerste fase)"


@flow("roundcube-verzenden", "Roundcube: versturen via Exim (SMTP-authenticatie) naar een andere mailbox")
def f_rc_send():
    rc = Roundcube()
    rc.login("alice")
    subj = "ROUNDCUBE %s" % TAG
    try:
        rc.send("bob@example.test", subj, "Verzonden via Roundcube in de test-VM.")
    except AssertionError as e:
        raise AssertionError("%s\n%s" % (e, submission_diag()))
    hdr = find("bob", subj)
    assert hdr, "niet aangekomen bij bob"
    sent = find("alice", subj, mailbox="Sent", timeout=10)
    return "aangekomen bij bob%s" % ("; kopie in Verzonden" if sent else " (geen kopie in Sent gevonden)")


SIEVE = """require ["fileinto", "mailbox", "copy"];
if header :contains "subject" "SIEVE-TEST" { fileinto :create "Gefilterd"; stop; }
if header :contains "subject" "REDIRECT-TEST" { redirect :copy "bob@example.test"; }
"""


@flow("roundcube-sieve", "Roundcube: Sieve-filter aanmaken (managesieve) en toepassen bij aflevering")
def f_rc_sieve():
    rc = Roundcube()
    rc.login("alice")
    rc.sieve_raw(SIEVE)
    rcode, out = sh(["doveadm", "sieve", "list", "-u", "alice@example.test"])
    assert "roundcube ACTIVE" in out, "filterset niet actief: %s" % out
    subj = "SIEVE-TEST %s" % TAG
    smtp_send("alice@example.test", subj)
    assert find("alice", subj, mailbox="Gefilterd"), "niet in map Gefilterd"
    assert not find("alice", subj, timeout=3), "ook in INBOX: filter niet toegepast"
    return "filterset actief via Roundcube; bericht in 'Gefilterd'"


@flow("doorsturen", "Doorsturen: DirectAdmin-forwarder (Exim) en Sieve-redirect (Dovecot -> Exim)")
def f_forward():
    subj = "FORWARDER %s" % TAG
    smtp_send("doorstuur@example.test", subj)
    assert find("bob", subj), "forwarder doorstuur@ -> bob werkt niet"
    # Het redirect-filter zet normaal de Roundcube-stroom; lukte die niet,
    # dan hier via doveadm, zodat Dovecot -> Exim los daarvan getest wordt.
    how = "filter via Roundcube"
    rcode, out = sh(["doveadm", "sieve", "list", "-u", "alice@example.test"])
    if "roundcube ACTIVE" not in out:
        p = subprocess.run(["doveadm", "sieve", "put", "-a", "-u", "alice@example.test", "roundcube"],
                           input=SIEVE.encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        assert p.returncode == 0, "doveadm sieve put mislukt: %s" % p.stdout.decode("utf-8", "replace")[-300:]
        how = "filter via doveadm (Roundcube-stroom niet geslaagd)"
    subj2 = "REDIRECT-TEST %s" % TAG
    smtp_send("alice@example.test", subj2)
    assert find("alice", subj2), "origineel niet bij alice"
    assert find("bob", subj2), "Sieve-redirect naar bob werkt niet (%s)" % how
    return "forwarder en Sieve-redirect (:copy) afgeleverd; %s" % how


def exim_mainlog():
    rc, path = sh(["/usr/sbin/exim", "-bP", "-n", "log_file_path"])
    base = (path.strip().split(":")[0] or "/var/spool/exim/log/%slog")
    return base.replace("%s", "main").replace("%D", time.strftime("%Y%m%d"))


def log_size(p):
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


def log_since(p, offset):
    try:
        with open(p, "rb") as f:
            f.seek(offset)
            return f.read().decode("utf-8", "replace")
    except (IOError, OSError):
        return ""


@flow("quota", "Quota: overschrijding wordt via LMTP geweigerd en niet opgeslagen")
def f_quota():
    # quota_storage_grace (Dovecot-standaard) laat één bericht over de grens
    # toe zolang de mailbox eronder zat; daarna moet elke aflevering met een
    # permanente fout worden geweigerd. Exim stuurt dan een bounce.
    log = exim_mainlog()
    off = log_size(log)
    subjs = ["QUOTA-%d %s" % (i, TAG) for i in (1, 2)]
    for subj in subjs:
        smtp_send("quotauser@example.test", subj, size=200000)
        time.sleep(4)
    hits = []
    end = time.time() + 45
    while time.time() < end:
        hits = [l for l in log_since(log, off).splitlines()
                if "quotauser" in l and " ** " in l and re.search(r'(?i)quota|552|452|full', l)]
        if hits:
            break
        time.sleep(1.5)
    assert hits, "geen permanente quotaweigering van LMTP in de Exim-log:\n%s" % log_since(log, off)[-1500:]
    assert not find("quotauser", subjs[-1], timeout=5), "tweede bericht boven de quota toch opgeslagen"
    first = "eerste bericht binnen de marge opgeslagen" if find("quotauser", subjs[0], timeout=3) \
        else "eerste bericht ook geweigerd (mailbox was al vol)"
    return "%s; geweigerd: %s" % (first, hits[-1][-160:])


@flow("herstart", "Herstarts van Dovecot en Exim; daarna weer aflevering")
def f_restart():
    for svc in ("dovecot", "exim"):
        rc, out = sh(["systemctl", "restart", svc])
        assert rc == 0, "herstart %s: %s" % (svc, out)
    time.sleep(3)
    subj = "HERSTART %s" % TAG
    smtp_send("bob@example.test", subj)
    assert find("bob", subj), "geen aflevering na herstart"
    return "dovecot en exim herstart; aflevering werkt"


def lmtp_ready(timeout=60):
    """Wacht tot Dovecot op de LMTP-socket antwoordt. Het socketbestand blijft
    na een stop staan, en de DirectAdmin-unit (Type=simple) meldt 'gestart'
    voordat Dovecot luistert; alleen het bestaan controleren is dus te vroeg."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(5)
            s.connect("/var/run/dovecot/lmtp")
            banner = s.recv(200)
            s.close()
            if banner.startswith(b"220"):
                return True
        except (IOError, OSError):
            pass
        time.sleep(0.5)
    return False


@flow("wachtrij", "Dovecot tijdelijk uit: Exim houdt het bericht vast en levert na herstel af")
def f_queue():
    sh(["systemctl", "stop", "dovecot"])
    try:
        subj = "WACHTRIJ %s" % TAG
        smtp_send("bob@example.test", subj)
        time.sleep(4)
        ids = queue_ids(subj)
        assert ids, "bericht niet in de Exim-wachtrij"
    finally:
        rc, out = sh(["systemctl", "start", "dovecot"])
    assert lmtp_ready(), "LMTP na de start van Dovecot niet bereikbaar"
    # Exim zou het bericht volgens de retry-regels later opnieuw proberen;
    # de test dwingt wachtrijrondes af (-qff) tot het is afgeleverd.
    rounds = 0
    for rounds in range(1, 5):
        sh(["/usr/sbin/exim", "-qff"], timeout=180)
        if find("bob", subj, timeout=15):
            break
    else:
        rc, ml = sh(["/usr/sbin/exim", "-Mvl", ids[0]])
        raise AssertionError("na herstel en %d wachtrijrondes niet afgeleverd; berichtlog:\n%s"
                             % (rounds, redact(ml)[-1200:]))
    assert not queue_ids(subj), "bericht staat nog in de wachtrij"
    return "uitgesteld tijdens de storing (%s), na herstel afgeleverd na %d wachtrijronde(s)" % (ids[0], rounds)


def run(label, out):
    global TAG
    os.makedirs(out, exist_ok=True)
    TAG = "%s-%d" % (label, int(time.time()))
    del RESULTS[:]
    rc, v = sh(["dovecot", "--version"])
    rc, e = sh(["/usr/sbin/exim", "-bV"])
    ev = re.search(r'Exim version (\S+)', e)
    for f in FLOWS:
        f()
    res = {"label": label, "dovecot": v.strip(), "exim": ev.group(1) if ev else None, "stromen": list(RESULTS),
           "ok": bool(RESULTS) and all(r["status"] == "PASS" for r in RESULTS)}
    with open(os.path.join(out, "mailstromen-%s.json" % label), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    print("%s: %d/%d stromen geslaagd (Dovecot %s)" % (label, sum(1 for r in RESULTS if r["status"] == "PASS"),
                                                       len(RESULTS), v.strip()), flush=True)
    return res


if __name__ == "__main__":
    sys.exit(0 if run(sys.argv[1], sys.argv[2])["ok"] else 1)
