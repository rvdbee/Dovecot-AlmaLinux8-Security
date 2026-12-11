# -*- coding: utf-8 -*-
"""Belasting- en stabiliteitstest voor Dovecot en Pigeonhole in een
wegwerpcontainer. Alleen synthetische accounts en berichten, alleen
verbindingen naar 127.0.0.1 en de lokale LMTP-socket. Voor de
referentiebuild en de gepatchte build wordt precies dezelfde belasting
gebruikt (vaste zaadwaarden); tests/load/compare.py vergelijkt de uitkomsten.

Gebruik (als root in de container, na tests/functional/setup.sh):
  load.py prepare                          accounts, Sieve-scripts, grote mailbox
  load.py run <label> <seconden> <uitvoer> gemengde belasting met metingen
  load.py soak <label> <aantal> <uitvoer>  herhaald inloggen/uitloggen, lekken
  load.py restarts <label> <uitvoer>       herhaalde reloads en herstarts
  load.py valgrind <label> <uitvoer>       sessies onder valgrind (memcheck)
"""
import base64
import imaplib
import json
import multiprocessing
import os
import poplib
import random
import re
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import time

HOST = "127.0.0.1"
DOMAIN = "example.test"
PASSWD = "/etc/virtual/%s/passwd" % DOMAIN
MAILHOME = "/home/da-owner/imap/%s" % DOMAIN
LMTP_SOCKET = "/var/run/dovecot/lmtp"
LOAD_USERS = ["load%02d" % i for i in range(1, 21)]
BIG = "groot"
BIG_COUNT = int(os.environ.get("LOAD_BIG_COUNT", "10000"))
PREFILL = int(os.environ.get("LOAD_PREFILL", "150"))
CTX = ssl.SSLContext(ssl.PROTOCOL_TLS)
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
CLK = os.sysconf("SC_CLK_TCK")
PAGE_KB = os.sysconf("SC_PAGE_SIZE") // 1024
LONG_LIVED = ("dovecot", "auth", "anvil", "log", "config", "stats")
# Crashes: altijd een fout. Overige fatale meldingen: vergelijken met de
# referentiebuild (bij herstarts kunnen ze ook in de referentie optreden).
# 'killed with signal 15' is geen crash: bij een stop zoals systemctl (SIGTERM aan alle processen)
# kan een kindproces dat nog geen signaalhandler had, zo eindigen.
CRASH_RE = re.compile(r'Panic|killed with signal (?!15\b)|segfault|core dumped|Out of memory|returned error 83')
FATAL_RE = re.compile(r'Fatal:')
WORDS = ("mail server bericht afspraak factuur offerte vergadering project planning rapport analyse "
         "budget klant leverancier contract levering bestelling betaling herinnering overzicht notulen "
         "agenda team afdeling directie beleid kwartaal jaarverslag begroting prognose resultaat "
         "verbetering onderhoud storing incident wijziging release versie test acceptatie productie "
         "beveiliging toegang wachtwoord account gebruiker beheer server netwerk opslag back-up "
         "archief document bijlage tekening specificatie ontwerp prototype evaluatie feedback "
         "kantoor locatie reis hotel trein vlucht lunch diner borrel verjaardag vakantie verlof "
         "ziekte thuiswerken laptop telefoon printer scanner licentie software hardware update "
         "zomer winter lente herfst maandag dinsdag woensdag donderdag vrijdag weekend ochtend middag "
         "avond nacht snel langzaam groot klein nieuw oud goed slecht belangrijk dringend").split()
SIEVE_RULES = """require ["fileinto", "mailbox", "imap4flags", "body", "variables", "regex", "relational",
         "comparator-i;ascii-numeric"];
if header :contains "subject" "factuur" { fileinto :create "Facturen"; stop; }
if header :regex "subject" "^\\\\[lijst-([a-z]+)\\\\]" {
  set :lower "lijst" "${1}";
  fileinto :create "Lijst-${lijst}";
  stop;
}
if body :text :contains "urgent" { addflag "\\\\Flagged"; }
if size :over 400K { fileinto :create "Groot"; stop; }
if header :value "ge" :comparator "i;ascii-numeric" "x-prioriteit" "4" { addflag "\\\\Seen"; }
"""


def addr(u):
    return "%s@%s" % (u, DOMAIN)


def pw(u):
    return "VirtTest-Only-" + u


def sh(cmd, timeout=600, env=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, shell=isinstance(cmd, str), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=timeout, env=e)
    return p.returncode, p.stdout


def save(out, name, data):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, name), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False, sort_keys=True)


# ---------------------------------------------------------------------------
# Dovecot starten/stoppen (container zonder systemd; tini ruimt processen op)

def dovecot_pids():
    """Alle Dovecot-processen, ook die van andere gebruikers (imap, auth,
    anvil, stats). /proc/<pid>/exe is zonder CAP_SYS_PTRACE alleen leesbaar
    voor eigen processen; cmdline is voor iedereen leesbaar. Dovecot zet
    argv[0] van zijn kindprocessen op 'dovecot/<dienst>'."""
    res = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                with open("/proc/%s/cmdline" % d, "rb") as f:
                    arg0 = f.read().split(b"\0", 1)[0].decode("utf-8", "replace")
            except (IOError, OSError):
                continue
            if arg0.startswith(("dovecot/", "/usr/libexec/dovecot/", "/usr/lib/dovecot/")) \
                    or arg0 in ("dovecot", "/usr/sbin/dovecot"):
                res.append(int(d))
    return res


def fd_count(pid):
    """Aantal open bestanden; None als dat zonder ptrace-recht niet leesbaar is
    (processen van een andere gebruiker)."""
    try:
        return len(os.listdir("/proc/%d/fd" % pid))
    except (IOError, OSError):
        return None


def master_pid():
    try:
        return int(open("/var/run/dovecot/master.pid").read().strip())
    except (IOError, OSError, ValueError):
        return None


def wait_ready(timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(LMTP_SOCKET):
            try:
                m = imaplib.IMAP4_SSL(HOST, 993, ssl_context=CTX)
                m.login(addr(LOAD_USERS[0]), pw(LOAD_USERS[0]))
                m.logout()
                return True
            except Exception:  # noqa
                pass
        time.sleep(0.3)
    return False


def launch_dovecot():
    """dovecot starten; het masterproces gaat naar de achtergrond en houdt
    zijn stdout open, dus de uitvoer naar een bestand en niet naar een pipe."""
    with open("/tmp/dovecot-start.txt", "w+") as f:
        rc = subprocess.call(["/usr/sbin/dovecot"], stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        f.seek(0)
        return rc, f.read()


def start_dovecot():
    if master_pid() and os.path.exists("/proc/%d" % master_pid()):
        return True
    rc, out = launch_dovecot()
    if rc != 0:
        raise RuntimeError("dovecot start mislukt: %s" % out)
    return wait_ready()


# Stoppen. 'doveadm stop' is Dovecot's eigen pad: de master sluit de
# listeners en stopt binnen enkele seconden (master/service-monitor.c wacht
# hooguit 5 s + 1 s); kindprocessen die nog actieve clients hebben, mogen
# daarna volgens het ontwerp tot 30 s afronden (MASTER_SERVICE_DIE_TIMEOUT_MSECS
# in lib-master/master-service.c). 'systemctl stop' met de DirectAdmin-unit
# (Type=simple, standaard KillMode=control-group) stuurt SIGTERM naar de master
# en alle kindprocessen tegelijk. Beide paden worden gemeten.
DIE_GRACE_S = 30
MASTER_STOP_MAX_S = 10
SYSTEMD_STOP_MAX_S = 10


def name_counts(pids):
    res = {}
    for p in pids:
        try:
            with open("/proc/%d/cmdline" % p, "rb") as f:
                n = f.read().split(b"\0", 1)[0].decode("utf-8", "replace").split(" ")[0]
        except (IOError, OSError):
            continue
        if n:
            res[n] = res.get(n, 0) + 1
    return res


def stop_dovecot(mode="doveadm", timeout=None):
    """Stopt Dovecot en meet hoe lang de master en hoe lang alle processen
    erover doen. RuntimeError als er na de termijn nog processen leven; die
    worden dan met SIGKILL beëindigd (zoals systemd na TimeoutStopSec)."""
    if timeout is None:
        timeout = DIE_GRACE_S + 15 if mode == "doveadm" else 30
    t = time.time()
    mp = master_pid()
    if mode == "systemd":
        for p in dovecot_pids():
            try:
                os.kill(p, signal.SIGTERM)
            except OSError:
                pass
    else:
        sh(["/usr/bin/doveadm", "stop"])
    res = {"wijze": mode, "master_s": None, "alle_s": None, "na_master": {}}
    while time.time() - t < timeout:
        pids = dovecot_pids()
        if res["master_s"] is None and (mp is None or mp not in pids):
            res["master_s"] = round(time.time() - t, 2)
            res["na_master"] = name_counts(pids)
        if not pids:
            res["alle_s"] = round(time.time() - t, 2)
            return res
        time.sleep(0.2)
    left = dovecot_pids()
    names = name_counts(left)
    for p in left:
        try:
            os.kill(p, 9)
        except OSError:
            pass
    raise RuntimeError("%s: na %ds nog %d Dovecot-processen actief (%s; master gestopt na %s s); "
                       "met SIGKILL beëindigd" % (mode, timeout, len(left),
                                                  ", ".join("%s x%d" % kv for kv in sorted(names.items())),
                                                  res["master_s"]))


def stop_within_limits(st):
    """Termijnen: master binnen 10 s; na 'doveadm stop' alle processen binnen
    Dovecot's 30 s + 5 s marge; na SIGTERM aan alle processen binnen 10 s."""
    if not isinstance(st, dict) or st.get("alle_s") is None or st.get("master_s") is None:
        return False
    if st["master_s"] > MASTER_STOP_MAX_S:
        return False
    if st["wijze"] == "systemd":
        return st["alle_s"] <= SYSTEMD_STOP_MAX_S
    return st["alle_s"] <= DIE_GRACE_S + 5


def log_offsets():
    res = {}
    for n in os.listdir("/var/log"):
        if n.startswith("dovecot") and n.endswith(".log"):
            p = os.path.join("/var/log", n)
            res[p] = os.path.getsize(p)
    return res


def log_markers(offsets):
    """Crashes en fatale fouten in de Dovecot-logs sinds de offsets."""
    res = {"crashes": [], "fataal": [], "fouten": 0}
    for n in os.listdir("/var/log"):
        if not (n.startswith("dovecot") and n.endswith(".log")):
            continue
        p = os.path.join("/var/log", n)
        with open(p, "rb") as f:
            f.seek(offsets.get(p, 0))
            for line in f.read().decode("utf-8", "replace").splitlines():
                if CRASH_RE.search(line):
                    res["crashes"].append("%s: %s" % (n, line[-300:]))
                elif FATAL_RE.search(line):
                    res["fataal"].append("%s: %s" % (n, line[-300:]))
                elif "Error:" in line:
                    res["fouten"] += 1
    res["crashes"] = res["crashes"][:50]
    res["fataal"] = res["fataal"][:50]
    return res


# ---------------------------------------------------------------------------
# Berichten (deterministisch: dezelfde inhoud voor beide builds)

def make_message(rnd, i, to, subject=None, size=None, thread=None, extra_headers=None):
    words = [rnd.choice(WORDS) for _ in range(rnd.randint(150, 1800) if size is None else max(10, size // 7))]
    if rnd.random() < 0.02:
        words.insert(rnd.randint(0, len(words)), "zoekwoord")
    if rnd.random() < 0.05:
        words.insert(rnd.randint(0, len(words)), "urgent")
    lines, line = [], []
    for w in words:
        line.append(w)
        if len(line) >= 12:
            lines.append(" ".join(line))
            line = []
    lines.append(" ".join(line))
    text = "\r\n".join(lines) + "\r\n"
    if subject is None:
        subject = "Onderwerp %d %s" % (i, rnd.choice(WORDS))
    ts = 1640995200 + (i * 3571) % (2 * 365 * 86400)
    h = ["From: Afzender %d <afzender%d@%s>" % (i % 37, i % 37, DOMAIN), "To: %s" % to,
         "Subject: %s" % subject,
         "Date: %s" % time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(ts)),
         "Message-ID: <m%d.%d@%s>" % (i, rnd.randint(0, 10 ** 9), DOMAIN), "MIME-Version: 1.0"]
    if thread:
        h += ["In-Reply-To: %s" % thread[-1], "References: %s" % " ".join(thread)]
    h += list(extra_headers or [])
    attach = size is None and rnd.random() < 0.1
    if attach:
        b = "grens%d" % i
        nb = rnd.randint(8000, 60000)
        blob = rnd.getrandbits(8 * nb).to_bytes(nb, "little")
        enc = base64.encodebytes(blob).decode().replace("\n", "\r\n")
        h.append('Content-Type: multipart/mixed; boundary="%s"' % b)
        body = ("--%s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n--%s\r\n"
                "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"b%d.bin\"\r\n"
                "Content-Transfer-Encoding: base64\r\n\r\n%s\r\n--%s--\r\n") % (b, text, b, i, enc, b)
    else:
        h.append("Content-Type: text/plain; charset=utf-8")
        body = text
    return ("\r\n".join(h) + "\r\n\r\n" + body).encode("utf-8")


def lmtp_connect():
    s = smtplib.LMTP(LMTP_SOCKET)
    s.timeout = 120
    return s


def deliver_range(args):
    """Proceswerker voor prepare: berichten i..j aan één ontvanger."""
    user, start, end, seed, threads = args
    rnd = random.Random(seed)
    s = lmtp_connect()
    thread_ids = {}
    for i in range(start, end):
        th = None
        subj = None
        if threads:
            t = i // 5
            chain = thread_ids.setdefault(t, [])
            subj = ("Re: " if chain else "") + "Draad %d %s" % (t, WORDS[t % len(WORDS)])
            th = list(chain) if chain else None
        size = 2 * 1024 * 1024 if threads and i % 500 == 499 else None
        msg = make_message(rnd, i, addr(user), subject=subj, size=size, thread=th)
        if threads:
            mid = re.search(rb'Message-ID: (<[^>]+>)', msg).group(1).decode()
            thread_ids[i // 5].append(mid)
        s.sendmail("archief@%s" % DOMAIN, [addr(user)], msg)
    s.quit()
    return end - start


def sha512_crypt(password):
    try:
        import crypt
        return crypt.crypt(password, crypt.mksalt(crypt.METHOD_SHA512))
    except ImportError:  # Python >= 3.13 (alleen buiten de AlmaLinux-container)
        return subprocess.check_output(["openssl", "passwd", "-6", password], universal_newlines=True).strip()


def prepare():
    import pwd
    import grp
    existing = set(l.split(":")[0] for l in open(PASSWD) if ":" in l)
    owner = pwd.getpwnam("da-owner")
    mailgid = grp.getgrnam("mail").gr_gid
    with open(PASSWD, "a") as f:
        for u in LOAD_USERS + [BIG]:
            if u in existing:
                continue
            home = os.path.join(MAILHOME, u)
            os.makedirs(home, exist_ok=True)
            os.chown(home, owner.pw_uid, mailgid)
            f.write("%s:%s:%d:%d::%s:/bin/false\n" % (u, sha512_crypt(pw(u)), owner.pw_uid, mailgid, home))
    t0 = time.time()
    if not start_dovecot():
        raise RuntimeError("dovecot niet bereikbaar")
    tmp = "/tmp/regels.sieve"
    with open(tmp, "w") as f:
        f.write(SIEVE_RULES)
    for u in LOAD_USERS:
        rc, out = sh("doveadm sieve put -u %s -a regels < %s" % (addr(u), tmp))
        if rc != 0:
            raise RuntimeError("sieve put %s: %s" % (u, out))
    pool = multiprocessing.Pool(8)
    jobs = []
    step = BIG_COUNT // 8
    for k in range(8):
        a = k * step
        b = BIG_COUNT if k == 7 else (k + 1) * step
        a -= a % 5
        b = BIG_COUNT if k == 7 else b - b % 5
        jobs.append((BIG, a, b, 7000 + k, True))
    for k, u in enumerate(LOAD_USERS):
        jobs.append((u, 0, PREFILL, 9000 + k, False))
    n = sum(pool.map(deliver_range, jobs))
    pool.close()
    pool.join()
    # Indexen opbouwen buiten de metingen (gelijk voor beide builds).
    sh(["doveadm", "mailbox", "status", "-u", addr(BIG), "messages vsize", "INBOX"], timeout=900)
    m = imaplib.IMAP4_SSL(HOST, 993, ssl_context=CTX)
    m.login(addr(BIG), pw(BIG))
    m.select("INBOX", readonly=True)
    m.uid("THREAD", "REFERENCES", "UTF-8", "ALL")
    m.uid("SORT", "(ARRIVAL)", "UTF-8", "ALL")
    m.logout()
    stop_dovecot()
    rc, du = sh(["du", "-sk", os.path.join(MAILHOME, BIG)])
    print("voorbereid: %d berichten afgeleverd in %.0f s; grote mailbox %s KB op schijf"
          % (n, time.time() - t0, du.split()[0] if du else "?"), flush=True)


# ---------------------------------------------------------------------------
# Meten

class Stats(object):
    def __init__(self):
        self.lat = {}
        self.err = {}
        self.samples = {}

    def run(self, name, fn, *a, **kw):
        t = time.time()
        try:
            r = fn(*a, **kw)
        except Exception as e:  # noqa
            self.err[name] = self.err.get(name, 0) + 1
            s = self.samples.setdefault(name, [])
            if len(s) < 4:
                s.append("%s: %s" % (type(e).__name__, str(e)[:200]))
            raise
        self.lat.setdefault(name, []).append(round((time.time() - t) * 1000.0, 2))
        return r

    def dump(self):
        return {"lat": self.lat, "err": self.err, "samples": self.samples}


def ok(res):
    typ, data = res
    if typ != "OK":
        raise RuntimeError("%s %r" % (typ, data[:1] if data else data))
    return data


def imap_login(u, starttls=False):
    if starttls:
        m = imaplib.IMAP4(HOST, 143)
        m.starttls(ssl_context=CTX)
    else:
        m = imaplib.IMAP4_SSL(HOST, 993, ssl_context=CTX)
    m.login(addr(u), pw(u))
    return m


def close(m):
    try:
        m.logout()
    except Exception:  # noqa
        pass


def w_imap(idx, until, q):
    """Blijvende IMAP-sessie met een mix van bewerkingen."""
    st, rnd, m, n = Stats(), random.Random(100 + idx), None, 1
    u = LOAD_USERS[idx % len(LOAD_USERS)]
    while time.time() < until:
        try:
            if m is None:
                m = st.run("imap_login", imap_login, u)
                n = int(ok(st.run("imap_select", m.select, "INBOX"))[0] or 1)
            r = rnd.random()
            if r < 0.25:
                st.run("imap_fetch_flags", lambda: ok(m.fetch("%d:*" % max(1, n - 50), "(UID FLAGS RFC822.SIZE)")))
            elif r < 0.45:
                st.run("imap_fetch_body", lambda: ok(m.fetch(str(rnd.randint(1, n)), "(BODY.PEEK[])")))
            elif r < 0.58:
                st.run("imap_search", lambda: ok(m.search(None, "SUBJECT", '"%s"' % rnd.choice(WORDS))))
            elif r < 0.68:
                st.run("imap_store", lambda: ok(m.store(str(rnd.randint(1, n)), "+FLAGS", "(\\Seen)")))
            elif r < 0.78:
                msg = make_message(rnd, rnd.randint(0, 10 ** 6), addr(u))
                st.run("imap_append", lambda: ok(m.append("INBOX", None, None, msg)))
            elif r < 0.90:
                st.run("imap_noop", lambda: ok(m.noop()))
                ex = m.untagged_responses.get("EXISTS")
                if ex:
                    n = int(ex[-1])
            else:
                st.run("imap_status", lambda: ok(m.status("INBOX", "(MESSAGES UNSEEN UIDNEXT)")))
        except Exception:  # noqa
            if m is not None:
                close(m)
            m = None
            time.sleep(0.2)
    if m is not None:
        close(m)
    q.put(st.dump())


def w_big(idx, until, q):
    """Zware IMAP-bewerkingen op de grote mailbox: THREAD, SORT, SEARCH."""
    st, rnd, m, n = Stats(), random.Random(200 + idx), None, 1
    while time.time() < until:
        try:
            if m is None:
                m = st.run("groot_login", imap_login, BIG)
                n = int(st.run("groot_select", lambda: ok(m.select("INBOX", readonly=True)))[0] or 1)
            r = rnd.random()
            if r < 0.25:
                st.run("groot_thread", lambda: ok(m.uid("THREAD", "REFERENCES", "UTF-8", "ALL")))
            elif r < 0.45:
                st.run("groot_sort", lambda: ok(m.uid("SORT", "(REVERSE ARRIVAL)", "UTF-8", "ALL")))
            elif r < 0.60:
                st.run("groot_search_body", lambda: ok(m.uid("SEARCH", None, "BODY", "zoekwoord")))
            elif r < 0.80:
                st.run("groot_search_header",
                       lambda: ok(m.uid("SEARCH", None, "SUBJECT", '"Draad %d"' % rnd.randint(0, n // 5))))
            else:
                a = rnd.randint(1, max(1, n - 199))
                st.run("groot_fetch_envelope",
                       lambda: ok(m.fetch("%d:%d" % (a, min(n, a + 199)), "(ENVELOPE BODYSTRUCTURE)")))
        except Exception:  # noqa
            if m is not None:
                close(m)
            m = None
            time.sleep(0.5)
    if m is not None:
        close(m)
    q.put(st.dump())


def w_login(idx, until, q, limit=None):
    """Herhaald inloggen en uitloggen (IMAPS en IMAP met STARTTLS)."""
    st, k = Stats(), 0
    u = LOAD_USERS[(idx + 7) % len(LOAD_USERS)]
    while time.time() < until and (limit is None or k < limit):
        k += 1
        tls = (k % 2 == 0)
        try:
            st.run("login_imap_starttls" if tls else "login_imap_ssl",
                   lambda: close(imap_login(u, starttls=tls)) or True)
        except Exception:  # noqa
            time.sleep(0.2)
    q.put(st.dump())


def pop3_cycle(u, rnd):
    p = poplib.POP3_SSL(HOST, 995, context=CTX)
    try:
        p.user(addr(u))
        p.pass_(pw(u))
        n, size = p.stat()
        p.list()
        p.uidl()
        if n:
            p.retr(rnd.randint(1, n))
            p.top(rnd.randint(1, n), 5)
    finally:
        p.quit()


def w_pop3(idx, until, q, limit=None):
    st, rnd, k = Stats(), random.Random(300 + idx), 0
    u = LOAD_USERS[(idx + 11) % len(LOAD_USERS)]
    while time.time() < until and (limit is None or k < limit):
        k += 1
        try:
            st.run("pop3_sessie", pop3_cycle, u, rnd)
        except Exception:  # noqa
            time.sleep(0.2)
    q.put(st.dump())


def w_lmtp(idx, until, q):
    """Gelijktijdige aflevering via LMTP met Sieve-verwerking en compressie."""
    st, rnd, s, k = Stats(), random.Random(400 + idx), None, 0
    subjects = ["factuur %d", "[lijst-dev] draad %d", "[lijst-Beheer] melding %d", "overleg %d", "Re: vraag %d"]
    while time.time() < until:
        k += 1
        u = rnd.choice(LOAD_USERS)
        r = rnd.random()
        size = 5 * 1024 * 1024 if r < 0.005 else (rnd.randint(100000, 500000) if r < 0.08 else None)
        subj = rnd.choice(subjects) % k
        msg = make_message(rnd, 10 ** 6 + idx * 10 ** 5 + k, addr(u), subject=subj, size=size,
                           extra_headers=["X-Prioriteit: %d" % rnd.randint(1, 5)])
        name = "lmtp_groot" if size and size > 1000000 else "lmtp_aflevering"
        try:
            if s is None:
                s = lmtp_connect()
            st.run(name, s.sendmail, "afzender@%s" % DOMAIN, [addr(u)], msg)
        except Exception:  # noqa
            try:
                s.close()
            except Exception:  # noqa
                pass
            s = None
            time.sleep(0.2)
    if s is not None:
        try:
            s.quit()
        except Exception:  # noqa
            pass
    q.put(st.dump())


class ManageSieve(object):
    """Minimale ManageSieve-client (RFC 5804) met STARTTLS en AUTHENTICATE PLAIN."""

    def __init__(self, u):
        self.s = socket.create_connection((HOST, 4190), timeout=30)
        self.f = self.s.makefile("rb")
        self.resp()
        self.cmd(b"STARTTLS")
        self.s = CTX.wrap_socket(self.s)
        self.f = self.s.makefile("rb")
        self.resp()
        tok = base64.b64encode(("\0%s\0%s" % (addr(u), pw(u))).encode()).decode()
        self.cmd(('AUTHENTICATE "PLAIN" "%s"' % tok).encode())

    def resp(self):
        lines = []
        while True:
            l = self.f.readline()
            if not l:
                raise RuntimeError("verbinding gesloten")
            m = re.search(rb'\{(\d+)\+?\}\r\n$', l)
            if m:
                l += self.f.read(int(m.group(1)))
                l += self.f.readline()
            lines.append(l)
            u = l.upper()
            if u.startswith(b"OK") or u.startswith(b"NO") or u.startswith(b"BYE"):
                if not u.startswith(b"OK"):
                    raise RuntimeError(l.decode("utf-8", "replace").strip())
                return lines

    def cmd(self, c, literal=None):
        data = c
        if literal is not None:
            data += b" {%d+}\r\n" % len(literal) + literal
        self.s.sendall(data + b"\r\n")
        return self.resp()

    def logout(self):
        try:
            self.cmd(b"LOGOUT")
        except Exception:  # noqa
            pass
        self.s.close()


def w_sieve(idx, until, q, limit=None):
    st, k = Stats(), 0
    u = LOAD_USERS[-1 - idx % 3]
    while time.time() < until and (limit is None or k < limit):
        k += 1
        script = ('require ["fileinto"];\r\nif header :contains "subject" "test%d" { fileinto "INBOX"; }\r\n'
                  % k).encode()

        def cycle():
            c = ManageSieve(u)
            try:
                c.cmd(b'PUTSCRIPT "ms-test"', script)
                c.cmd(b"CHECKSCRIPT", script)
                c.cmd(b"LISTSCRIPTS")
            finally:
                c.logout()
        try:
            st.run("managesieve_sessie", cycle)
        except Exception:  # noqa
            time.sleep(0.2)
        if limit is None:
            time.sleep(0.3)
    q.put(st.dump())


def proc_info(pid):
    with open("/proc/%d/stat" % pid) as f:
        st = f.read()
    comm = st[st.index("(") + 1:st.rindex(")")]
    fields = st[st.rindex(")") + 2:].split()
    ut, stt, cut, cst = int(fields[11]), int(fields[12]), int(fields[13]), int(fields[14])
    with open("/proc/%d/statm" % pid) as f:
        rss = int(f.read().split()[1]) * PAGE_KB
    return comm, ut + stt, cut + cst, rss


def sample():
    t = time.time()
    total_rss, cpu, n, per, longl = 0, 0, 0, {}, {}
    mp = master_pid()
    for pid in dovecot_pids():
        try:
            comm, c, cc, rss = proc_info(pid)
        except (IOError, OSError, ValueError):
            continue
        fds = fd_count(pid) if comm in LONG_LIVED else None
        n += 1
        total_rss += rss
        cpu += c + (cc if pid == mp else 0)
        e = per.setdefault(comm, [0, 0, 0])
        e[0] += 1
        e[1] += rss
        e[2] = max(e[2], rss)
        if comm in LONG_LIVED:
            longl[str(pid)] = [comm, rss, fds]
    return {"t": round(t, 2), "rss_kb": total_rss, "cpu_ticks": cpu, "processen": n, "per": per, "lang": longl}


def sampler(stop, q, interval=2.0):
    res = []
    while not stop.is_set():
        res.append(sample())
        stop.wait(interval)
    res.append(sample())
    q.put({"sampler": res})


def pct(vals, p):
    if not vals:
        return None
    v = sorted(vals)
    return v[min(len(v) - 1, int(round(p / 100.0 * (len(v) - 1))))]


def merge(dumps):
    lat, err, samples = {}, {}, {}
    for d in dumps:
        for k, v in d.get("lat", {}).items():
            lat.setdefault(k, []).extend(v)
        for k, v in d.get("err", {}).items():
            err[k] = err.get(k, 0) + v
        for k, v in d.get("samples", {}).items():
            samples.setdefault(k, []).extend(v[:2])
    return lat, err, samples


def summarize_samples(sm, dur):
    if len(sm) < 2:
        return {}
    first, last = sm[0], sm[-1]
    cpu_s = (last["cpu_ticks"] - first["cpu_ticks"]) / float(CLK)
    # Lange-levende processen: groei van RSS en fd's vanaf 25% van de ronde.
    base = sm[max(0, len(sm) // 4)]
    growth = {}
    for pid, (comm, rss, fds) in last["lang"].items():
        if pid in base["lang"]:
            g = growth.setdefault(comm, [0, 0])
            g[0] = max(g[0], rss - base["lang"][pid][1])
            g[1] = max(g[1], (fds or 0) - (base["lang"][pid][2] or 0))
    return {
        "cpu_kernen_gemiddeld": round(cpu_s / dur, 3) if dur else None,
        "cpu_seconden": round(cpu_s, 1),
        "rss_kb_max": max(s["rss_kb"] for s in sm),
        "rss_kb_gemiddeld": int(sum(s["rss_kb"] for s in sm) / len(sm)),
        "processen_max": max(s["processen"] for s in sm),
        "rss_kb_max_per_type": dict((c, max(s["per"].get(c, [0, 0, 0])[2] for s in sm))
                                    for c in set(c for s in sm for c in s["per"])),
        "lang_levend_groei_kb_fd": growth,
    }


def run_workers(specs, dur):
    """specs: lijst van (functie, aantal, extra-args). Start alles tegelijk;
    de werkers stoppen na dur seconden of na hun eigen limiet."""
    q = multiprocessing.Queue()
    sq = multiprocessing.Queue()
    stop = multiprocessing.Event()
    until = time.time() + dur
    smp = multiprocessing.Process(target=sampler, args=(stop, sq))
    procs = []
    for fn, count, extra in specs:
        for i in range(count):
            procs.append(multiprocessing.Process(target=fn, args=(i, until, q) + tuple(extra)))
    t0 = time.time()
    smp.daemon = True
    for p in procs:
        p.daemon = True
    smp.start()
    for p in procs:
        p.start()
    dumps = []
    for _ in procs:
        try:
            dumps.append(q.get(timeout=dur + 600))
        except Exception:  # noqa
            break
    el = time.time() - t0
    for p in procs:
        p.join(30)
        if p.is_alive():
            p.terminate()
    stop.set()
    try:
        sm = sq.get(timeout=60).get("sampler", [])
    except Exception:  # noqa
        sm = []
    smp.join(10)
    return dumps, sm, el


def ops_table(lat, err, samples, dur):
    ops = {}
    for k in sorted(set(lat) | set(err)):
        v = lat.get(k, [])
        e = err.get(k, 0)
        ops[k] = {"aantal": len(v), "fouten": e, "per_seconde": round(len(v) / dur, 2) if dur else None,
                  "p50_ms": pct(v, 50), "p95_ms": pct(v, 95), "p99_ms": pct(v, 99), "max_ms": max(v) if v else None,
                  "foutvoorbeelden": samples.get(k, [])[:3]}
    return ops


def cmd_run(label, dur, out):
    dur = float(dur)
    offs = log_offsets()
    if not start_dovecot():
        raise RuntimeError("dovecot start niet")
    time.sleep(2)
    specs = [(w_imap, 12, ()), (w_big, 2, ()), (w_login, 4, ()), (w_pop3, 4, ()), (w_lmtp, 6, ()),
             (w_sieve, 1, ())]
    dumps, sm, el = run_workers(specs, dur)
    lat, err, samples = merge(dumps)
    res = {"label": label, "duur_s": round(el, 1), "versie": sh(["dovecot", "--version"])[1].strip(),
           "bewerkingen": ops_table(lat, err, samples, dur), "middelen": summarize_samples(sm, dur),
           "werkers_gerapporteerd": len(dumps), "werkers_verwacht": sum(c for f, c, e in specs)}
    try:
        res["stop"] = stop_dovecot()
    except RuntimeError as e:
        res["stopfout"] = str(e)
    res["logmeldingen"] = log_markers(offs)
    res["metingen"] = sm
    save(out, "ronde-%s.json" % label, res)
    tot = sum(o["aantal"] for o in res["bewerkingen"].values())
    fouten = sum(o["fouten"] for o in res["bewerkingen"].values())
    print("%s: %d bewerkingen, %d fouten, CPU %.2f kernen, RSS max %d MB, crashes %d, fataal %d" % (
        label, tot, fouten, res["middelen"].get("cpu_kernen_gemiddeld") or 0,
        (res["middelen"].get("rss_kb_max") or 0) // 1024, len(res["logmeldingen"]["crashes"]),
        len(res["logmeldingen"]["fataal"])), flush=True)


def long_lived_rss():
    res = {}
    for pid in dovecot_pids():
        try:
            comm, c, cc, rss = proc_info(pid)
        except (IOError, OSError, ValueError):
            continue
        if comm in LONG_LIVED:
            res[str(pid)] = [comm, rss, fd_count(pid)]
    return res


def cmd_soak(label, total, out):
    """Herhaald inloggen/uitloggen (IMAP, POP3, ManageSieve) en de groei van
    het geheugen van de lang-levende processen (master, auth, anvil, stats,
    log, config) meten."""
    total = int(total)
    offs = log_offsets()
    if not start_dovecot():
        raise RuntimeError("dovecot start niet")
    # Opwarmen: eerste logins vullen caches en pools; niet meetellen.
    run_workers([(w_login, 4, (25,)), (w_pop3, 2, (25,))], 600)
    base = long_lived_rss()
    t0 = time.time()
    per = max(1, total // 8)
    dumps, sm, el = run_workers([(w_login, 5, (per,)), (w_pop3, 2, (per,)), (w_sieve, 1, (per // 4,))], 3600)
    end = long_lived_rss()
    lat, err, samples = merge(dumps)
    n = sum(len(v) for v in lat.values())
    growth = {}
    for pid, (comm, rss, fds) in end.items():
        if pid in base:
            g = growth.setdefault(comm, {"rss_kb": 0, "fds": 0})
            g["rss_kb"] = max(g["rss_kb"], rss - base[pid][1])
            if fds is not None and base[pid][2] is not None:
                g["fds"] = max(g["fds"], fds - base[pid][2])
    restarted = sorted(set(c for p, (c, r, f) in base.items() if p not in end))
    res = {"label": label, "sessies": n, "duur_s": round(time.time() - t0, 1),
           "bewerkingen": ops_table(lat, err, samples, el), "groei": growth,
           "groei_kb_per_1000_sessies": dict((c, round(g["rss_kb"] * 1000.0 / max(1, n), 1))
                                             for c, g in growth.items()),
           "opnieuw_gestarte_processen": restarted, "begin": base, "eind": end}
    try:
        res["stop"] = stop_dovecot()
    except RuntimeError as e:
        res["stopfout"] = str(e)
    res["logmeldingen"] = log_markers(offs)
    save(out, "soak-%s.json" % label, res)
    print("%s soak: %d sessies, groei %s" % (label, n, json.dumps(res["groei_kb_per_1000_sessies"])), flush=True)


def login_ok(timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            close(imap_login(LOAD_USERS[0]))
            return True
        except Exception:  # noqa
            time.sleep(0.2)
    return False


def cmd_restarts(label, out, reloads=20, restarts=10):
    offs = log_offsets()
    if not start_dovecot():
        raise RuntimeError("dovecot start niet")
    q = multiprocessing.Queue()
    until = time.time() + 900
    bg = [multiprocessing.Process(target=w_login, args=(1, until, q)),
          multiprocessing.Process(target=w_lmtp, args=(1, until, q)),
          multiprocessing.Process(target=w_imap, args=(1, until, q))]
    for p in bg:
        p.daemon = True
        p.start()
    try:
        events = restart_cycles(reloads, restarts)
    finally:
        for p in bg:
            p.terminate()
        for p in bg:
            p.join(10)
    try:
        final_stop = stop_dovecot()
        leftovers = [] if stop_within_limits(final_stop) else ["laatste stop buiten de termijn: %s"
                                                              % json.dumps(final_stop, sort_keys=True)]
    except RuntimeError as e:
        final_stop, leftovers = None, [str(e)]
    res = {"label": label, "gebeurtenissen": events,
           "mislukt": [e for e in events if not e.get("login_daarna") or e.get("rc", 0) != 0
                       or e.get("start_rc", 0) != 0 or e.get("stop_ok") is False or e.get("klaar") is False],
           "laatste_stop": final_stop, "achtergebleven_processen": leftovers,
           "logmeldingen": log_markers(offs)}
    save(out, "herstarts-%s.json" % label, res)
    print("%s herstarts: %d reloads, %d herstarts, %d mislukt, crashes %d, fataal %d" % (
        label, reloads, restarts, len(res["mislukt"]), len(res["logmeldingen"]["crashes"]),
        len(res["logmeldingen"]["fataal"])), flush=True)


def restart_cycles(reloads, restarts):
    events = []
    for i in range(reloads):
        t = time.time()
        rc, o = sh(["doveadm", "reload"])
        time.sleep(1)
        events.append({"soort": "reload", "rc": rc, "login_daarna": login_ok(), "s": round(time.time() - t, 2)})
    for i in range(restarts):
        mode = "doveadm" if i % 2 == 0 else "systemd"
        try:
            st = stop_dovecot(mode)
            stop_ok = stop_within_limits(st)
        except RuntimeError as e:
            st, stop_ok = str(e), False
        t1 = time.time()
        rc, o = launch_dovecot()
        ready = wait_ready(30)
        events.append({"soort": "herstart", "wijze": mode, "stop": st, "stop_ok": stop_ok, "start_rc": rc,
                       "klaar": ready, "start_s": round(time.time() - t1, 2), "login_daarna": login_ok()})
    return events


# ---------------------------------------------------------------------------
# valgrind: dezelfde sessies voor beide builds, lekken en geheugenfouten

def imap_script():
    msg = make_message(random.Random(5), 5, addr(BIG))
    c = [b"a ID (\"name\" \"valgrind\")", b"b CAPABILITY", b"c NAMESPACE", b"d LIST \"\" \"*\"",
         b"e STATUS INBOX (MESSAGES UIDNEXT UNSEEN SIZE)", b"f ENABLE QRESYNC", b"g SELECT INBOX",
         b"h UID THREAD REFERENCES UTF-8 ALL", b"i UID THREAD ORDEREDSUBJECT UTF-8 ALL",
         b"j UID SORT (ARRIVAL REVERSE SUBJECT) UTF-8 ALL", b"k UID SEARCH BODY \"zoekwoord\"",
         b"l UID SEARCH OR SUBJECT \"Draad 12\" FROM \"afzender3\" SINCE 1-Jan-2022",
         b"m FETCH 1:300 (FLAGS ENVELOPE BODYSTRUCTURE RFC822.SIZE INTERNALDATE)", b"n FETCH 1:20 (BODY.PEEK[])",
         b"o FETCH 1:40 (BODY.PEEK[1] BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)] BINARY.PEEK[1])",
         b"p STORE 1:50 +FLAGS (\\Seen \\Flagged)", b"q CREATE Archief-vg", b"r COPY 1:50 Archief-vg",
         b"s GETQUOTAROOT INBOX", b"t SELECT Archief-vg", b"u STORE 1:10 +FLAGS (\\Deleted)", b"v EXPUNGE",
         b"w APPEND Archief-vg (\\Seen) {%d+}\r\n" % len(msg) + msg, b"x UNSELECT", b"y DELETE Archief-vg",
         b"z LOGOUT"]
    return b"\r\n".join(c) + b"\r\n", [x.split(b" ")[0].decode() for x in c]


def pop3_script():
    return b"CAPA\r\nSTAT\r\nLIST\r\nUIDL\r\nRETR 1\r\nTOP 2 5\r\nDELE 3\r\nRSET\r\nQUIT\r\n", None


def lmtp_script():
    rnd = random.Random(6)
    msg = make_message(rnd, 6, addr(LOAD_USERS[1]), subject="factuur valgrind",
                       extra_headers=["X-Prioriteit: 5"])
    msg2 = make_message(rnd, 7, addr(LOAD_USERS[2]), subject="[lijst-valgrind] test")
    data = b"LHLO valgrind\r\n"
    for m, u in ((msg, LOAD_USERS[1]), (msg2, LOAD_USERS[2])):
        data += b"MAIL FROM:<afzender@example.test>\r\nRCPT TO:<%s>\r\nDATA\r\n" % addr(u).encode()
        data += m.replace(b"\r\n.", b"\r\n..") + b".\r\n"
    return data + b"QUIT\r\n", None


def managesieve_script():
    s = SIEVE_RULES.encode()
    c = [b"CAPABILITY", b"LISTSCRIPTS", b'PUTSCRIPT "vg" {%d+}\r\n' % len(s) + s, b"CHECKSCRIPT {%d+}\r\n" % len(s) + s,
         b'SETACTIVE "vg"', b'GETSCRIPT "vg"', b'SETACTIVE "regels"', b'DELETESCRIPT "vg"', b"LOGOUT"]
    return b"\r\n".join(c) + b"\r\n", None


def parse_vg(prefix):
    d = os.path.dirname(prefix)
    txt = ""
    for n in sorted(os.listdir(d)):
        if n.startswith(os.path.basename(prefix) + ".") and n.endswith(".log"):
            with open(os.path.join(d, n), encoding="utf-8", errors="replace") as f:
                txt += f.read()

    def num(pat):
        m = re.findall(pat, txt)
        return sum(int(x.replace(",", "")) for x in m) if m else 0
    return {"fouten": num(r'ERROR SUMMARY: ([\d,]+) errors'),
            "definitely_lost_bytes": num(r'definitely lost: ([\d,]+) bytes'),
            "indirectly_lost_bytes": num(r'indirectly lost: ([\d,]+) bytes'),
            "possibly_lost_bytes": num(r'possibly lost: ([\d,]+) bytes'),
            "processen": len(re.findall(r'ERROR SUMMARY', txt)),
            "foutsoorten": sorted(set(re.findall(r'==\d+== (Invalid \w+ of size \d+|Conditional jump[^\n]*|'
                                                 r'Use of uninitialised[^\n]*|Syscall param[^\n]*|'
                                                 r'Mismatched free[^\n]*|Invalid free[^\n]*)', txt)))[:10]}


def cmd_valgrind(label, out):
    os.makedirs(out, exist_ok=True)
    if not start_dovecot():
        raise RuntimeError("dovecot start niet")
    vg = ["valgrind", "--tool=memcheck", "--leak-check=full", "--show-leak-kinds=definite,indirect",
          "--errors-for-leak-kinds=definite", "--num-callers=30", "--trace-children=yes",
          "--child-silent-after-fork=yes"]
    cases = [
        ("imap", ["/usr/libexec/dovecot/imap", "-u", addr(BIG)], imap_script, r'(?m)^z OK'),
        ("pop3", ["/usr/libexec/dovecot/pop3", "-u", addr(LOAD_USERS[0])], pop3_script, r'(?m)^\+OK Logging out'),
        ("lmtp", ["/usr/libexec/dovecot/lmtp"], lmtp_script, r'(?s)250 2\.0\.0 <load02@example\.test>.*'
                                                            r'250 2\.0\.0 <load03@example\.test>'),
        ("managesieve", ["/usr/libexec/dovecot/managesieve", "-u", addr(LOAD_USERS[3])], managesieve_script,
         r'(?m)^OK "Logout'),
        ("doveadm-search", ["/usr/bin/doveadm", "search", "-u", addr(BIG), "mailbox", "INBOX", "body", "zoekwoord"],
         None, r'.'),
        ("doveadm-fetch", ["/usr/bin/doveadm", "fetch", "-u", addr(BIG), "uid flags hdr.subject", "mailbox", "INBOX",
                           "1:200"], None, r'uid: 200'),
        ("doveadm-sieve", ["/usr/bin/doveadm", "sieve", "list", "-u", addr(LOAD_USERS[0])], None, r'regels'),
    ]
    res = {"label": label, "versie": sh(["dovecot", "--version"])[1].strip(), "gevallen": {}}
    for name, cmd, script, expect in cases:
        logf = os.path.join(out, "valgrind-%s-%s" % (label, name))
        data = script()[0] if script else b""
        t = time.time()
        p = subprocess.run(vg + ["--log-file=%s.%%p.log" % logf] + cmd, input=data, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=1800)
        outp = p.stdout.decode("utf-8", "replace")
        with open(os.path.join(out, "valgrind-%s-%s.uitvoer.txt" % (label, name)), "w", encoding="utf-8") as f:
            f.write(outp[-20000:])
        r = parse_vg(logf)
        r.update({"exitcode": p.returncode, "duur_s": round(time.time() - t, 1),
                  "sessie_compleet": bool(re.search(expect, outp))})
        if name == "imap":
            r["antwoorden"] = dict((k, len(re.findall(r'(?m)^[a-z] %s ' % k, outp))) for k in ("OK", "NO", "BAD"))
        if not r["sessie_compleet"]:
            r["uitvoer_staart"] = outp[-800:]
        res["gevallen"][name] = r
        print("%s valgrind %s: %s" % (label, name, json.dumps(dict((k, v) for k, v in r.items()
                                                                   if k != "uitvoer_staart"))), flush=True)
    try:
        stop_dovecot()
    except RuntimeError as e:
        res["stopfout"] = str(e)
    save(out, "valgrind-%s.json" % label, res)


def main(argv):
    c = argv[1] if len(argv) > 1 else ""
    if c == "prepare":
        prepare()
    elif c == "run":
        cmd_run(argv[2], argv[3], argv[4])
    elif c == "soak":
        cmd_soak(argv[2], argv[3], argv[4])
    elif c == "restarts":
        cmd_restarts(argv[2], argv[3])
    elif c == "valgrind":
        cmd_valgrind(argv[2], argv[3])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
