# -*- coding: utf-8 -*-
"""Langdurige stabiliteitstest met gecombineerde, realistische mailbelasting
in de test-VM (Dovecot onder systemd met de DirectAdmin-configuratie, Exim,
Roundcube, PHP-FPM en MariaDB). Dezelfde belasting, met dezelfde
zaadwaarden, draait tegen de referentiebuild en tegen de gepatchte build;
tests/stability/compare.py vergelijkt de uitkomsten.

Alleen synthetische accounts en berichten; alleen verbindingen naar
127.0.0.1 en lokale sockets.

Fasen:
  A  doorlopend  gemengde belasting zonder herstarts: geheugengroei, CPU,
                 vastlopers en fouten van processen die blijven draaien;
  B  herstarts   dezelfde belasting, met om de paar minuten afwisselend een
                 reload en een herstart van Dovecot (en af en toe van Exim):
                 de aflevering loopt door en er mag geen bericht verdwijnen.
Daarna: wachtrij leeg laten lopen, elk aangenomen bericht terugzoeken,
indexen controleren, logs nalopen en achtergebleven processen tellen.

Belasting (vaste tempo's, geen maximale doorvoer):
  IMAP-sessies (lezen, zoeken, vlaggen, APPEND, EXPUNGE, SORT/THREAD), een
  grote mailbox (THREAD, SORT, SEARCH), herhaald in- en uitloggen (IMAPS en
  STARTTLS, ook met een fout wachtwoord), POP3, LMTP-aflevering met Sieve en
  compressie, SMTP via Exim (poort 25 en aangemeld via 587), ManageSieve en
  Roundcube (inloggen, lijst, versturen).

Gebruik (als root in de VM, na provision.sh en mailstack.sh):
  soak.py prepare
  soak.py run <label> <uren> <uitvoermap>
"""
import ctypes
import imaplib
import json
import multiprocessing
import os
import random
import re
import signal
import smtplib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "load"))
sys.path.insert(0, os.path.join(HERE, "..", "vm"))
import load as L  # noqa: E402
import mailflows as mf  # noqa: E402

# Een bewerking die langer duurt dan dit, telt als vastloper.
OP_TIMEOUT = 120
socket.setdefaulttimeout(OP_TIMEOUT)

USERS = L.LOAD_USERS
N_IMAP = 16
EXIM = "/usr/sbin/exim"
META = os.environ.get("SOAK_META", "/opt/da8/in/soak-meta.json")
ID_RE = re.compile(r'\[soak:([a-z0-9]+-\d+-\d+)\]')
CORRUPT_RE = re.compile(r'[Cc]orrupt|[Bb]roken|fscking|Inconsisten|[Dd]uplicate (uid|file)|lost sync|'
                        r'index file .* (reset|recreat)|Transaction log .* (reset|lost)')
SESSION_COMMS = ("imap", "pop3", "managesieve", "lmtp")
# Begin van een regel in de Dovecot-logbestanden: tijdstip en dienst.
LOG_LINE_RE = re.compile(r'^([A-Z][a-z]{2}) +(\d+) (\d\d):(\d\d):(\d\d) ([A-Za-z0-9_-]+)[(:]')
MONTHS = dict((m, i + 1) for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()))
# Meldingen tot zoveel seconden na een herstart of reload tellen als "tijdens
# de herstart": processen met een open sessie sluiten dan nog af.
RESTART_GRACE = 30


def tag(kind, idx, seq):
    return "%s-%d-%d" % (kind, idx, seq)


# ---------------------------------------------------------------------------
# Metingen per werker: begrensd geheugen, ook na uren

class Rec(object):
    RES = 4000

    def __init__(self, name, out, ops, errs):
        self.name, self.out = name, out
        self.ops_total, self.err_total = ops, errs
        self.ops = {}
        self.errb = {}
        self.errors = []
        self.notes = []
        self.rnd = random.Random(zlib.crc32(name.encode("utf-8")))
        self.jf = None

    def _op(self, name):
        o = self.ops.get(name)
        if o is None:
            o = self.ops[name] = {"n": 0, "som_ms": 0.0, "max_ms": 0.0, "res": [], "fouten": 0, "vastlopers": 0}
        return o

    def run(self, name, fn, *a, **kw):
        t = time.time()
        try:
            r = fn(*a, **kw)
        except Exception as e:  # noqa: B902 - elke fout telt
            self.error(name, t, e)
            raise
        ms = (time.time() - t) * 1000.0
        o = self._op(name)
        o["n"] += 1
        o["som_ms"] += ms
        if ms > o["max_ms"]:
            o["max_ms"] = ms
        if len(o["res"]) < self.RES:
            o["res"].append(round(ms, 1))
        else:
            k = self.rnd.randint(0, o["n"] - 1)
            if k < self.RES:
                o["res"][k] = round(ms, 1)
        with self.ops_total.get_lock():
            self.ops_total.value += 1
        return r

    def error(self, name, t, e):
        o = self._op(name)
        o["fouten"] += 1
        dur = time.time() - t
        if dur >= OP_TIMEOUT - 1 or isinstance(e, socket.timeout):
            o["vastlopers"] += 1
        b = self.errb.setdefault(name, {})
        k = str(int(t // 10))
        b[k] = b.get(k, 0) + 1
        if len(self.errors) < 300:
            self.errors.append([round(t, 1), name, "%s: %s" % (type(e).__name__, str(e)[:160]), round(dur, 1)])
        with self.err_total.get_lock():
            self.err_total.value += 1

    def journal(self, mid, user, status):
        if self.jf is None:
            d = os.path.join(self.out, "journaal")
            os.makedirs(d, exist_ok=True)
            self.jf = open(os.path.join(d, self.name + ".log"), "a", encoding="utf-8")
        self.jf.write("%.1f\t%s\t%s\t%s\n" % (time.time(), mid, user, status))
        self.jf.flush()

    def close(self):
        if self.jf is not None:
            self.jf.flush()
            os.fsync(self.jf.fileno())
            self.jf.close()
        d = os.path.join(self.out, "werkers")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, self.name + ".json"), "w", encoding="utf-8") as f:
            json.dump({"naam": self.name, "bewerkingen": self.ops, "fouten_per_10s": self.errb,
                       "fouten": self.errors, "opmerkingen": self.notes}, f)


def pace(rnd, mean, stop):
    """Wacht gemiddeld 'mean' seconden; True als de test moet stoppen."""
    return stop.wait(rnd.uniform(0.5 * mean, 1.5 * mean))


def worker(fn):
    """Start een werker met eigen metingen; schrijft ze altijd weg."""
    def run(name, idx, stop, out, ops, errs, *extra):
        rec = Rec(name, out, ops, errs)
        try:
            fn(rec, idx, stop, *extra)
        except BaseException as e:  # noqa: B902 - de meting moet bewaard blijven
            rec.error("werker", time.time(), e)
        finally:
            rec.close()
    run.__name__ = fn.__name__
    return run


# ---------------------------------------------------------------------------
# Werkers

def exists_now(m, n):
    """Aantal berichten in de geselecteerde map volgens de server, na de
    laatste opdracht: eerst de gemelde EXPUNGE's eraf, dan een eventuele
    nieuwe EXISTS (de server stuurt ze in die volgorde). Zonder dit loopt de
    teller van de test achter en vraagt hij berichten op die niet bestaan."""
    u = m.untagged_responses
    n -= len(u.pop("EXPUNGE", []))
    ex = u.pop("EXISTS", None)
    if ex:
        try:
            n = int(ex[-1])
        except (TypeError, ValueError):
            pass
    return max(n, 0)


@worker
def w_imap(rec, idx, stop):
    """Blijvende IMAP-sessie van één gebruiker: lezen, zoeken, vlaggen,
    APPEND, EXPUNGE van eigen berichten, SORT en THREAD."""
    rnd = random.Random(1000 + idx)
    u = USERS[idx % len(USERS)]
    m, n, seq, mine, since = None, 1, 0, [], 0
    while not stop.is_set():
        try:
            if m is None:
                m = rec.run("imap_login", L.imap_login, u, idx % 4 == 3)
                n = int(L.ok(rec.run("imap_select", m.select, "INBOX"))[0] or 0)
                since = 0
            since += 1
            n = exists_now(m, n)
            r = rnd.random()
            if n < 1 and (r < 0.60 or 0.68 <= r < 0.72):
                r = 0.80  # lege map: alleen NOOP tot er weer post is
            if r < 0.22:
                rec.run("imap_fetch_flags", lambda: L.ok(m.fetch("%d:*" % max(1, n - 50), "(UID FLAGS RFC822.SIZE)")))
            elif r < 0.40:
                rec.run("imap_fetch_body", lambda: L.ok(m.fetch(str(rnd.randint(1, n)), "(BODY.PEEK[])")))
            elif r < 0.52:
                rec.run("imap_search", lambda: L.ok(m.search(None, "SUBJECT", '"%s"' % rnd.choice(L.WORDS))))
            elif r < 0.60:
                rec.run("imap_store", lambda: L.ok(m.store(str(rnd.randint(1, n)), "+FLAGS", "(\\Seen)")))
            elif r < 0.68:
                seq += 1
                mid = tag("append", idx, seq)
                msg = L.make_message(rnd, 5 * 10 ** 6 + idx * 10 ** 5 + seq, L.addr(u),
                                     subject="Notitie %d [soak:%s]" % (seq, mid))
                try:
                    data = rec.run("imap_append", lambda: L.ok(m.append("INBOX", None, None, msg)))
                except Exception:  # noqa: B902 - uitkomst onbekend: kan wel of niet zijn opgeslagen
                    rec.journal(mid, u, "onbekend")
                    raise
                rec.journal(mid, u, "ok")
                au = re.search(rb'APPENDUID \d+ (\d+)', data[0] or b"")
                if au:
                    mine.append((int(au.group(1)), mid))
            elif r < 0.72 and len(mine) > 20:
                batch, mine = mine[:8], mine[8:]
                uids = ",".join(str(x[0]) for x in batch)
                for _, mid in batch:
                    rec.journal(mid, u, "verwijderen")

                rec.run("imap_store_deleted", lambda: L.ok(m.uid("STORE", uids, "+FLAGS.SILENT", "(\\Deleted)")))
                n = exists_now(m, n)
                rec.run("imap_expunge", lambda: L.ok(m.uid("EXPUNGE", uids)))
                for _, mid in batch:
                    rec.journal(mid, u, "verwijderd")
            elif r < 0.84:
                rec.run("imap_noop", lambda: L.ok(m.noop()))
            elif r < 0.90:
                rec.run("imap_status", lambda: L.ok(m.status("INBOX", "(MESSAGES UNSEEN UIDNEXT)")))
            elif r < 0.94:
                rec.run("imap_list", lambda: L.ok(m.list()))
            elif r < 0.97:
                rec.run("imap_sort", lambda: L.ok(m.uid("SORT", "(REVERSE ARRIVAL)", "UTF-8", "ALL")))
            else:
                rec.run("imap_thread", lambda: L.ok(m.uid("THREAD", "REFERENCES", "UTF-8", "ALL")))
            if since >= 250:
                L.close(m)
                m = None
        except Exception:  # noqa: B902 - opnieuw verbinden
            if m is not None:
                L.close(m)
            m = None
            if stop.wait(1.0):
                break
            continue
        if pace(rnd, 0.6, stop):
            break
    if m is not None:
        L.close(m)


@worker
def w_big(rec, idx, stop):
    """Zware bewerkingen op de grote mailbox: THREAD, SORT, SEARCH, ENVELOPE."""
    rnd = random.Random(2000 + idx)
    m, n = None, 1
    while not stop.is_set():
        try:
            if m is None:
                m = rec.run("groot_login", L.imap_login, L.BIG)
                n = int(rec.run("groot_select", lambda: L.ok(m.select("INBOX", readonly=True)))[0] or 1)
            r = rnd.random()
            if r < 0.25:
                rec.run("groot_thread", lambda: L.ok(m.uid("THREAD", "REFERENCES", "UTF-8", "ALL")))
            elif r < 0.45:
                rec.run("groot_sort", lambda: L.ok(m.uid("SORT", "(REVERSE ARRIVAL)", "UTF-8", "ALL")))
            elif r < 0.60:
                rec.run("groot_search_body", lambda: L.ok(m.uid("SEARCH", None, "BODY", "zoekwoord")))
            elif r < 0.80:
                rec.run("groot_search_header",
                        lambda: L.ok(m.uid("SEARCH", None, "SUBJECT", '"Draad %d"' % rnd.randint(0, n // 5))))
            else:
                a = rnd.randint(1, max(1, n - 199))
                rec.run("groot_fetch_envelope",
                        lambda: L.ok(m.fetch("%d:%d" % (a, min(n, a + 199)), "(ENVELOPE BODYSTRUCTURE)")))
            if rnd.random() < 0.05:
                rec.run("groot_noop", lambda: L.ok(m.noop()))
                n = max(1, exists_now(m, n))
        except Exception:  # noqa: B902
            if m is not None:
                L.close(m)
            m = None
            if stop.wait(1.0):
                break
            continue
        if pace(rnd, 5.0, stop):
            break
    if m is not None:
        L.close(m)


@worker
def w_login(rec, idx, stop):
    """Herhaald inloggen en uitloggen (IMAPS en IMAP met STARTTLS)."""
    rnd = random.Random(3000 + idx)
    k = 0
    while not stop.is_set():
        k += 1
        u = USERS[(idx * 5 + k) % len(USERS)]
        tls = (k % 2 == 0)
        try:
            rec.run("login_imap_starttls" if tls else "login_imap_ssl",
                    lambda: L.close(L.imap_login(u, starttls=tls)) or True)
        except Exception:  # noqa: B902
            pass
        if pace(rnd, 0.5, stop):
            break


@worker
def w_badlogin(rec, idx, stop):
    """Af en toe een aanmelding met een fout wachtwoord: die moet geweigerd
    worden (het pad waar de aanmeldprocessen fouten afhandelen)."""
    rnd = random.Random(3500 + idx)

    def attempt():
        m = imaplib.IMAP4_SSL(L.HOST, 993, ssl_context=L.CTX)
        try:
            try:
                m.login(L.addr(USERS[0]), "fout-wachtwoord-%d" % rnd.randint(0, 10 ** 6))
            except imaplib.IMAP4.error:
                return True
            raise RuntimeError("aanmelding met een fout wachtwoord is geaccepteerd")
        finally:
            L.close(m)
    while not stop.is_set():
        try:
            rec.run("login_geweigerd", attempt)
        except Exception:  # noqa: B902
            pass
        if pace(rnd, 60.0, stop):
            break


@worker
def w_pop3(rec, idx, stop):
    rnd = random.Random(4000 + idx)
    u = USERS[(idx + 11) % len(USERS)]
    while not stop.is_set():
        try:
            rec.run("pop3_sessie", L.pop3_cycle, u, rnd)
        except Exception:  # noqa: B902
            pass
        if pace(rnd, 2.0, stop):
            break


SUBJECTS = ["factuur %d", "[lijst-dev] draad %d", "[lijst-beheer] melding %d", "overleg %d", "Re: vraag %d"]
# Vaste nummerreeks per soort aflevering (geen hash(): die verschilt per proces).
KIND_NR = {"lmtp": 1, "smtp": 2, "smtpauth": 3}


def deliverable(rnd, kind, idx, seq, big=False):
    """(id, ontvanger, bericht) voor een aflevering."""
    u = L.BIG if big and rnd.random() < 0.05 else rnd.choice(USERS)
    r = rnd.random()
    size = 5 * 1024 * 1024 if r < 0.004 else (rnd.randint(100000, 500000) if r < 0.07 else None)
    mid = tag(kind, idx, seq)
    subj = (rnd.choice(SUBJECTS) % seq) + " [soak:%s]" % mid
    msg = L.make_message(rnd, 10 ** 7 + KIND_NR[kind] * 10 ** 6 + idx * 10 ** 5 + seq, L.addr(u), subject=subj,
                         size=size, extra_headers=["X-Prioriteit: %d" % rnd.randint(1, 5)])
    return mid, u, msg, size


def definite(e):
    """Heeft de server het bericht aantoonbaar geweigerd?"""
    return isinstance(e, (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError,
                          smtplib.SMTPAuthenticationError, smtplib.SMTPHeloError, smtplib.SMTPNotSupportedError,
                          smtplib.SMTPConnectError, ConnectionRefusedError, FileNotFoundError))


@worker
def w_lmtp(rec, idx, stop):
    """Rechtstreekse aflevering via LMTP (Sieve en compressie)."""
    rnd = random.Random(5000 + idx)
    s, seq = None, 0
    while not stop.is_set():
        seq += 1
        mid, u, msg, size = deliverable(rnd, "lmtp", idx, seq, big=True)
        try:
            if s is None:
                s = rec.run("lmtp_verbinden", L.lmtp_connect)
            rec.run("lmtp_groot" if size and size > 1000000 else "lmtp_aflevering",
                    s.sendmail, "afzender@%s" % L.DOMAIN, [L.addr(u)], msg)
            rec.journal(mid, u, "ok")
        except Exception as e:  # noqa: B902
            rec.journal(mid, u, "geweigerd" if definite(e) else "onbekend")
            try:
                if s is not None:
                    s.close()
            except Exception:  # noqa: B902
                pass
            s = None
            if stop.wait(1.0):
                break
            continue
        if pace(rnd, 1.0, stop):
            break
    if s is not None:
        try:
            s.quit()
        except Exception:  # noqa: B902
            pass


def smtp_open(port, user=None):
    s = smtplib.SMTP("127.0.0.1", port, timeout=OP_TIMEOUT)
    s.ehlo("client.example.test")
    if user is not None:
        s.starttls(context=L.CTX)
        s.ehlo("client.example.test")
        s.login(L.addr(user), L.pw(user))
    return s


@worker
def w_smtp(rec, idx, stop, port, auth, mean):
    """Aflevering via Exim: poort 25 zonder aanmelding, of aangemeld (587)."""
    kind = "smtpauth" if auth else "smtp"
    rnd = random.Random(6000 + idx + (500 if auth else 0))
    # Altijd een bestaand lokaal adres als afzender: Exim controleert de afzender.
    sender_user = USERS[(idx * 3 + (0 if auth else 7)) % len(USERS)]
    sender = L.addr(sender_user)
    s, seq, used = None, 0, 0
    while not stop.is_set():
        seq += 1
        mid, u, msg, size = deliverable(rnd, kind, idx, seq)
        try:
            if s is None:
                s = rec.run(kind + "_verbinden", smtp_open, port, sender_user if auth else None)
                used = 0
            rec.run(kind + "_verzenden", s.sendmail, sender, [L.addr(u)], msg)
            rec.journal(mid, u, "ok")
            used += 1
            if used >= 40:
                try:
                    s.quit()
                except Exception:  # noqa: B902
                    pass
                s = None
        except Exception as e:  # noqa: B902
            rec.journal(mid, u, "geweigerd" if definite(e) else "onbekend")
            try:
                if s is not None:
                    s.close()
            except Exception:  # noqa: B902
                pass
            s = None
            if isinstance(e, smtplib.SMTPException) and re.search(r"limit", str(e), re.I):
                # Verzendlimiet van Exim (exim.pl van DirectAdmin): heeft niets
                # met Dovecot te maken en is voor beide builds gelijk. Deze
                # werker stopt dan met versturen in plaats van uren fouten te
                # tellen; het staat als opmerking in het resultaat.
                rec.notes.append("%s: verzendlimiet van Exim bereikt na %d berichten; deze werker is gestopt (%s)"
                                 % (rec.name, seq, str(e)[:160]))
                break
            if stop.wait(1.0):
                break
            continue
        if pace(rnd, mean, stop):
            break
    if s is not None:
        try:
            s.quit()
        except Exception:  # noqa: B902
            pass


@worker
def w_sieve(rec, idx, stop):
    rnd = random.Random(7000 + idx)
    u = USERS[-1 - idx % 3]
    k = 0
    while not stop.is_set():
        k += 1
        script = ('require ["fileinto"];\r\nif header :contains "subject" "test%d" { fileinto "INBOX"; }\r\n'
                  % k).encode()

        def cycle():
            c = L.ManageSieve(u)
            try:
                c.cmd(b'PUTSCRIPT "ms-test"', script)
                c.cmd(b"CHECKSCRIPT", script)
                c.cmd(b"LISTSCRIPTS")
                if k % 5 == 0:
                    c.cmd(b'GETSCRIPT "regels"')
            finally:
                c.logout()
        try:
            rec.run("managesieve_sessie", cycle)
        except Exception:  # noqa: B902
            pass
        if pace(rnd, 15.0, stop):
            break


@worker
def w_roundcube(rec, idx, stop):
    """Roundcube zoals een browser: inloggen, de lijst ophalen, versturen."""
    rnd = random.Random(8000 + idx)
    u = USERS[(idx * 7 + 2) % len(USERS)]
    mf.PW[u] = L.pw(u)
    rc, seq, acts = None, 0, 0

    def listing():
        text, _ = rc.req({"_task": "mail", "_action": "list", "_mbox": "INBOX", "_remote": "1", "_page": "1"},
                         ajax=True)
        if "session_error" in text or not ("set_rowcount" in text or "add_message_row" in text):
            raise RuntimeError("geen berichtenlijst (sessie verlopen of fout)")
    while not stop.is_set():
        try:
            if rc is None:
                rc = mf.Roundcube()
                rec.run("roundcube_login", rc.login, u)
                acts = 0
            acts += 1
            if rnd.random() < 0.2:
                seq += 1
                mid = tag("rc", idx, seq)
                to = rnd.choice([x for x in USERS if x != u])
                try:
                    rec.run("roundcube_verzenden", rc.send, L.addr(to), "Webmail %d [soak:%s]" % (seq, mid),
                            "Verzonden via Roundcube tijdens de stabiliteitstest.\r\n")
                except Exception:  # noqa: B902
                    rec.journal(mid, to, "onbekend")
                    raise
                rec.journal(mid, to, "ok")
            else:
                rec.run("roundcube_lijst", listing)
            if acts >= 40:
                rc = None
        except Exception:  # noqa: B902
            rc = None
            if stop.wait(2.0):
                break
            continue
        if pace(rnd, 6.0, stop):
            break


SPECS = [
    # (naam, functie, aantal, extra-argumenten)
    ("imap", w_imap, N_IMAP, ()),
    ("groot", w_big, 2, ()),
    ("login", w_login, 3, ()),
    ("foutlogin", w_badlogin, 1, ()),
    ("pop3", w_pop3, 2, ()),
    ("lmtp", w_lmtp, 2, ()),
    ("smtp", w_smtp, 2, (25, False, 1.5)),
    ("smtpauth", w_smtp, 1, (587, True, 4.0)),
    ("sieve", w_sieve, 1, ()),
    ("roundcube", w_roundcube, 2, ()),
]


# ---------------------------------------------------------------------------
# Voorbereiden (Dovecot blijft draaien onder systemd)

def prepare():
    import grp
    import pwd
    existing = set(l.split(":")[0] for l in open(L.PASSWD) if ":" in l)
    owner = pwd.getpwnam("da-owner")
    mailgid = grp.getgrnam("mail").gr_gid
    with open(L.PASSWD, "a") as f:
        for u in USERS + [L.BIG]:
            if u in existing:
                continue
            home = os.path.join(L.MAILHOME, u)
            os.makedirs(home, exist_ok=True)
            os.chown(home, owner.pw_uid, mailgid)
            f.write("%s:%s:%d:%d::%s:/bin/false\n" % (u, L.sha512_crypt(L.pw(u)), owner.pw_uid, mailgid, home))
    t0 = time.time()
    if not L.wait_ready(60):
        raise RuntimeError("dovecot niet bereikbaar")
    tmp = "/tmp/regels.sieve"
    with open(tmp, "w") as f:
        f.write(L.SIEVE_RULES)
    for u in USERS:
        rc, out = sh("doveadm sieve put -u %s -a regels < %s" % (L.addr(u), tmp))
        if rc != 0:
            raise RuntimeError("sieve put %s: %s" % (u, out))
    pool = multiprocessing.Pool(6)
    jobs = []
    step = L.BIG_COUNT // 6
    for k in range(6):
        a = k * step
        b = L.BIG_COUNT if k == 5 else (k + 1) * step
        a -= a % 5
        b = L.BIG_COUNT if k == 5 else b - b % 5
        jobs.append((L.BIG, a, b, 7000 + k, True))
    for k, u in enumerate(USERS):
        jobs.append((u, 0, L.PREFILL, 9000 + k, False))
    n = sum(pool.map(deliver_range, jobs))
    pool.close()
    pool.join()
    # Indexen opbouwen buiten de metingen (gelijk voor beide builds).
    sh(["doveadm", "mailbox", "status", "-u", L.addr(L.BIG), "messages vsize", "INBOX"], timeout=1800)
    m = L.imap_login(L.BIG)
    m.select("INBOX", readonly=True)
    m.uid("THREAD", "REFERENCES", "UTF-8", "ALL")
    m.uid("SORT", "(ARRIVAL)", "UTF-8", "ALL")
    m.logout()
    rc, du = sh(["du", "-sk", os.path.join(L.MAILHOME, L.BIG)])
    print("voorbereid: %d berichten afgeleverd in %.0f s; grote mailbox (%d berichten) %s KB op schijf"
          % (n, time.time() - t0, L.BIG_COUNT, du.split()[0] if du else "?"), flush=True)


def deliver_range(args):
    """Als load.deliver_range, maar met een ruime tijdslimiet per bericht."""
    socket.setdefaulttimeout(600)
    return L.deliver_range(args)


# ---------------------------------------------------------------------------
# Opdrachten uitvoeren

def sh(cmd, timeout=600):
    """Voert een opdracht uit en geeft (exitcode, uitvoer) terug.

    Anders dan load.sh: de uitvoer gaat naar een tijdelijk bestand in plaats
    van een pijp (een achterblijvend kindproces dat de pijp openhoudt kan het
    lezen dan niet laten hangen) en een time-out geeft exitcode -9 in plaats
    van een exception. Een test van uren mag niet zonder resultaat stoppen
    omdat één hulpopdracht blijft hangen."""
    with tempfile.TemporaryFile() as f:
        try:
            p = subprocess.Popen(cmd, shell=isinstance(cmd, str), stdin=subprocess.DEVNULL, stdout=f,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as e:
            return 127, "%s: %s" % (type(e).__name__, e)
        try:
            rc = p.wait(timeout)
            note = ""
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            p.wait()
            rc, note = -9, "\n(afgebroken na %d s)" % timeout
        f.seek(0)
        return rc, f.read().decode("utf-8", "replace") + note


# ---------------------------------------------------------------------------
# Bewaking tijdens de test

def meminfo():
    res = {}
    try:
        for line in open("/proc/meminfo"):
            k, v = line.split(":", 1)
            if k in ("MemAvailable", "MemFree", "SwapFree"):
                res[k] = int(v.split()[0])
    except (IOError, OSError, ValueError):
        pass
    return res


def exim_queue():
    rc, out = sh([EXIM, "-bpc"], timeout=60)
    try:
        return int(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


class Monitor(threading.Thread):
    """Elke 10 s: processen, geheugen en CPU van Dovecot; elke minuut de
    Exim-wachtrij en een regel in voortgang.txt."""

    def __init__(self, out, ops, errs, state):
        threading.Thread.__init__(self)
        self.daemon = True
        self.out, self.ops, self.errs, self.state = out, ops, errs, state
        self.samples = []
        self.stop = threading.Event()

    def run(self):
        k = 0
        while not self.stop.is_set():
            try:
                s = L.sample()
                s["mem"] = meminfo()
                s["load"] = os.getloadavg()[0]
                s["fase"] = self.state.get("fase")
                if k % 6 == 0:
                    s["exim_wachtrij"] = exim_queue()
                self.samples.append(s)
                if k % 6 == 0:
                    self.progress(s)
                if k % 30 == 0:
                    self.save()
            except Exception as e:  # noqa: B902 - de bewaking mag de test niet stoppen
                print("bewaking: %s: %s" % (type(e).__name__, e), flush=True)
            k += 1
            self.stop.wait(10)
        self.save()

    def progress(self, s):
        line = "%s fase=%s t=%ds bewerkingen=%d fouten=%d dovecot-processen=%d rss=%dMB wachtrij=%s herstarts=%d" % (
            time.strftime("%H:%M:%S"), self.state.get("fase"), time.time() - self.state["t0"], self.ops.value,
            self.errs.value, s["processen"], s["rss_kb"] // 1024, s.get("exim_wachtrij"),
            len(self.state.get("vensters", [])))
        with open(os.path.join(self.out, "voortgang.txt"), "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def save(self):
        L.save(self.out, "metingen.json", self.samples)


def service_ready(timeout=90):
    """Seconden tot IMAP-login en LMTP weer werken (None bij geen herstel)."""
    t = time.time()
    while time.time() - t < timeout:
        try:
            L.close(L.imap_login(USERS[0]))
            if mf.lmtp_ready(5):
                return round(time.time() - t, 1)
        except Exception:  # noqa: B902
            pass
        time.sleep(0.5)
    return None


def restart_cycle(k):
    """Eén cyclus van fase B. Geeft het venster terug."""
    kinds = ["herstart", "reload", "herstart", "reload", "herstart-exim"]
    kind = kinds[k % len(kinds)]
    t0 = time.time()
    if kind == "reload":
        rc, out = sh(["/usr/bin/doveadm", "reload"], timeout=120)
    elif kind == "herstart-exim":
        rc, out = sh(["systemctl", "restart", "exim"], timeout=180)
    else:
        rc, out = sh(["systemctl", "restart", "dovecot"], timeout=180)
    ready = service_ready()
    w = {"soort": kind, "begin": round(t0, 1), "rc": rc, "herstel_s": ready,
         "eind": round(time.time(), 1), "uitvoer": out.strip()[-300:] if rc != 0 else ""}
    # Wat Exim tijdens de onderbreking heeft vastgehouden, direct opnieuw
    # aanbieden (anders wacht het op de volgende wachtrijronde).
    sh([EXIM, "-qf"], timeout=300)
    return w


# ---------------------------------------------------------------------------
# De test

def cmd_run(label, hours, out):
    hours = float(hours)
    os.makedirs(out, exist_ok=True)
    total = hours * 3600.0
    dur_a = total * 0.65
    dur_b = total - dur_a
    interval = max(45.0, min(180.0, dur_b / 4.0))
    offs = L.log_offsets()
    rc, version = sh(["dovecot", "--version"])
    if not L.wait_ready(60):
        raise RuntimeError("dovecot niet bereikbaar")
    ops = multiprocessing.Value(ctypes.c_longlong, 0)
    errs = multiprocessing.Value(ctypes.c_longlong, 0)
    stop = multiprocessing.Event()
    state = {"t0": time.time(), "fase": "A", "vensters": []}
    mon = Monitor(out, ops, errs, state)
    procs = []
    for name, fn, count, extra in SPECS:
        for i in range(count):
            p = multiprocessing.Process(target=fn, args=("%s-%d" % (name, i), i, stop, out, ops, errs) + tuple(extra))
            p.daemon = True
            procs.append(p)
    t0 = time.time()
    for p in procs:
        p.start()
    # De bewaking start pas na het afsplitsen van de werkers: een fork terwijl
    # de bewakingsdraad een hulpopdracht start, laat anders bestanden en
    # vergrendelingen van die draad in een werker achter.
    mon.start()
    print("%s: %d werkers gestart; fase A %.0f s, fase B %.0f s (herstart of reload elke %.0f s)" % (
        label, len(procs), dur_a, dur_b, interval), flush=True)
    time.sleep(dur_a)
    state["fase"] = "B"
    t_b = time.time()
    k = 0
    while time.time() - t_b < dur_b - interval * 0.5:
        w = restart_cycle(k)
        state["vensters"].append(w)
        print("  herstartcyclus %d: %s, herstel na %s s" % (k + 1, w["soort"], w["herstel_s"]), flush=True)
        k += 1
        rest = interval - (time.time() - w["begin"])
        if rest > 0:
            time.sleep(rest)
    t_end = time.time()
    stop.set()
    alive = 0
    for p in procs:
        p.join(OP_TIMEOUT + 60)
        if p.is_alive():
            alive += 1
            p.terminate()
    state["fase"] = "na"
    res = {"label": label, "versie": version.strip(), "uren": hours, "begin": round(t0, 1),
           "einde_fase_a": round(t_b, 1), "einde": round(t_end, 1), "werkers": len(procs),
           "werkers_niet_gestopt": alive, "vensters": state["vensters"], "herstart_interval_s": interval}
    res["getest"] = tested()
    L.save(out, "run.json", res)
    print("%s: belasting gestopt na %.0f s; %d bewerkingen, %d fouten" % (
        label, t_end - t0, ops.value, errs.value), flush=True)
    after = after_load(out, offs, t_end)
    mon.stop.set()
    mon.join(60)
    res["na_afloop"] = after
    res["metingen"] = summarize(mon.samples, t0, t_b, t_end)
    res["bewerkingen"], res["fouten"] = collect_workers(out, state["vensters"])
    res["berichten"] = verify_messages(out)
    res["indexen"] = verify_indexes()
    res["logs"] = scan_logs(offs, state["vensters"])
    res["oordeel"] = verdict(res)
    L.save(out, "resultaat.json", res)
    print(json.dumps(res["oordeel"], indent=1, ensure_ascii=False), flush=True)
    return 0 if res["oordeel"]["ok"] else 1


def tested():
    """Wat er precies is getest: de hashes en commits die de runner meegeeft
    (run-stability.sh) en de machine waarop de test draait."""
    res = {}
    try:
        with open(META, encoding="utf-8") as f:
            res.update(json.load(f))
    except (IOError, OSError, ValueError):
        pass
    try:
        models = sorted(set(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")))
        res["cpu_model"] = "; ".join(models)
    except (IOError, OSError, IndexError):
        pass
    res["cpus"] = multiprocessing.cpu_count()
    try:
        res["geheugen_mb"] = int(open("/proc/meminfo").readline().split()[1]) // 1024
    except (IOError, OSError, ValueError, IndexError):
        pass
    res["kernel"] = os.uname().release
    rc, out = sh("du -sk %s 2>/dev/null" % L.MAILHOME)
    try:
        res["mail_op_schijf_mb"] = int(out.split()[0]) // 1024
    except (ValueError, IndexError):
        pass
    return res


def snapshot():
    res = {}
    for pid in L.dovecot_pids():
        try:
            comm, c, cc, rss = L.proc_info(pid)
            with open("/proc/%d/stat" % pid) as f:
                start = int(f.read().rsplit(")", 1)[1].split()[19])
        except (IOError, OSError, ValueError, IndexError):
            continue
        res[pid] = (comm, c, rss, start)
    return res


def after_load(out, offs, t_end):
    """Na de belasting: wachtrij leeg laten lopen en achtergebleven of
    doordraaiende processen zoeken."""
    rounds, left = 0, exim_queue()
    while left and rounds < 12:
        rounds += 1
        sh([EXIM, "-qff"], timeout=600)
        time.sleep(10)
        left = exim_queue()
    frozen = ""
    if left:
        rc, q = sh([EXIM, "-bp"], timeout=120)
        frozen = "\n".join(l for l in mf.redact(q).splitlines() if l.strip())[-1500:]
    # Sessieprocessen krijgen de tijd om te stoppen (idle_kill is 60 s).
    time.sleep(max(0, 150 - (time.time() - t_end)))
    s1 = snapshot()
    time.sleep(60)
    s2 = snapshot()
    spinning, lingering = [], []
    for pid, (comm, c, rss, start) in s2.items():
        if pid in s1:
            d = (c - s1[pid][1]) / float(L.CLK)
            if d > 15:
                spinning.append("%s (pid %d): %.0f s CPU in 60 s zonder belasting" % (comm, pid, d))
            if comm in SESSION_COMMS:
                lingering.append(comm)
    counts = {}
    for comm, c, rss, start in s2.values():
        counts[comm] = counts.get(comm, 0) + 1
    return {"exim_wachtrij_na": left, "wachtrijrondes": rounds, "wachtrij_rest": frozen,
            "doordraaiende_processen": spinning, "sessieprocessen_na_210s": sorted(lingering),
            "processen_na_afloop": counts}


def slope(points):
    """Helling (per uur) van een rechte door (t, waarde)-punten."""
    n = len(points)
    if n < 3:
        return 0.0
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    den = sum((p[0] - mx) ** 2 for p in points)
    if den == 0:
        return 0.0
    return sum((p[0] - mx) * (p[1] - my) for p in points) / den * 3600.0


def cpu_seconds(samples):
    """CPU-seconden van alle Dovecot-processen samen. De teller begint bij
    een herstart opnieuw (nieuw masterproces); dalingen tellen dus niet."""
    tot, prev = 0, None
    for s in samples:
        c = s["cpu_ticks"]
        if prev is not None and c >= prev:
            tot += c - prev
        prev = c
    return tot / float(L.CLK)


def summarize(samples, t0, t_b, t_end):
    a = [s for s in samples if t0 <= s["t"] < t_b]
    b = [s for s in samples if t_b <= s["t"] <= t_end]
    res = {"aantal": len(samples)}
    for name, sm in (("fase_a", a), ("fase_b", b)):
        if len(sm) < 2:
            continue
        dur = sm[-1]["t"] - sm[0]["t"]
        res[name] = {
            "duur_s": round(dur, 0),
            "cpu_seconden": round(cpu_seconds(sm), 1),
            "cpu_kernen_gemiddeld": round(cpu_seconds(sm) / dur, 3) if dur else None,
            "rss_mb_max": max(s["rss_kb"] for s in sm) // 1024,
            "rss_mb_gemiddeld": int(sum(s["rss_kb"] for s in sm) / len(sm)) // 1024,
            "processen_max": max(s["processen"] for s in sm),
            "processen_gemiddeld": round(sum(s["processen"] for s in sm) / float(len(sm)), 1),
            "geheugen_vrij_mb_min": min((s.get("mem", {}).get("MemAvailable") or 0) for s in sm) // 1024,
            "exim_wachtrij_max": max([s["exim_wachtrij"] for s in sm if s.get("exim_wachtrij") is not None] or [0]),
            "belasting_max": round(max(s.get("load", 0) for s in sm), 1),
        }
    # Geheugengroei van processen die de hele fase A blijven leven, vanaf
    # 15% van de fase (opwarmen telt niet mee).
    growth = {}
    if len(a) >= 10:
        warm = a[len(a) * 15 // 100:]
        first, last = warm[0], warm[-1]
        hours = (last["t"] - first["t"]) / 3600.0
        for pid, (comm, rss, fds) in last["lang"].items():
            if pid not in first["lang"]:
                continue
            pts = [(s["t"], s["lang"][pid][1]) for s in warm if pid in s["lang"]]
            g = growth.setdefault(comm, {"groei_kb": 0, "helling_kb_per_uur": 0.0, "rss_kb_eind": 0, "fd_groei": 0})
            g["groei_kb"] = max(g["groei_kb"], rss - first["lang"][pid][1])
            g["helling_kb_per_uur"] = max(g["helling_kb_per_uur"], round(slope(pts), 1))
            g["rss_kb_eind"] = max(g["rss_kb_eind"], rss)
            g["fd_groei"] = max(g["fd_groei"], (fds or 0) - (first["lang"][pid][2] or 0))
        res["lang_levend_fase_a"] = growth
        res["lang_levend_uren"] = round(hours, 2)
        # Totaal geheugen van alle Dovecot-processen: helling over fase A.
        res["rss_totaal_helling_mb_per_uur"] = round(slope([(s["t"], s["rss_kb"]) for s in warm]) / 1024.0, 2)
    # Reeks per 5 minuten voor het rapport.
    series = []
    step = 300
    if samples:
        base = samples[0]["t"]
        cur, bucket = 0, []
        for s in samples:
            i = int((s["t"] - base) // step)
            if i != cur and bucket:
                series.append([cur * step // 60, max(x["rss_kb"] for x in bucket) // 1024,
                               max(x["processen"] for x in bucket)])
                bucket = []
            cur = i
            bucket.append(s)
        if bucket:
            series.append([cur * step // 60, max(x["rss_kb"] for x in bucket) // 1024,
                           max(x["processen"] for x in bucket)])
    res["reeks_minuut_rssmb_processen"] = series
    return res


def collect_workers(out, windows):
    """Voegt de metingen van alle werkers samen. Een fout telt als 'tijdens
    een herstart' als hij valt tussen 3 s vóór het begin van een cyclus en
    45 s na het herstel (clients verbinden opnieuw, Exim biedt opnieuw aan)."""
    spans = [(w["begin"] - 3, (w["eind"] if w.get("herstel_s") is not None else w["begin"] + 180) + 45)
             for w in windows]

    def in_window(t10):
        a, b = t10 * 10, t10 * 10 + 10
        return any(a < e and b > s for s, e in spans)
    ops, errors = {}, {"buiten_herstart": 0, "tijdens_herstart": 0, "voorbeelden": [], "per_bewerking": {},
                       "opmerkingen": []}
    d = os.path.join(out, "werkers")
    names = sorted(os.listdir(d)) if os.path.isdir(d) else []
    for n in names:
        try:
            w = json.load(open(os.path.join(d, n), encoding="utf-8"))
        except (IOError, OSError, ValueError):
            continue
        for name, o in w["bewerkingen"].items():
            t = ops.setdefault(name, {"aantal": 0, "fouten": 0, "vastlopers": 0, "som_ms": 0.0, "max_ms": 0.0, "res": []})
            t["aantal"] += o["n"]
            t["fouten"] += o["fouten"]
            t["vastlopers"] += o["vastlopers"]
            t["som_ms"] += o["som_ms"]
            t["max_ms"] = max(t["max_ms"], o["max_ms"])
            t["res"].extend(o["res"])
        for name, buckets in w["fouten_per_10s"].items():
            pe = errors["per_bewerking"].setdefault(name, [0, 0])
            for k, c in buckets.items():
                if in_window(int(k)):
                    errors["tijdens_herstart"] += c
                    pe[1] += c
                else:
                    errors["buiten_herstart"] += c
                    pe[0] += c
        for t, name, msg, dur in w["fouten"]:
            if not in_window(int(t // 10)) and len(errors["voorbeelden"]) < 40:
                errors["voorbeelden"].append("%s %s: %s" % (time.strftime("%H:%M:%S", time.localtime(t)), name, msg))
        errors["opmerkingen"] += w.get("opmerkingen", [])
    table = {}
    for name, t in sorted(ops.items()):
        v = t["res"]
        table[name] = {"aantal": t["aantal"], "fouten": t["fouten"], "vastlopers": t["vastlopers"],
                       "gemiddeld_ms": round(t["som_ms"] / t["aantal"], 1) if t["aantal"] else None,
                       "p50_ms": L.pct(v, 50), "p95_ms": L.pct(v, 95), "p99_ms": L.pct(v, 99),
                       "max_ms": round(t["max_ms"], 1)}
    errors["werkers_gerapporteerd"] = len(names)
    return table, errors


def stored_ids(user):
    """Alle [soak:...]-kenmerken in alle mappen van een gebruiker, met aantal."""
    rc, out = sh(["doveadm", "fetch", "-u", L.addr(user), "hdr.subject", "all"], timeout=3600)
    res = {}
    for mid in ID_RE.findall(out):
        res[mid] = res.get(mid, 0) + 1
    return rc, res


def verify_messages(out):
    """Elk aangenomen bericht moet precies één keer bij de ontvanger staan;
    een verwijderd bericht (EXPUNGE) mag er niet meer staan."""
    want = {}
    d = os.path.join(out, "journaal")
    for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        for line in open(os.path.join(d, n), encoding="utf-8"):
            p = line.rstrip("\n").split("\t")
            if len(p) != 4:
                continue
            want.setdefault(p[2], {})[p[1]] = p[3]
    res = {"aangenomen": 0, "aanwezig": 0, "verloren": [], "dubbel": [], "onbekend_aanwezig": 0,
           "onbekend_afwezig": 0, "geweigerd": 0, "geweigerd_toch_aanwezig": [], "verwijderd": 0,
           "verwijderd_nog_aanwezig": [], "per_soort": {}, "leesfouten": []}
    for user in sorted(want):
        rc, have = stored_ids(user)
        if rc != 0:
            res["leesfouten"].append(user)
        for mid, status in sorted(want[user].items()):
            kind = mid.split("-")[0]
            ps = res["per_soort"].setdefault(kind, {"aangenomen": 0, "verloren": 0, "dubbel": 0})
            c = have.get(mid, 0)
            if status == "ok":
                res["aangenomen"] += 1
                ps["aangenomen"] += 1
                if c == 0:
                    res["verloren"].append("%s -> %s" % (mid, user))
                    ps["verloren"] += 1
                else:
                    res["aanwezig"] += 1
                    if c > 1:
                        res["dubbel"].append("%s -> %s (%dx)" % (mid, user, c))
                        ps["dubbel"] += 1
            elif status == "onbekend":
                if c:
                    res["onbekend_aanwezig"] += 1
                else:
                    res["onbekend_afwezig"] += 1
                if c > 1:
                    res["dubbel"].append("%s -> %s (%dx)" % (mid, user, c))
            elif status == "geweigerd":
                res["geweigerd"] += 1
                if c:
                    res["geweigerd_toch_aanwezig"].append("%s -> %s" % (mid, user))
            elif status == "verwijderd":
                res["verwijderd"] += 1
                if c:
                    res["verwijderd_nog_aanwezig"].append("%s -> %s" % (mid, user))
            # 'verwijderen' zonder 'verwijderd': EXPUNGE onderbroken; beide uitkomsten zijn goed.
    for k in ("verloren", "dubbel", "geweigerd_toch_aanwezig", "verwijderd_nog_aanwezig"):
        res[k + "_aantal"] = len(res[k])
        res[k] = res[k][:25]
    return res


def mailbox_status(user):
    rc, out = sh(["doveadm", "-f", "tab", "mailbox", "status", "-u", L.addr(user), "messages uidnext uidvalidity",
                    "*"], timeout=1800)
    res = {}
    for line in out.splitlines()[1:]:
        p = line.split("\t")
        if len(p) >= 4:
            res[p[0]] = p[1:4]
    return rc, res


def maildir_count(user):
    n = 0
    for sub in ("new", "cur"):
        d = os.path.join(L.MAILHOME, user, "Maildir", sub)
        if os.path.isdir(d):
            n += len(os.listdir(d))
    return n


def verify_indexes():
    """Indexen: het aantal berichten volgens de index is gelijk aan het
    aantal bestanden in de Maildir, en een geforceerde hersynchronisatie
    verandert niets en meldt niets."""
    res = {"gebruikers": 0, "mappen": 0, "index_ongelijk_aan_maildir": [], "gewijzigd_door_resync": [],
           "resync_fouten": [], "berichten_totaal": 0}
    offs = L.log_offsets()
    for user in USERS + [L.BIG]:
        rc, before = mailbox_status(user)
        if rc != 0:
            res["resync_fouten"].append("%s: status mislukt" % user)
            continue
        res["gebruikers"] += 1
        res["mappen"] += len(before)
        res["berichten_totaal"] += sum(int(v[0]) for v in before.values() if v[0].isdigit())
        files = maildir_count(user)
        inbox = int(before.get("INBOX", ["0"])[0] or 0)
        if files != inbox:
            res["index_ongelijk_aan_maildir"].append("%s: index %d, bestanden %d" % (user, inbox, files))
        rc, out = sh(["doveadm", "force-resync", "-u", L.addr(user), "*"], timeout=3600)
        if rc != 0 or out.strip():
            res["resync_fouten"].append("%s: rc=%d %s" % (user, rc, out.strip()[-300:]))
        rc, after = mailbox_status(user)
        for mb in sorted(set(before) | set(after)):
            if before.get(mb) != after.get(mb):
                res["gewijzigd_door_resync"].append("%s/%s: %s -> %s" % (user, mb, before.get(mb), after.get(mb)))
    marks = L.log_markers(offs)
    res["logmeldingen_tijdens_resync"] = len(marks["crashes"]) + len(marks["fataal"])
    for k in ("index_ongelijk_aan_maildir", "gewijzigd_door_resync", "resync_fouten"):
        res[k + "_aantal"] = len(res[k])
        res[k] = res[k][:25]
    return res


def log_line_info(line, now=None):
    """Tijdstip (epoch, in de tijdzone van de VM) en dienstnaam van een regel
    uit een Dovecot-logbestand; (None, None) als de regel anders begint. Het
    jaar staat niet in de regel: het is dit jaar, of vorig jaar als het
    tijdstip anders in de toekomst zou liggen."""
    m = LOG_LINE_RE.match(line)
    if not m or m.group(1) not in MONTHS:
        return None, None
    now = time.time() if now is None else now
    year = time.localtime(now).tm_year
    try:
        t = time.mktime((year, MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                         int(m.group(5)), 0, 0, -1))
        if t > now + 86400:
            t = time.mktime((year - 1, MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                             int(m.group(5)), 0, 0, -1))
    except (ValueError, OverflowError):
        return None, m.group(6)
    return t, m.group(6)


def in_restart_window(t, windows):
    """Valt tijdstip t in een herstart of reload van fase B (met uitloop)?"""
    if t is None:
        return False
    for w in windows or []:
        if w.get("soort") == "herstart-exim":
            continue
        # De logregel heeft hele seconden; het venster begint dus een seconde eerder.
        if w["begin"] - 1.5 <= t <= w["eind"] + RESTART_GRACE:
            return True
    return False


def scan_logs(offs, windows=None):
    """Dovecot-logs sinds het begin van de test: crashes, fatale fouten en
    meldingen over beschadigde indexen; verder de paniclog van Exim en
    coredumps. Per soort melding ook welke diensten haar schreven en hoeveel
    ervan tijdens een herstart of reload vielen: bij het stoppen van alle
    processen tegelijk hangt het van de volgorde af welke meldingen
    verschijnen."""
    res = L.log_markers(offs)
    res["crashes_aantal"], res["fataal_aantal"] = len(res["crashes"]), len(res["fataal"])
    corrupt, errors, counts, during, services = [], {}, {}, {}, {}
    for n in sorted(os.listdir("/var/log")):
        if not (n.startswith("dovecot") and n.endswith(".log")):
            continue
        p = os.path.join("/var/log", n)
        with open(p, "rb") as f:
            f.seek(offs.get(p, 0))
            for line in f.read().decode("utf-8", "replace").splitlines():
                if "Error:" not in line and "Warning:" not in line and "Panic:" not in line:
                    continue
                if CORRUPT_RE.search(line):
                    corrupt.append("%s: %s" % (n, line[-300:]))
                # Soort melding zonder de wisselende delen (gebruikers, nummers, paden).
                msg = re.sub(r'^.*?(Error|Warning|Panic): ', r'\1: ', line)
                key = re.sub(r'<[^>]*>|\b[0-9a-f]{8,}\b|\d+|/[^\s:]+', '#', msg)[:140]
                counts[key] = counts.get(key, 0) + 1
                errors.setdefault(key, msg[:300])
                t, service = log_line_info(line)
                if in_restart_window(t, windows):
                    during[key] = during.get(key, 0) + 1
                if service:
                    services.setdefault(key, set()).add(service)
    res["index_meldingen_aantal"] = len(corrupt)
    res["index_meldingen"] = corrupt[:30]
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:25]
    res["meldingen_per_soort"] = [{"aantal": c, "voorbeeld": errors[k], "tijdens_herstart": during.get(k, 0),
                                   "diensten": sorted(services.get(k, ()))[:8]} for k, c in top]
    panic = ""
    for p in ("/var/log/exim/paniclog", "/var/spool/exim/log/paniclog"):
        try:
            panic += open(p, encoding="utf-8", errors="replace").read()
        except (IOError, OSError):
            pass
    res["exim_paniclog_regels"] = len([l for l in panic.splitlines() if l.strip()])
    res["exim_paniclog"] = mf.redact(panic)[-1500:]
    rc, cd = sh("coredumpctl --no-pager --no-legend list 2>/dev/null | wc -l")
    try:
        res["coredumps"] = int(cd.strip() or 0)
    except ValueError:
        res["coredumps"] = None
    rc, j = sh("journalctl -k --no-pager 2>/dev/null | grep -ciE 'out of memory|oom-kill|segfault' || true")
    try:
        res["kernelmeldingen_oom_segfault"] = int(j.strip() or 0)
    except ValueError:
        res["kernelmeldingen_oom_segfault"] = None
    return res


def verdict(res):
    """Harde eisen voor één build. De vergelijking tussen de builds
    (geheugen, CPU, foutpercentages) doet compare.py."""
    b, ix, lg, na = res["berichten"], res["indexen"], res["logs"], res["na_afloop"]
    fouten = res["fouten"]
    totaal = sum(o["aantal"] for o in res["bewerkingen"].values())
    checks = [
        ("geen crashes (Panic, signaal, core dump)", lg["crashes_aantal"] == 0 and not lg.get("coredumps")
         and not lg.get("kernelmeldingen_oom_segfault")),
        ("geen verloren berichten", b["verloren_aantal"] == 0 and not b["leesfouten"]),
        ("geen verwijderd bericht dat is teruggekomen", b["verwijderd_nog_aanwezig_aantal"] == 0),
        ("geen geweigerd bericht dat toch is afgeleverd", b["geweigerd_toch_aanwezig_aantal"] == 0),
        ("indexen gelijk aan de Maildir en ongewijzigd na hersynchronisatie",
         ix["index_ongelijk_aan_maildir_aantal"] == 0 and ix["gewijzigd_door_resync_aantal"] == 0
         and ix["resync_fouten_aantal"] == 0),
        ("geen meldingen over beschadigde indexen", lg["index_meldingen_aantal"] == 0),
        ("elke herstart en reload hersteld binnen 90 s",
         bool(res["vensters"]) and all(w["herstel_s"] is not None and w["rc"] == 0 for w in res["vensters"])),
        ("Exim-wachtrij leeg na afloop", not na["exim_wachtrij_na"]),
        ("geen doordraaiende processen na afloop", not na["doordraaiende_processen"]),
        ("geen vastgelopen bewerkingen (langer dan %d s of time-out)" % OP_TIMEOUT,
         sum(o["vastlopers"] for o in res["bewerkingen"].values()) == 0),
        ("alle werkers hebben hun metingen geleverd en zijn gestopt",
         fouten["werkers_gerapporteerd"] == res["werkers"] and res["werkers_niet_gestopt"] == 0),
        ("minder dan 0,5%% fouten buiten herstarts (%d van %d)" % (fouten["buiten_herstart"], totaal),
         totaal > 0 and fouten["buiten_herstart"] <= 0.005 * totaal),
    ]
    return {"ok": all(ok for _, ok in checks), "controles": [{"wat": w, "ok": bool(ok)} for w, ok in checks]}


def main(argv):
    if len(argv) >= 2 and argv[1] == "prepare":
        prepare()
        return 0
    if len(argv) == 5 and argv[1] == "run":
        return cmd_run(argv[2], argv[3], argv[4])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
