#!/usr/bin/env python3
"""Controles voor de installatie-/rollbacktest. Hergebruikt helpers uit
dovecot_tests.py. Gebruik: rollback_checks.py <fase> (seed|verify)"""
import importlib.util
import os
import socket
import sys

spec = importlib.util.spec_from_file_location(
    "dt", os.path.join(os.path.dirname(os.path.abspath(__file__)), "dovecot_tests.py"))
dt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dt)


def seed(tag):
    """Gebruik zoals een echte gebruiker: mail, Sieve, THREAD."""
    for i in range(3):
        dt.lmtp_deliver(dt.USERS["alice"][0], dt.msg("rollback-%s-%d" % (tag, i),
                        extra="References: <a@x> <b@x>\r\n"))
    dt.lmtp_deliver(dt.USERS["alice"][0], dt.msg("SIEVE-JUNK rollback-%s" % tag))
    m = dt.imaps_login("alice")
    m.select("INBOX")
    typ, data = m.thread("REFERENCES", "UTF-8", "ALL")
    assert typ == "OK", data
    m.logout()


def verify(tags):
    m = dt.imaps_login("alice")
    m.select("INBOX")
    for tag in tags:
        typ, data = m.search(None, "SUBJECT", '"rollback-%s-0"' % tag)
        assert data[0].split(), "bericht uit fase %s niet gevonden" % tag
    typ, data = m.thread("REFERENCES", "UTF-8", "ALL")
    assert typ == "OK", data
    m.select("Junk")
    for tag in tags:
        typ, data = m.search(None, "SUBJECT", '"rollback-%s"' % tag)
        assert data[0].split(), "Sieve-aflevering uit fase %s niet gevonden" % tag
    m.logout()
    p = dt.poplib.POP3_SSL(dt.HOST, 995, context=dt.ctx(), timeout=15)
    p.user(dt.USERS["alice"][0]); p.pass_(dt.USERS["alice"][1]); p.stat(); p.quit()


if __name__ == "__main__":
    socket.setdefaulttimeout(30)
    phase = sys.argv[1]
    if phase == "seed":
        seed(sys.argv[2])
    else:
        verify(sys.argv[2].split(","))
    print("OK", " ".join(sys.argv[1:]))
