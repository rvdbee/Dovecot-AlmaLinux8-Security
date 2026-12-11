# -*- coding: utf-8 -*-
"""Vingerafdruk van 'doveconf -n' zonder de configuratie zelf te tonen.

De testconfiguratie is de standaardconfiguratie van DirectAdmin. Die mag
niet in openbare logs of artifacts terechtkomen (licentie van DirectAdmin),
dus bewaart CI alleen per instelling de naam en een hash van de waarde.
Daarmee kan een beheerder later de configuratie van een eigen server
vergelijken met de geteste configuratie, zonder dat de waarden zelf ergens
gepubliceerd worden.

Werkt met Python 3.6 (platform-python op AlmaLinux 8).

  conf_digest.py digest  <doveconf-uitvoer|->          vingerafdruk naar stdout
  conf_digest.py summary <doveconf-uitvoer|->          één regel: aantal en hash
  conf_digest.py compare <a> <b>                       a en b: doveconf-uitvoer of
                                                       vingerafdruk; toont alleen
                                                       de namen van instellingen
                                                       die verschillen. Exit 0 als
                                                       ze gelijk zijn, anders 1.
"""
import hashlib
import sys

HEADER = "# doveconf-vingerafdruk"


def _read(path):
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def parse(text):
    """{pad: waarde} uit 'doveconf -n'; commentaar (versie, OS, hostnaam)
    telt niet mee. Blokken worden onderdeel van het pad."""
    stack, res = [], {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "}":
            if stack:
                stack.pop()
            continue
        if line.endswith("{"):
            stack.append(" ".join(line[:-1].split()))
            continue
        if "=" in line:
            key, val = line.split("=", 1)
        else:
            key, val = line, ""
        path = "/".join(stack + [key.strip()])
        n, p = 2, path
        while p in res:
            p = "%s#%d" % (path, n)
            n += 1
        res[p] = val.strip()
    return res


def digest_of(text):
    """{pad: korte hash van de waarde}; leest ook een eerder gemaakte
    vingerafdruk."""
    if text.startswith(HEADER):
        res = {}
        for line in text.splitlines()[1:]:
            if "\t" in line:
                k, h = line.rsplit("\t", 1)
                res[k] = h
        return res
    return dict((k, hashlib.sha256(v.encode("utf-8")).hexdigest()[:16]) for k, v in parse(text).items())


def total(d):
    body = "".join("%s\t%s\n" % kv for kv in sorted(d.items()))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def render(d):
    lines = ["%s: %d instellingen, totaal sha256 %s (alleen namen en hashes van waarden)" % (
        HEADER, len(d), total(d))]
    lines += ["%s\t%s" % kv for kv in sorted(d.items())]
    return "\n".join(lines) + "\n"


def compare(a, b):
    only_a = sorted(set(a) - set(b))
    only_b = sorted(set(b) - set(a))
    diff = sorted(k for k in set(a) & set(b) if a[k] != b[k])
    return only_a, only_b, diff


def main(argv):
    if len(argv) == 2 and argv[0] in ("digest", "summary"):
        d = digest_of(_read(argv[1]))
        if argv[0] == "digest":
            sys.stdout.write(render(d))
        else:
            print("%d instellingen, totaal sha256 %s" % (len(d), total(d)))
        return 0
    if len(argv) == 3 and argv[0] == "compare":
        a, b = digest_of(_read(argv[1])), digest_of(_read(argv[2]))
        only_a, only_b, diff = compare(a, b)
        if not (only_a or only_b or diff):
            print("gelijk: %d instellingen, totaal sha256 %s" % (len(a), total(a)))
            return 0
        print("VERSCHIL (alleen namen van instellingen, geen waarden):")
        for title, keys in (("alleen in %s" % argv[1], only_a), ("alleen in %s" % argv[2], only_b),
                            ("andere waarde", diff)):
            for k in keys:
                print("  %s: %s" % (title, k))
        return 1
    sys.stderr.write(__doc__)
    return 5


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
