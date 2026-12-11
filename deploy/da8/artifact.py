# -*- coding: utf-8 -*-
"""Controle en veilig uitpakken van het installatie-artifact.

Het artifact is <naam>.tar.gz met precies één map <naam>/ daarin:
  stage/...              bestanden zoals ze onder / komen
  file-list.txt          bestanden en symlinks in stage/
  file-sha256sums.txt    SHA-256 van elk bestand in stage/
  artifact.json          versie, eisen en inhoud (gemaakt door de CI)
  deploy/...             deze scripts
  LEESMIJ.md
"""
import gzip
import json
import os
import re
import stat
import tarfile

from .common import Abort, sha256_file

# Waar het artifact bestanden mag plaatsen (relatief aan /) en welke namen
# daar zijn toegestaan. Alles daarbuiten wordt geweigerd.
ALLOWED = (
    ("usr/sbin/", r"^dovecot$"),
    ("usr/bin/", r"^(dove[a-z-]*|dsync|sieve[a-z-]*)$"),
    ("usr/lib64/dovecot/", None),
    ("usr/lib/dovecot/", None),
    ("usr/libexec/dovecot/", None),
    ("usr/include/dovecot/", None),
    ("usr/share/doc/dovecot/", None),
    ("usr/share/doc/dovecot-pigeonhole/", None),
    ("usr/share/dovecot/", None),
    ("usr/share/man/man1/", r"^(deliver|dove|dsync|sieve|pigeonhole)[\w.+-]*$"),
    ("usr/share/man/man5/", r"^(dove|sieve|pigeonhole)[\w.+-]*$"),
    ("usr/share/man/man7/", r"^(dove|dsync|sieve|pigeonhole)[\w.+-]*$"),
    ("usr/share/man/man8/", r"^(dove|sieve|pigeonhole)[\w.+-]*$"),
    ("usr/share/aclocal/", r"^dovecot[\w.-]*\.m4$"),
    ("usr/lib/systemd/system/", r"^dovecot\.(service|socket)$"),
    ("usr/lib/tmpfiles.d/", r"^dovecot\.conf$"),
)
SAFE_CHARS = re.compile(r'^[A-Za-z0-9._+@/-]+$')
TOP_FILES = re.compile(r'^[A-Za-z0-9._-]+$')


def allowed_path(rel, is_dir=False):
    if not SAFE_CHARS.match(rel) or rel.startswith("/") or "//" in rel:
        return False
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    for prefix, pat in ALLOWED:
        if is_dir and (prefix.startswith(rel + "/") or prefix == rel + "/"):
            return True
        if rel.startswith(prefix):
            rest = rel[len(prefix):]
            if pat is None:
                return True
            if "/" not in rest and re.match(pat, rest):
                return True
    return False


class Artifact(object):
    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.sha256 = None
        self.top = None
        self.meta = {}
        self.stage = None
        self.files = []      # relatieve paden van bestanden en symlinks (zonder ./)
        self.dirs = []
        self.manifest = {}   # rel -> sha256 (alleen gewone bestanden)
        self.symlinks = {}   # rel -> doel
        self.sizes = {}
        self.root = None
        self.libdir = None   # bijv. usr/lib64/dovecot (map met libdovecot.so.0 en de modules)

    # -- 1. integriteit ----------------------------------------------------
    def verify_digest(self, expected=None, sums_file=None):
        """Controleert de SHA-256 tegen --sha256 en/of een SHA256SUMS-bestand.
        Geeft een lijst met bevindingen (leeg = in orde)."""
        if not os.path.isfile(self.path):
            raise Abort("Artifact niet gevonden: %s" % self.path)
        self.sha256 = sha256_file(self.path)
        notes = []
        if expected:
            if self.sha256 != expected.lower().strip():
                raise Abort("SHA-256 van het artifact (%s) wijkt af van de opgegeven waarde (%s). "
                            "Mogelijk beschadigd of gewijzigd; niet installeren." % (self.sha256, expected))
            notes.append("SHA-256 komt overeen met de opgegeven (geattesteerde) waarde")
        if sums_file and os.path.exists(sums_file):
            name = os.path.basename(self.path)
            listed = None
            with open(sums_file, encoding="utf-8", errors="replace") as f:
                for line in f:
                    p = line.split()
                    if len(p) == 2 and p[1].lstrip("*").lstrip("./") == name:
                        listed = p[0].lower()
            if listed is None:
                notes.append("%s staat niet in %s" % (name, os.path.basename(sums_file)))
            elif listed != self.sha256:
                raise Abort("SHA-256 van het artifact wijkt af van %s; niet installeren." % sums_file)
            else:
                notes.append("SHA-256 komt overeen met %s" % os.path.basename(sums_file))
        # Volledige decompressie: controleert de CRC en lengte van gzip.
        try:
            with gzip.open(self.path, "rb") as g:
                while g.read(1 << 20):
                    pass
        except (OSError, EOFError, ValueError) as e:
            raise Abort("Artifact is beschadigd (gzip): %s" % e)
        return notes

    # -- 2. inhoud ------------------------------------------------------------
    def scan(self):
        try:
            tf = tarfile.open(self.path, "r:gz")
            members = tf.getmembers()
        except (tarfile.TarError, OSError, EOFError) as e:
            raise Abort("Artifact is geen geldig tar.gz-archief: %s" % e)
        tops = set(m.name.split("/", 1)[0] for m in members)
        if len(tops) != 1:
            raise Abort("Artifact moet precies één hoofdmap bevatten (gevonden: %s)" % ", ".join(sorted(tops)[:5]))
        self.top = tops.pop()
        if not TOP_FILES.match(self.top):
            raise Abort("Ongeldige naam van de hoofdmap: %r" % self.top)
        names = set(m.name for m in members)
        bad = []
        for m in members:
            n = m.name
            if n.startswith("/") or "\\" in n:
                bad.append("%s: absoluut pad" % n)
                continue
            parts = n.split("/")
            if any(p in ("..", ".") for p in parts) or "" in parts[:-1]:
                bad.append("%s: pad met '..' of '.'" % n)
                continue
            if not (m.isfile() or m.isdir() or m.issym() or m.islnk()):
                bad.append("%s: niet toegestaan type (apparaat/fifo)" % n)
                continue
            # Symlinks hebben altijd rechten 0777; die tellen niet.
            if not m.issym() and m.mode & 0o7000:
                bad.append("%s: setuid/setgid/sticky-bit" % n)
            if not m.issym() and m.mode & 0o002:
                bad.append("%s: voor iedereen schrijfbaar" % n)
            rest = n[len(self.top) + 1:] if n != self.top else ""
            if rest == "":
                continue
            if rest == "stage" or rest.startswith("stage/"):
                rel = rest[len("stage/"):] if rest != "stage" else ""
                if rel and not allowed_path(rel, m.isdir()):
                    bad.append("%s: buiten de toegestane installatiepaden" % n)
                    continue
                if m.issym():
                    t = m.linkname
                    target = os.path.normpath(os.path.join(os.path.dirname(rel), t))
                    if t.startswith("/") or target.startswith("..") or not allowed_path(target):
                        bad.append("%s: symlink naar %s buiten de toegestane paden" % (n, t))
                if m.islnk() and (m.linkname not in names or not m.linkname.startswith(self.top + "/stage/")):
                    bad.append("%s: harde link buiten stage" % n)
            elif rest == "deploy" or rest.startswith("deploy/"):
                if not SAFE_CHARS.match(rest) or m.issym() or m.islnk():
                    bad.append("%s: ongeldig bestand in deploy/" % n)
            elif "/" in rest or not TOP_FILES.match(rest) or not m.isfile():
                bad.append("%s: onverwacht bestand in het artifact" % n)
        if bad:
            raise Abort("Artifact geweigerd; ongeldige inhoud:\n  " + "\n  ".join(bad[:20]))
        tf.close()

    # -- 2b. inhoud lezen zonder uit te pakken (ook voor de preflight) --------
    def inspect(self):
        """Leest artifact.json en de manifesten uit het archief en controleert
        de SHA-256 van elk bestand in stage/ zonder iets naar schijf te
        schrijven."""
        import hashlib
        tf = tarfile.open(self.path, "r:gz")
        pre = self.top + "/stage/"
        texts, sums, sizes, links = {}, {}, {}, {}
        for m in tf:
            rest = m.name[len(self.top) + 1:]
            if rest in ("artifact.json", "file-sha256sums.txt", "file-list.txt") and m.isfile():
                texts[rest] = tf.extractfile(m).read().decode("utf-8")
            elif m.name.startswith(pre):
                rel = m.name[len(pre):]
                if m.isfile():
                    h = hashlib.sha256()
                    f = tf.extractfile(m)
                    while True:
                        b = f.read(1 << 20)
                        if not b:
                            break
                        h.update(b)
                    sums[rel] = h.hexdigest()
                    sizes[rel] = m.size
                elif m.islnk():
                    links[rel] = m.linkname[len(pre):]
                elif m.issym():
                    sizes[rel] = 0
                    self.symlinks[rel] = m.linkname
        tf.close()
        for k in ("artifact.json", "file-sha256sums.txt", "file-list.txt"):
            if k not in texts:
                raise Abort("Artifact mist %s" % k)
        for rel, tgt in links.items():
            sums[rel] = sums.get(tgt)
            sizes[rel] = sizes.get(tgt, 0)
        self.meta = json.loads(texts["artifact.json"])
        listed = {}
        for line in texts["file-sha256sums.txt"].splitlines():
            p = line.split("  ", 1)
            if len(p) == 2:
                listed[p[1][2:] if p[1].startswith("./") else p[1]] = p[0]
        problems = []
        for rel, h in sorted(sums.items()):
            if rel not in listed:
                problems.append("%s staat niet in file-sha256sums.txt" % rel)
            elif listed[rel] != h:
                problems.append("%s: SHA-256 wijkt af van het manifest" % rel)
        for rel in sorted(set(listed) - set(sums)):
            problems.append("%s staat in het manifest maar ontbreekt" % rel)
        want = set(l.strip()[2:] if l.strip().startswith("./") else l.strip()
                   for l in texts["file-list.txt"].splitlines() if l.strip())
        have = set(sums) | set(self.symlinks)
        for rel in sorted(want - have):
            problems.append("%s staat in file-list.txt maar ontbreekt" % rel)
        for rel in sorted(have - want):
            problems.append("%s ontbreekt in file-list.txt" % rel)
        if problems:
            raise Abort("Inhoud van het artifact klopt niet met het manifest:\n  " + "\n  ".join(problems[:20]))
        for k in ("naam", "versie", "revisie", "referentieversies"):
            if k not in self.meta:
                raise Abort("artifact.json mist '%s'" % k)
        self.manifest = dict(sums)
        self.sizes = sizes
        self.files = sorted(have)
        libs = sorted(os.path.dirname(r) for r in self.files if os.path.basename(r) == "libdovecot.so.0")
        if len(libs) != 1:
            raise Abort("Artifact bevat %d keer libdovecot.so.0 (verwacht precies één)" % len(libs))
        self.libdir = libs[0]
        if self.meta.get("libdir") and self.meta["libdir"] != self.libdir:
            raise Abort("artifact.json noemt libdir %s, maar libdovecot.so.0 staat in %s" % (self.meta["libdir"], self.libdir))
        # De installatie zet het masterprogramma als allerlaatste terug; het
        # moet dus een gewoon bestand in het artifact zijn.
        if "usr/sbin/dovecot" not in self.manifest:
            raise Abort("Artifact bevat geen programma usr/sbin/dovecot")

    # -- 3. veilig uitpakken -------------------------------------------------
    def extract(self, dest):
        """Pakt uit in een nieuwe, lege map. Geen eigenaren uit het archief;
        rechten zonder setuid/setgid en zonder schrijfrecht voor groep/overig."""
        if os.path.exists(dest):
            raise Abort("Uitpakmap bestaat al: %s" % dest)
        os.makedirs(dest, 0o700)
        tf = tarfile.open(self.path, "r:gz")
        for m in tf.getmembers():
            target = os.path.join(dest, m.name)
            if not os.path.realpath(target).startswith(os.path.realpath(dest) + os.sep):
                raise Abort("Pad buiten de uitpakmap: %s" % m.name)
            if m.isdir():
                if not os.path.isdir(target):
                    os.makedirs(target, 0o755)
                continue
            parent = os.path.dirname(target)
            if not os.path.isdir(parent):
                os.makedirs(parent, 0o755)
            if m.issym():
                os.symlink(m.linkname, target)
            elif m.islnk():
                os.link(os.path.join(dest, m.linkname), target)
            else:
                src = tf.extractfile(m)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as out:
                    while True:
                        b = src.read(1 << 20)
                        if not b:
                            break
                        out.write(b)
                os.chmod(target, m.mode & 0o755)
        tf.close()
        root = os.path.join(dest, self.top)
        self.stage = os.path.join(root, "stage")
        self.root = root
        if not os.path.isdir(self.stage):
            raise Abort("Artifact bevat geen stage/-map")
        return root

    # -- 4. manifest en metadata ----------------------------------------------
    def verify_stage(self):
        """Na het uitpakken: de bestanden op schijf moeten exact overeenkomen
        met wat inspect() in het archief heeft gecontroleerd."""
        if not self.manifest and not self.symlinks:
            raise Abort("intern: inspect() niet uitgevoerd")
        found, problems = set(), []
        for dp, dns, fns in os.walk(self.stage):
            for n in fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]:
                full = os.path.join(dp, n)
                rel = os.path.relpath(full, self.stage)
                found.add(rel)
                if os.path.islink(full):
                    if self.symlinks.get(rel) != os.readlink(full):
                        problems.append("%s: symlink wijkt af" % rel)
                elif sha256_file(full) != self.manifest.get(rel):
                    problems.append("%s: inhoud wijkt af na uitpakken" % rel)
        for rel in sorted(set(self.files) ^ found):
            problems.append("%s: aanwezig/ontbrekend na uitpakken" % rel)
        if problems:
            raise Abort("Uitgepakt artifact wijkt af:\n  " + "\n  ".join(problems[:20]))

    def size(self):
        return sum(self.sizes.get(r, 0) for r in self.files)

    def elf_files(self):
        res = []
        for rel in self.files:
            p = os.path.join(self.stage, rel)
            if os.path.islink(p):
                continue
            try:
                with open(p, "rb") as f:
                    if f.read(4) == b"\x7fELF":
                        res.append(rel)
            except (IOError, OSError):
                pass
        return res

    def modules(self):
        """Modules (.so) relatief aan de Dovecot-bibliotheekmap, zoals
        inventory.module_files() ze voor de server geeft."""
        base = self.libdir + "/"
        return sorted(r[len(base):] for r in self.files if r.startswith(base) and r.endswith(".so"))

    def mode_of(self, rel):
        return stat.S_IMODE(os.lstat(os.path.join(self.stage, rel)).st_mode)
