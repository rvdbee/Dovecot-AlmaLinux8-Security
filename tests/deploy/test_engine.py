# -*- coding: utf-8 -*-
"""Eenheidstests voor de kern van de deploy-scripts (deploy/da8).

Draait als root in een AlmaLinux 8-container met platform-python 3.6:
  /usr/libexec/platform-python -I -B tests/deploy/test_engine.py deploy

Getest zonder echte Dovecot: controle en uitpakken van het artifact
(inclusief kwaadaardige archieven), back-up met metadata en herstel,
voorbereiden/omschakelen met rename(), anonimisering en een rooktest van de
preflight. De echte installatie op een systemd/SELinux-systeem wordt getest
in de VM-job (tests/vm/)."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(sys.argv.pop(1) if len(sys.argv) > 1 else "deploy"))

from da8 import files as fl  # noqa: E402
from da8.artifact import Artifact, allowed_path  # noqa: E402
from da8.common import Abort, Report, Sanitizer, PASS, FAIL, WARN  # noqa: E402

TOP = "dovecot-2.4.1-test-el8.x86_64"


def _read(p):
    with open(p, "rb") as f:
        return f.read()


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def make_artifact(path, extra=None, drop_from_sums=None, bad_sum=None, meta=None, drop_meta=(), more=None, drop=()):
    """Bouwt een klein artifact in het echte formaat. 'extra' is een lijst
    (naam, type, data/doel, mode) die erbij komt (ook kwaadaardige). 'more'
    zijn extra geldige bestanden {pad: (inhoud, rechten)}, 'drop' paden die
    worden weggelaten."""
    files = {
        "usr/sbin/dovecot": (b"\x7fELF" + b"d" * 100, 0o755),
        "usr/bin/doveadm": (b"\x7fELF" + b"a" * 50, 0o755),
        "usr/bin/doveconf": (b"\x7fELF" + b"c" * 50, 0o755),
        "usr/lib64/dovecot/libdovecot.so.0.0.0": (b"\x7fELF" + b"l" * 200, 0o755),
        "usr/lib64/dovecot/lib10_quota_plugin.so": (b"\x7fELF" + b"q" * 80, 0o755),
        "usr/lib64/dovecot/sieve/lib90_sieve_extprograms_plugin.so": (b"\x7fELF" + b"s" * 80, 0o755),
        "usr/libexec/dovecot/imap": (b"\x7fELF" + b"i" * 90, 0o755),
        "usr/share/man/man1/doveadm.1": (b".TH doveadm\n", 0o644),
        "usr/lib/systemd/system/dovecot.service": (b"[Unit]\n", 0o644),
    }
    links = {"usr/lib64/dovecot/libdovecot.so.0": "libdovecot.so.0.0.0",
             "usr/lib64/dovecot/libdovecot.so": "libdovecot.so.0.0.0",
             "usr/bin/dsync": "doveadm"}
    files.update(more or {})
    for k in drop:
        files.pop(k, None)
        links.pop(k, None)
    sums = dict((k, _sha(v[0])) for k, v in files.items())
    if bad_sum:
        sums[bad_sum] = "0" * 64
    for k in drop_from_sums or []:
        sums.pop(k, None)
    flist = sorted(set(files) | set(links))
    m = {"naam": TOP, "versie": "2.4.1-4 (7d8c0e5759+da8-security.1)", "revisie": "da8-security.1",
         "referentieversies": ["2.4.1-4 (7d8c0e5759)"], "libdir": "usr/lib64/dovecot"}
    m.update(meta or {})
    for k in drop_meta:
        m.pop(k)
    top_files = {
        "artifact.json": json.dumps(m).encode(),
        "file-sha256sums.txt": "".join("%s  ./%s\n" % (sums[k], k) for k in sorted(sums)).encode(),
        "file-list.txt": "".join("./%s\n" % k for k in flist).encode(),
        "LEESMIJ.md": b"test\n",
        "deploy/preflight-da8.sh": b"#!/bin/bash\n",
    }
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        def add(name, data=None, mode=0o644, typ=tarfile.REGTYPE, link=""):
            ti = tarfile.TarInfo(name)
            ti.mode, ti.type, ti.linkname, ti.mtime = mode, typ, link, 1700000000
            if data is not None:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            else:
                tf.addfile(ti)
        add(TOP, mode=0o755, typ=tarfile.DIRTYPE)
        add(TOP + "/stage", mode=0o755, typ=tarfile.DIRTYPE)
        for k in sorted(files):
            add("%s/stage/%s" % (TOP, k), files[k][0], files[k][1])
        for k in sorted(links):
            add("%s/stage/%s" % (TOP, k), typ=tarfile.SYMTYPE, link=links[k], mode=0o777)
        for k in sorted(top_files):
            add("%s/%s" % (TOP, k), top_files[k], 0o755 if k.endswith(".sh") else 0o644)
        for name, typ, data, mode in extra or []:
            if typ == "file":
                add(name, data, mode)
            elif typ == "sym":
                add(name, typ=tarfile.SYMTYPE, link=data, mode=0o777)
            elif typ == "hard":
                add(name, typ=tarfile.LNKTYPE, link=data, mode=mode)
            elif typ == "dev":
                add(name, typ=tarfile.CHRTYPE, mode=mode)
    with open(path, "rb") as f:
        return _sha(f.read())


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = os.path.join(self.d, TOP + ".tar.gz")

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_valid(self):
        h = make_artifact(self.p)
        a = Artifact(self.p)
        a.verify_digest(h)
        a.scan()
        a.inspect()
        self.assertEqual(a.libdir, "usr/lib64/dovecot")
        self.assertIn("lib10_quota_plugin.so", a.modules())
        self.assertIn("sieve/lib90_sieve_extprograms_plugin.so", a.modules())
        root = a.extract(os.path.join(self.d, "x"))
        a.verify_stage()
        self.assertTrue(os.path.islink(os.path.join(root, "stage/usr/bin/dsync")))
        self.assertEqual(a.mode_of("usr/sbin/dovecot"), 0o755)
        self.assertEqual(len(a.elf_files()), 7)

    def test_wrong_sha(self):
        make_artifact(self.p)
        with self.assertRaises(Abort):
            Artifact(self.p).verify_digest("ab" * 32)

    def test_sums_file_mismatch(self):
        make_artifact(self.p)
        with open(os.path.join(self.d, "SHA256SUMS"), "w") as f:
            f.write("%s  %s\n" % ("cd" * 32, os.path.basename(self.p)))
        with self.assertRaises(Abort):
            Artifact(self.p).verify_digest(None, os.path.join(self.d, "SHA256SUMS"))

    def test_truncated(self):
        make_artifact(self.p)
        with open(self.p, "rb") as f:
            data = f.read()
        with open(self.p, "wb") as f:
            f.write(data[:len(data) // 2])
        with self.assertRaises(Abort):
            Artifact(self.p).verify_digest(None)

    def test_corrupt_byte(self):
        make_artifact(self.p)
        with open(self.p, "rb") as f:
            data = bytearray(f.read())
        data[len(data) // 2] ^= 0xFF
        with open(self.p, "wb") as f:
            f.write(bytes(data))
        a = Artifact(self.p)
        with self.assertRaises(Abort):
            a.verify_digest(None)
            a.scan()
            a.inspect()

    def _rejected(self, extra=None, **kw):
        make_artifact(self.p, extra=extra, **kw)
        a = Artifact(self.p)
        a.verify_digest(None)
        with self.assertRaises(Abort) as cm:
            a.scan()
            a.inspect()
        return str(cm.exception)

    def test_traversal(self):
        self._rejected([(TOP + "/stage/../../etc/cron.d/x", "file", b"x", 0o644)])

    def test_absolute(self):
        self._rejected([("/etc/cron.d/x", "file", b"x", 0o644)])

    def test_outside_allowed(self):
        msg = self._rejected([(TOP + "/stage/etc/passwd", "file", b"x", 0o644)])
        self.assertIn("toegestane", msg)

    def test_symlink_escape(self):
        self._rejected([(TOP + "/stage/usr/lib64/dovecot/evil.so", "sym", "/etc/shadow", 0)])
        self._rejected([(TOP + "/stage/usr/lib64/dovecot/evil2.so", "sym", "../../../../etc/shadow", 0)])

    def test_setuid(self):
        self._rejected([(TOP + "/stage/usr/libexec/dovecot/x", "file", b"x", 0o4755)])

    def test_world_writable(self):
        self._rejected([(TOP + "/stage/usr/libexec/dovecot/x", "file", b"x", 0o666)])

    def test_device(self):
        self._rejected([(TOP + "/stage/usr/libexec/dovecot/x", "dev", None, 0o644)])

    def test_two_tops(self):
        self._rejected([("other/x", "file", b"x", 0o644)])

    def test_hardlink_outside(self):
        self._rejected([(TOP + "/stage/usr/libexec/dovecot/h", "hard", "/etc/shadow", 0o644)])

    def test_manifest_mismatch(self):
        msg = self._rejected(bad_sum="usr/bin/doveadm")
        self.assertIn("manifest", msg)

    def test_unlisted_file(self):
        self._rejected([(TOP + "/stage/usr/libexec/dovecot/extra", "file", b"x", 0o755)])

    def test_missing_meta(self):
        msg = self._rejected(drop_meta=("referentieversies",))
        self.assertIn("referentieversies", msg)

    def test_wrong_libdir(self):
        msg = self._rejected(meta={"libdir": "usr/lib/dovecot"})
        self.assertIn("libdir", msg)

    def test_allowed_path(self):
        self.assertTrue(allowed_path("usr/bin/doveadm"))
        self.assertTrue(allowed_path("usr/bin/sieve-filter"))
        self.assertFalse(allowed_path("usr/bin/bash"))
        self.assertFalse(allowed_path("usr/sbin/exim"))
        self.assertFalse(allowed_path("etc/dovecot/dovecot.conf"))
        self.assertFalse(allowed_path("usr/lib64/libc.so.6"))
        self.assertTrue(allowed_path("usr", True))
        self.assertFalse(allowed_path("usr/lib64/dovecot/../../../etc/x"))


def _setxattr(p, name, value):
    try:
        os.setxattr(p, name, value, follow_symlinks=False)
        return True
    except OSError:
        return False


class FilesTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.root = os.path.join(self.d, "root")
        self.rels = ["usr/lib64/dovecot/libdovecot.so.0.0.0", "usr/lib64/dovecot/lib10_quota_plugin.so",
                     "usr/sbin/dovecot", "usr/lib64/dovecot/libdovecot.so.0"]
        for r in self.rels[:3]:
            p = os.path.join(self.root, r)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(b"old " + r.encode())
            os.chmod(p, 0o755)
        os.symlink("libdovecot.so.0.0.0", os.path.join(self.root, self.rels[3]))
        os.chown(os.path.join(self.root, self.rels[1]), 12, 12)
        self.xattr = _setxattr(os.path.join(self.root, self.rels[0]), "user.da8test", b"waarde")
        self.acl = subprocess.call(["setfacl", "-m", "u:12345:r", os.path.join(self.root, self.rels[2])],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
        self.bdir = os.path.join(self.d, "backup")
        os.makedirs(self.bdir)

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_backup_restore_roundtrip(self):
        arch, man = fl.create_backup(self.rels, self.bdir, "files", root=self.root)
        self.assertEqual(fl.verify_backup_archive(self.bdir), arch)
        if self.xattr:
            self.assertIn("user.da8test", man[self.rels[0]]["xattrs"])
        if self.acl:
            self.assertIn("system.posix_acl_access", man[self.rels[2]]["xattrs"])
        self.assertEqual(man[self.rels[1]]["uid"], 12)
        # Wijzigen: inhoud, rechten, eigenaar, xattr, symlink.
        p0 = os.path.join(self.root, self.rels[0])
        os.unlink(p0)
        with open(p0, "wb") as f:
            f.write(b"new")
        os.chmod(os.path.join(self.root, self.rels[2]), 0o700)
        os.chown(os.path.join(self.root, self.rels[1]), 0, 0)
        os.unlink(os.path.join(self.root, self.rels[3]))
        os.symlink("elders", os.path.join(self.root, self.rels[3]))
        live = fl.manifest(list(man), self.root)
        diff = [r for r in man if live.get(r) != man[r]]
        self.assertEqual(sorted(diff), sorted(self.rels))
        fl.restore_backup(arch, diff, root=self.root)
        self.assertEqual(fl.diff_manifest(man, fl.manifest(list(man), self.root)), [])

    def test_corrupt_backup_detected(self):
        fl.create_backup(self.rels, self.bdir, "files", root=self.root)
        with open(os.path.join(self.bdir, "files.tar.gz"), "ab") as f:
            f.write(b"x")
        with self.assertRaises(Abort):
            fl.verify_backup_archive(self.bdir)

    def test_prepare_switch_cleanup(self):
        stage = os.path.join(self.d, "stage")
        new = {"usr/sbin/dovecot": b"new dovecot", "usr/lib64/dovecot/new_plugin.so": b"new plugin",
               "usr/lib64/dovecot/sub/dir/x.so": b"nested"}
        for r, b in new.items():
            p = os.path.join(stage, r)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(b)
            os.chmod(p, 0o4775)  # setuid en groep-schrijfbaar moeten wegvallen
        os.symlink("new_plugin.so", os.path.join(stage, "usr/lib64/dovecot/link.so"))
        rels = sorted(list(new) + ["usr/lib64/dovecot/link.so"])
        created, temps = fl.prepare(stage, rels, "t1", root=self.root)
        self.assertEqual(created, ["usr/lib64/dovecot/sub", "usr/lib64/dovecot/sub/dir"])
        # Vóór het omschakelen is niets vervangen.
        self.assertEqual(_read(os.path.join(self.root, "usr/sbin/dovecot")), b"old usr/sbin/dovecot")
        self.assertEqual(len(fl.find_stray_temps(["usr/sbin", "usr/lib64/dovecot"], self.root)), 3)
        rest, progs, master = fl.split_programs(temps)
        self.assertEqual(master[2], "usr/sbin/dovecot")
        self.assertEqual(progs, [])
        self.assertEqual(fl.remove_programs(["usr/sbin/dovecot"], root=self.root), 1)
        self.assertFalse(os.path.lexists(os.path.join(self.root, "usr/sbin/dovecot")))
        self.assertEqual(fl.place(rest) + fl.place([master]), len(rels))
        self.assertEqual(_read(os.path.join(self.root, "usr/sbin/dovecot")), b"new dovecot")
        st = os.stat(os.path.join(self.root, "usr/sbin/dovecot"))
        self.assertEqual(st.st_mode & 0o7777, 0o755)
        self.assertEqual((st.st_uid, st.st_gid), (0, 0))
        self.assertEqual(os.readlink(os.path.join(self.root, "usr/lib64/dovecot/link.so")), "new_plugin.so")
        self.assertEqual(fl.find_stray_temps(["usr/sbin", "usr/lib64/dovecot"], self.root), [])
        # Opruimen van aangemaakte mappen: alleen als ze leeg zijn.
        self.assertEqual(sorted(fl.remove_dirs(created, self.root)),
                         ["usr/lib64/dovecot/sub", "usr/lib64/dovecot/sub/dir"])
        os.unlink(os.path.join(self.root, "usr/lib64/dovecot/sub/dir/x.so"))
        self.assertEqual(fl.remove_dirs(created, self.root), [])
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/lib64/dovecot/sub")))

    def test_new_dirs_known_before_creation(self):
        rels = ["usr/lib64/dovecot/a/b/x.so", "usr/lib64/dovecot/a/y.so", "usr/sbin/dovecot"]
        dirs = fl.new_dirs(rels, root=self.root)
        self.assertEqual(dirs, ["usr/lib64/dovecot/a", "usr/lib64/dovecot/a/b"])
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/lib64/dovecot/a")))

    def test_temps_differ(self):
        stage = os.path.join(self.d, "stage")
        p = os.path.join(stage, "usr/sbin/dovecot")
        os.makedirs(os.path.dirname(p))
        with open(p, "wb") as f:
            f.write(b"nieuw")
        created, temps = fl.prepare(stage, ["usr/sbin/dovecot"], "t3", root=self.root)
        man = {"usr/sbin/dovecot": _sha(b"nieuw")}
        self.assertEqual(fl.temps_differ(temps, man, {}), [])
        with open(temps[0][0], "ab") as f:
            f.write(b"!")
        self.assertEqual(fl.temps_differ(temps, man, {}), ["usr/sbin/dovecot"])
        self.assertEqual(len(fl.find_temps(["usr/sbin/dovecot"], "t3", root=self.root)), 1)
        fl.cleanup_temps(["usr/sbin/dovecot"], "t3", root=self.root)
        self.assertEqual(fl.find_temps(["usr/sbin/dovecot"], "t3", root=self.root), [])

    def test_backup_read_back_from_disk(self):
        fl.create_backup(self.rels, self.bdir, "files", root=self.root)
        fl.verify_backup_archive(self.bdir, from_disk=True)
        os.unlink(os.path.join(self.bdir, "SHA256SUMS"))
        with self.assertRaises(Abort):
            fl.verify_backup_archive(self.bdir, from_disk=True)

    def test_program_order(self):
        self.assertTrue(fl.is_program("usr/sbin/dovecot"))
        self.assertTrue(fl.is_program("usr/bin/doveadm"))
        self.assertTrue(fl.is_program("usr/libexec/dovecot/imap"))
        self.assertFalse(fl.is_program("usr/lib64/dovecot/libdovecot.so.0"))
        self.assertFalse(fl.is_program("usr/share/man/man1/doveadm.1"))

    def test_cleanup_temps(self):
        stage = os.path.join(self.d, "stage")
        p = os.path.join(stage, "usr/sbin/dovecot")
        os.makedirs(os.path.dirname(p))
        with open(p, "wb") as f:
            f.write(b"n")
        created, temps = fl.prepare(stage, ["usr/sbin/dovecot"], "t2", root=self.root)
        self.assertEqual(fl.cleanup_temps(["usr/sbin/dovecot"], "t2", root=self.root), 1)
        self.assertEqual(fl.find_stray_temps(["usr/sbin"], self.root), [])


class SanitizerTests(unittest.TestCase):
    def test_values(self):
        s = Sanitizer()
        s.add("klant-voorbeeld.nl", "domein")
        s.add("pietje", "gebruiker")
        s.add("srv01.hoster.nl", "host")
        t = ("2026-12-11 10:31:22 srv01.hoster.nl dovecot: imap-login: Login: user=<jan.jansen@klant-voorbeeld.nl>, "
             "rip=2a01:7c8:aac0:1::5, lip=192.0.2.10, pietje, password=Geheim123 token: abc "
             "versie 2.4.1 (7d8c0e5759) mac 52:54:00:12:34:56 lokaal 127.0.0.1 ::1 "
             "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
        out = s(t)
        for bad in ("srv01", "hoster", "klant-voorbeeld", "jan.jansen", "pietje", "Geheim123", "192.0.2.10",
                    "2a01:7c8", "MIIB"):
            self.assertNotIn(bad, out)
        for keep in ("10:31:22", "2.4.1 (7d8c0e5759)", "127.0.0.1", "52:54:00:12:34:56", "::1"):
            self.assertIn(keep, out)
        self.assertEqual(s.leaks(out), [])
        # Zelfde waarde, zelfde aanduiding.
        self.assertEqual(s("lip=192.0.2.10"), "lip=" + s.ipmap["192.0.2.10"])


class ReportTests(unittest.TestCase):
    def test_worst(self):
        r = Report("t")
        r.add("a", "A", PASS)
        r.add("b", "B", WARN, ["x"])
        self.assertEqual(r.worst(), WARN)
        r.add("c", "C", FAIL, "y")
        self.assertEqual(r.worst(), FAIL)
        self.assertEqual([c.id for c in r.failed()], ["c"])
        self.assertIn("FAIL", r.render())


class PreflightSmokeTest(unittest.TestCase):
    """Zonder Dovecot moet de preflight niet crashen maar FAIL geven, en
    niets op schijf veranderen."""

    def test_no_dovecot(self):
        from da8.preflight import run_preflight
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, TOP + ".tar.gz")
            make_artifact(p)
            a = Artifact(p)
            a.verify_digest(None)
            a.scan()
            a.inspect()
            dirs = ["/etc", "/var", "/usr", "/run", "/tmp", "/root"]
            before = _snapshot(dirs, d)
            rep, facts = run_preflight(a, Sanitizer())
            after = _snapshot(dirs, d)
            self.assertEqual(sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k)), [])
            ids = dict((c.id, c.status) for c in rep.checks)
            self.assertEqual(ids["dovecot-versie"], FAIL)
            self.assertEqual(rep.worst(), FAIL)
            self.assertTrue(rep.render())
        finally:
            shutil.rmtree(d)


class InstallGuardTests(unittest.TestCase):
    """Vangnetten vóór er iets verandert: schijfruimte voor het uitpakken en
    een onverwachte fout (nooit een kale traceback met exitcode 1)."""

    def test_check_room(self):
        from da8 import install as dinst
        from da8 import inventory as inv
        d = tempfile.mkdtemp()
        orig = inv.free_bytes
        try:
            p = os.path.join(d, TOP + ".tar.gz")
            make_artifact(p)
            a = Artifact(p)
            a.verify_digest(None)
            a.scan()
            a.inspect()
            inv.free_bytes = lambda path: (1024 * 1024, 10 ** 6, path)
            with self.assertRaises(Abort) as cm:
                dinst._check_room(a, os.path.join(d, "staging"))
            self.assertIn("TE WEINIG", str(cm.exception))
            inv.free_bytes = lambda path: (10 ** 12, 10 ** 6, path)
            dinst._check_room(a, os.path.join(d, "staging"))
        finally:
            inv.free_bytes = orig
            shutil.rmtree(d)

    def test_free_bytes_without_inode_table(self):
        from da8 import inventory as inv
        free, inodes, path = inv.free_bytes("/bestaat/niet/da8")
        self.assertEqual(path, "/")
        self.assertGreater(inodes, 0)

    def test_lock_own_process(self):
        """De preflight binnen een installatie mag de eigen vergrendeling niet
        als 'andere installatie bezig' zien; een ander proces wel."""
        from da8 import common
        d = tempfile.mkdtemp()
        orig = common.LOCK_FILE
        common.LOCK_FILE = os.path.join(d, "da8.lock")
        try:
            self.assertFalse(common.lock_held())
            with common.Lock():
                self.assertFalse(common.lock_held())
                code = ("import sys; sys.path.insert(0, sys.argv[1]); from da8 import common; "
                        "common.LOCK_FILE = sys.argv[2]; sys.exit(0 if common.lock_held() else 1)")
                pkg = os.path.dirname(os.path.dirname(os.path.abspath(common.__file__)))
                rc = subprocess.call([sys.executable, "-I", "-B", "-c", code, pkg, common.LOCK_FILE])
                self.assertEqual(rc, 0, "een ander proces moet de vergrendeling zien")
                with self.assertRaises(Abort):
                    common.Lock().__enter__()
            self.assertFalse(common.lock_held())
        finally:
            common.LOCK_FILE = orig
            shutil.rmtree(d)

    def test_unexpected_error_is_critical(self):
        from da8 import cli
        from da8.common import EXIT_CRITICAL
        orig = cli.preflight

        def boom(args):
            raise RuntimeError("testfout")
        cli.preflight = boom
        try:
            self.assertEqual(cli.main(["preflight"]), EXIT_CRITICAL)
        finally:
            cli.preflight = orig


# ---------------------------------------------------------------------------
# Omschakeling en rollback (regressietests voor de review van ronde 3)
#
# Deze tests vervangen bestanden onder /usr van de wegwerpcontainer waarin ze
# draaien: een nagebootste 'oude' Dovecot wordt vervangen door het kleine
# testartifact. De service, de gezondheidscontrole en de procescontrole zijn
# nagebootst en laten zich per test laten falen; alles wat met bestanden,
# back-up, volgorde, signalen en status te maken heeft is de echte code.

import argparse  # noqa: E402
import signal  # noqa: E402
import time  # noqa: E402
from unittest import mock  # noqa: E402

from da8 import common  # noqa: E402
from da8 import health  # noqa: E402
from da8 import install as dinst  # noqa: E402
from da8 import inventory as inv  # noqa: E402
from da8 import elfinfo  # noqa: E402

OLD_VERSION = "2.4.1-4 (7d8c0e5759)"
NEW_VERSION = "2.4.1-4 (7d8c0e5759+da8-security.1)"
NEW_MASTER = b"\x7fELF" + b"d" * 100
OLD_FILES = {
    "usr/sbin/dovecot": (b"OUD master", 0o755),
    "usr/bin/doveadm": (b"OUD doveadm", 0o755),
    "usr/bin/doveconf": (b"OUD doveconf", 0o755),
    "usr/lib64/dovecot/libdovecot.so.0.0.0": (b"OUD libdovecot", 0o755),
    "usr/lib64/dovecot/lib10_quota_plugin.so": (b"OUD quota", 0o755),
    "usr/lib64/dovecot/sieve/lib90_sieve_extprograms_plugin.so": (b"OUD extprograms", 0o755),
    "usr/libexec/dovecot/imap": (b"OUD imap", 0o755),
    "usr/share/man/man1/doveadm.1": (b"OUD man\n", 0o644),
    "usr/lib/systemd/system/dovecot.service": (b"[Unit]\n# oud\n", 0o644),
    "usr/share/doc/dovecot/README": (b"alleen in de oude build\n", 0o644),
}
OLD_LINKS = {"usr/lib64/dovecot/libdovecot.so.0": "libdovecot.so.0.0.0",
             "usr/lib64/dovecot/libdovecot.so": "libdovecot.so.0.0.0",
             "usr/bin/dsync": "doveadm"}
# Alleen in het artifact (door de installatie toegevoegd): een module in een
# map die Dovecot automatisch laadt, in een nieuwe submap, en een programma.
NEW_ONLY = {"usr/lib64/dovecot/auth/libauthdb_nieuw.so": (b"\x7fELF" + b"n" * 40, 0o755),
            "usr/libexec/dovecot/nieuw-programma": (b"\x7fELF" + b"p" * 40, 0o755)}
TREES = ("/usr/lib64/dovecot", "/usr/libexec/dovecot", "/usr/share/doc/dovecot", "/usr/include/dovecot")
REAL_DOVECOT = os.path.exists("/usr/sbin/dovecot") and b"OUD master" not in _read("/usr/sbin/dovecot")[:64] \
    and NEW_MASTER != _read("/usr/sbin/dovecot")


class FakeService(object):
    systemd = False

    def __init__(self):
        self.calls = []
        self.running = True
        self.fail_stop = 0
        self.fail_start = 0
        self.fail_reload = False
        self.on_start = None

    def active(self):
        return self.running

    def stop(self, timeout=90, allow_commands=False):
        self.calls.append("stop")
        if self.fail_stop > 0:
            self.fail_stop -= 1
            return False, "nog actief: testproces"
        self.running = False
        return True, ""

    def start(self, timeout=90):
        self.calls.append("start")
        if self.on_start:
            self.on_start()
        if self.fail_start > 0:
            self.fail_start -= 1
            return False, "nagebootste startfout"
        self.running = True
        return True, ""

    def daemon_reload(self):
        self.calls.append("reload")
        return (not self.fail_reload), "nagebootste fout"

    def journal_since(self, t):
        return ""


class _LogWatch(object):
    def __init__(self, files=()):
        pass

    def mark(self):
        pass

    def crashes(self, service=None):
        return []


def _disk_version():
    try:
        b = _read("/usr/sbin/dovecot")
    except (IOError, OSError):
        return None
    return NEW_VERSION if b == NEW_MASTER else (OLD_VERSION if b == b"OUD master" else "onbekend")


class EngineCase(unittest.TestCase):
    def setUp(self):
        if REAL_DOVECOT:
            self.skipTest("er staat een echte Dovecot op dit systeem; deze tests vervangen bestanden onder /usr")
        self.d = tempfile.mkdtemp()
        self._clean_root()
        for rel, (data, mode) in OLD_FILES.items():
            p = "/" + rel
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
            os.chmod(p, mode)
        for rel, tgt in OLD_LINKS.items():
            os.symlink(tgt, "/" + rel)
        os.chown("/usr/lib64/dovecot/lib10_quota_plugin.so", 12, 12)   # eigenaar moet terugkomen
        self.paths = sorted(list(OLD_FILES) + list(OLD_LINKS) + list(NEW_ONLY))
        self.orig = fl.manifest(self.paths)
        self.svc = FakeService()
        self.procs = []
        self.checks = []        # (titel, verwachte versie, versie op schijf)
        self.behave = {}        # titel-fragment -> functie(tick) die het gedrag van de controle bepaalt
        self.out = io.StringIO()
        sd = os.path.join(self.d, "state")
        ps = [mock.patch.object(common, "STATE_DIR", sd), mock.patch.object(common, "STATE_FILE", os.path.join(sd, "state.json")),
              mock.patch.object(dinst, "STATE_DIR", sd), mock.patch.object(common, "_out", self.out),
              mock.patch.object(common, "_transcript", None), mock.patch.object(common, "_history", []),
              mock.patch.object(health, "Service", lambda: self.svc), mock.patch.object(health, "check", self._check),
              mock.patch.object(health, "LogWatch", _LogWatch), mock.patch.object(health, "log_files_from_config", lambda e: []),
              mock.patch.object(health, "exim_queue", lambda: None),
              mock.patch.object(inv, "doveconf_n", lambda *a, **k: (0, "mail_driver = maildir\n", "")),
              mock.patch.object(inv, "custombuild_activity", lambda *a, **k: []),
              mock.patch.object(inv, "dovecot_processes", lambda: list(self.procs)),
              mock.patch.object(inv, "master_pid", lambda: None),
              mock.patch.object(inv, "selinux_mode", lambda: "Disabled"),
              mock.patch.object(inv, "dovecot_version", lambda *a, **k: _disk_version())]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self._close_transcript)
        os.makedirs(sd)
        self.sd = sd
        self.ap = os.path.join(self.d, TOP + ".tar.gz")
        make_artifact(self.ap, more=NEW_ONLY)
        self.art = Artifact(self.ap)
        self.art.verify_digest(None)
        self.art.scan()
        self.art.inspect()
        self.art.extract(os.path.join(sd, "staging-t"))
        self.art.verify_stage()
        self.facts = {"dovecot_versie": OLD_VERSION, "doveconf_norm": inv.normalized_doveconf("mail_driver = maildir\n"),
                      "_rapport": "preflight\n"}
        self.args = argparse.Namespace(backup_dir=None, test_account=None, test_password_file=None, observe=0)
        self.n = 0

    def tearDown(self):
        if not REAL_DOVECOT:
            self._clean_root()
            shutil.rmtree(self.d, ignore_errors=True)

    @staticmethod
    def _close_transcript():
        t = common._transcript
        if t is not None:
            try:
                t.close()
            except (OSError, ValueError):
                pass

    def _clean_root(self):
        for t in TREES:
            shutil.rmtree(t, ignore_errors=True)
        for rel in list(OLD_FILES) + list(OLD_LINKS) + list(NEW_ONLY):
            for p in ("/" + rel,):
                if os.path.lexists(p) and not os.path.isdir(p):
                    os.unlink(p)
        for d in ("/usr/sbin", "/usr/bin", "/usr/share/man/man1", "/usr/lib/systemd/system"):
            if os.path.isdir(d):
                for n in os.listdir(d):
                    if n.startswith(".da8new."):
                        os.unlink(os.path.join(d, n))

    # -- nagebootste gezondheidscontrole ---------------------------------
    def _check(self, expected_version, ports, sockets, service, logwatch, test_account=None, test_password=None,
               observe=30, title="Gezondheidscontrole", tick=None):
        self.checks.append((title, expected_version, _disk_version()))
        rep = Report(title)
        for frag, fn in self.behave.items():
            if frag in title:
                r = fn(tick)
                if r is not None:
                    rep.add("nagebootst", "Nagebootste controle", r, "test")
        rep.add("service", "Dovecot-service actief", PASS if service.active() else FAIL)
        rep.add("versie", "Versie", PASS if _disk_version() == expected_version else FAIL,
                "verwacht %s, op schijf %s" % (expected_version, _disk_version()))
        return rep

    # -- hulpfuncties ---------------------------------------------------------
    def apply(self, guard=None):
        self.n += 1
        art = self.art
        replace = [r for r in art.files if os.path.lexists("/" + r)]
        add = [r for r in art.files if not os.path.lexists("/" + r)]
        backup_set = sorted(set(replace) | dinst.live_tree_files())
        g = guard or common.NoGuard()
        try:
            return dinst._apply(self.args, Sanitizer(), art, self.facts, replace, add, backup_set, [], [],
                                "t%d" % self.n, g, None)
        except (KeyboardInterrupt, SystemExit, MemoryError) as e:
            # Zonder dit zou een ontsnapte KeyboardInterrupt de hele testrun
            # afbreken in plaats van één test te laten falen.
            raise AssertionError("%s ontsnapt aan de installatie: er is dan niet teruggezet" % type(e).__name__)

    def state(self):
        return common.load_state()

    def assert_original(self, running=True):
        d = fl.diff_manifest(self.orig, fl.manifest(self.paths))
        self.assertEqual(d, [], "bestanden niet gelijk aan de uitgangssituatie")
        self.assert_no_temps()
        if running is not None:
            self.assertEqual(self.svc.running, running)

    def assert_no_temps(self):
        stray = fl.find_stray_temps(["usr/sbin", "usr/bin", "usr/lib64/dovecot", "usr/lib64/dovecot/sieve",
                                     "usr/libexec/dovecot", "usr/share/man/man1", "usr/lib/systemd/system",
                                     "usr/lib64/dovecot/auth"])
        self.assertEqual(stray, [])

    def assert_installed(self):
        live = fl.manifest(self.art.files)
        self.assertEqual([r for r in self.art.files if not dinst._matches(live.get(r), self.art, r)], [])
        self.assertEqual(self.state()["status"], "geïnstalleerd")
        self.assertTrue(self.svc.running)
        self.assert_no_temps()

    def assert_rolled_back(self, rc):
        self.assertEqual(rc, common.EXIT_ROLLED_BACK, self.out.getvalue()[-3000:])
        self.assertEqual(self.state()["status"], "teruggezet")
        self.assert_original()
        self.assertIn("automatisch teruggezet", self.out.getvalue())
        # De laatste controle is gedaan met de oude build op schijf.
        self.assertEqual(self.checks[-1][2], OLD_VERSION)


class SwitchTests(EngineCase):
    def test_success_and_order(self):
        events = []
        real_place, real_remove = fl.place, fl.remove_programs

        def place(temps):
            rels = [t[2] for t in temps]
            progs_on_disk = [r for r in self.art.files if fl.is_program(r) and os.path.lexists("/" + r)]
            events.append(("place", rels, progs_on_disk, self.svc.running))
            return real_place(temps)

        def remove(rels, root="/", failed=None):
            events.append(("remove", list(rels), None, self.svc.running))
            return real_remove(rels, root, failed)
        with mock.patch.object(fl, "place", place), mock.patch.object(fl, "remove_programs", remove):
            rc = self.apply()
        self.assertEqual(rc, common.EXIT_OK, self.out.getvalue()[-3000:])
        self.assert_installed()
        kinds = [e[0] for e in events]
        self.assertEqual(kinds, ["remove", "place", "place", "place"])
        # Dovecot staat stil tijdens al het vervangen.
        self.assertTrue(all(e[3] is False for e in events))
        # Stap 1 haalt alle programma's weg, het masterprogramma inbegrepen.
        self.assertIn("usr/sbin/dovecot", events[0][1])
        self.assertIn("usr/libexec/dovecot/imap", events[0][1])
        # Bibliotheken en modules worden vervangen terwijl er geen enkel programma staat.
        self.assertTrue(all(not fl.is_program(r) for r in events[1][1]))
        self.assertEqual(events[1][2], [])
        # Daarna de programma's zonder het masterprogramma, dat als allerlaatste komt.
        self.assertTrue(all(fl.is_program(r) and r != "usr/sbin/dovecot" for r in events[2][1]))
        self.assertNotIn("usr/sbin/dovecot", events[2][2])
        self.assertEqual(events[3][1], ["usr/sbin/dovecot"])
        self.assertEqual(self.svc.calls, ["stop", "reload", "start"])
        # Nulmeting met de oude build, eindcontrole met de nieuwe.
        self.assertEqual([c[2] for c in self.checks], [OLD_VERSION, NEW_VERSION])
        st = self.state()
        bdir = st["back-up"]
        self.assertIn("GEÏNSTALLEERD", _read(os.path.join(bdir, "installatie.log")).decode())
        self.assertTrue(os.path.exists(os.path.join(self.sd, "installed-manifest.json")))
        self.assertTrue(os.path.exists(os.path.join(self.sd, "deploy", "preflight-da8.sh")))

    def test_exception_in_health_check_after_switch_rolls_back(self):
        """De bevinding uit de review: health.check stond buiten het
        exception-blok. Een onverwachte exception na de omschakeling moet
        terugzetten in plaats van de nieuwe bestanden ongecontroleerd te
        laten staan."""
        def boom(tick):
            raise RuntimeError("onverwachte fout in de gezondheidscontrole")
        self.behave["na installatie"] = boom
        self.assert_rolled_back(self.apply())
        self.assertIn("Onverwachte fout tijdens de omschakeling: RuntimeError", self.out.getvalue())

    def test_keyboardinterrupt_and_systemexit_after_switch_roll_back(self):
        for exc in (KeyboardInterrupt, SystemExit, MemoryError):
            def boom(tick, exc=exc):
                raise exc()
            self.behave = {"na installatie": boom}
            self.assert_rolled_back(self.apply())

    def test_failed_health_check_rolls_back(self):
        self.behave["na installatie"] = lambda tick: FAIL
        self.assert_rolled_back(self.apply())

    def test_stop_fails_nothing_replaced(self):
        self.svc.fail_stop = 1
        rc = self.apply()
        self.assert_rolled_back(rc)
        self.assertIn("er is nog niets vervangen", self.out.getvalue())

    def test_start_fails_rolls_back(self):
        self.svc.fail_start = 1
        self.assert_rolled_back(self.apply())
        self.assertIn("Dovecot start niet", self.out.getvalue())

    def test_error_at_every_replacement_step_rolls_back(self):
        """Een fout bij elke afzonderlijke unlink() en rename() van de
        omschakeling: altijd terugzetten, nooit een halve toestand."""
        real_unlink, real_rename = os.unlink, os.rename
        # Aantal aanroepen tijdens de omschakeling bepalen met een droge telling.
        counted = {"unlink": 0, "rename": 0}

        def count_unlink(p, *a, **k):
            if not self.svc.running and "/staging-" not in p:
                counted["unlink"] += 1
            return real_unlink(p, *a, **k)

        def count_rename(a, b, *x, **k):
            if not self.svc.running and ".da8new." in a:
                counted["rename"] += 1
            return real_rename(a, b, *x, **k)
        with mock.patch.object(os, "unlink", count_unlink), mock.patch.object(os, "rename", count_rename):
            self.assertEqual(self.apply(), common.EXIT_OK)
        self.assertGreater(counted["unlink"], 3)
        self.assertGreater(counted["rename"], 8)
        for kind in ("unlink", "rename"):
            for k in range(1, counted[kind] + 1):
                # terug naar de uitgangssituatie voor de volgende ronde
                ok, rb = dinst.rollback_core(self.state(), self.svc, "test")
                self.assertTrue(ok, rb.render())
                self.assert_original()
                seen = {"n": 0, "armed": True}

                def fail_unlink(p, *a, **kw):
                    if seen["armed"] and kind == "unlink" and not self.svc.running and "/staging-" not in p:
                        seen["n"] += 1
                        if seen["n"] == k:
                            seen["armed"] = False
                            raise OSError(5, "nagebootste I/O-fout bij unlink %d" % k)
                    return real_unlink(p, *a, **kw)

                def fail_rename(a, b, *x, **kw):
                    if seen["armed"] and kind == "rename" and not self.svc.running and ".da8new." in a:
                        seen["n"] += 1
                        if seen["n"] == k:
                            seen["armed"] = False
                            raise OSError(5, "nagebootste I/O-fout bij rename %d" % k)
                    return real_rename(a, b, *x, **kw)
                with mock.patch.object(os, "unlink", fail_unlink), mock.patch.object(os, "rename", fail_rename):
                    rc = self.apply()
                self.assertFalse(seen["armed"], "%s %d niet bereikt" % (kind, k))
                self.assert_rolled_back(rc)

    def test_program_that_can_never_be_removed_still_rolls_back(self):
        """Een programma dat blijvend niet weg kan (chattr +i): de
        installatie mislukt bij het weghalen. Het terugzetten mag daar niet
        ook op stuklopen: het bestand is nog het oude en blijft staan; alles
        wat wel is weggehaald, komt terug."""
        real_unlink = os.unlink
        hits = []

        def unlink(p, *a, **k):
            if p == "/usr/bin/doveconf":
                hits.append(p)
                raise PermissionError(1, "Operation not permitted", p)
            return real_unlink(p, *a, **k)
        with mock.patch.object(os, "unlink", unlink):
            rc = self.apply()
            self.assertGreaterEqual(len(hits), 2)       # bij het vervangen en bij het terugzetten
        self.assert_rolled_back(rc)
        out = self.out.getvalue()
        self.assertIn("Fout tijdens het vervangen van bestanden", out)
        self.assertIn("Programma's die niet weggehaald konden worden", out)

    def test_stuck_program_that_differs_from_backup_is_a_failed_rollback(self):
        """Kan een programma niet weg en is het niet gelijk aan de back-up,
        dan is het terugzetten mislukt: er komt geen masterprogramma terug en
        er wordt niets gestart."""
        self.assertEqual(self.apply(), common.EXIT_OK)
        self.svc.calls[:] = []
        real_unlink = os.unlink

        def unlink(p, *a, **k):
            if p == "/usr/libexec/dovecot/imap":
                raise PermissionError(1, "Operation not permitted", p)
            return real_unlink(p, *a, **k)
        real_restore = fl.restore_backup

        def restore(arch, rels, root="/"):
            if "usr/libexec/dovecot/imap" in rels:
                raise Abort("Terugzetten uit de back-up mislukt: tar: Cannot open: Operation not permitted")
            return real_restore(arch, rels, root)
        with mock.patch.object(os, "unlink", unlink), mock.patch.object(fl, "restore_backup", restore):
            ok, rep = dinst.rollback_core(self.state(), self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertFalse(os.path.lexists("/usr/sbin/dovecot"))
        self.assertNotIn("start", self.svc.calls)
        # Oorzaak weg: een nieuwe rollback herstelt alles.
        ok, rep = dinst.rollback_core(self.state(), self.svc, "test")
        self.assertTrue(ok, rep.render())
        self.assert_original()

    def test_ldconfig_and_daemon_reload_errors_roll_back(self):
        real_run = dinst.run

        def bad_ldconfig(cmd, *a, **k):
            if cmd[0] == "ldconfig" and not self.svc.running and "omschakelen" == self.state()["status"]:
                return 1, "", "nagebootste ldconfig-fout"
            return real_run(cmd, *a, **k)
        with mock.patch.object(dinst, "run", bad_ldconfig):
            rc = self.apply()
        self.assert_rolled_back(rc)
        self.assertIn("ldconfig mislukt", self.out.getvalue())
        self.svc.fail_reload = True
        rc = self.apply()
        # daemon-reload faalt ook tijdens het terugzetten: dat is dan geen schone rollback.
        self.assertEqual(rc, common.EXIT_CRITICAL)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertIn("daemon-reload", self.out.getvalue())
        self.svc.fail_reload = False
        ok, rb = dinst.rollback_core(self.state(), self.svc, "opnieuw")
        self.assertTrue(ok, rb.render())
        self.assert_original()

    def test_restorecon_error_rolls_back(self):
        real_run = dinst.run

        def bad_restorecon(cmd, *a, **k):
            if cmd[0] == "restorecon":
                return 1, "", "nagebootste restorecon-fout"
            return real_run(cmd, *a, **k)
        with mock.patch.object(inv, "selinux_mode", lambda: "Enforcing"), mock.patch.object(dinst, "run", bad_restorecon), \
                mock.patch.object(dinst, "which", lambda n: "/usr/bin/" + n):
            rc = self.apply()
        self.assert_rolled_back(rc)
        self.assertIn("restorecon mislukt", self.out.getvalue())

    def _selinux_run(self, events, matchpathcon_rc=0):
        real_run = dinst.run

        def fake(cmd, *a, **k):
            if cmd[0] == "restorecon":
                return 0, "", ""
            if cmd[0] == "matchpathcon":
                return matchpathcon_rc, "system_u:object_r:dovecot_exec_t:s0\n", "nagebootste fout"
            if cmd[0] == "chcon":
                events.append((cmd[-2], cmd[-1], os.path.lexists("/usr/sbin/dovecot")))
                return 0, "", ""
            return real_run(cmd, *a, **k)
        return fake

    def test_master_is_labelled_before_it_is_placed(self):
        """Met SELinux krijgt het masterprogramma zijn label terwijl het nog
        onder zijn tijdelijke naam staat: zodra /usr/sbin/dovecot bestaat,
        klopt alles."""
        events = []
        with mock.patch.object(inv, "selinux_mode", lambda: "Enforcing"), \
                mock.patch.object(dinst, "run", self._selinux_run(events)), \
                mock.patch.object(dinst, "which", lambda n: "/usr/bin/" + n):
            rc = self.apply()
        self.assertEqual(rc, common.EXIT_OK, self.out.getvalue()[-2000:])
        self.assertEqual(len(events), 1)
        ctx, path, master_present = events[0]
        self.assertEqual(ctx, "system_u:object_r:dovecot_exec_t:s0")
        self.assertEqual(os.path.dirname(path), "/usr/sbin")
        self.assertTrue(os.path.basename(path).startswith(".da8new.") and path.endswith(".dovecot"), path)
        self.assertFalse(master_present, "het masterprogramma stond er al toen het label werd gezet")

    def test_unknown_selinux_label_rolls_back(self):
        events = []
        with mock.patch.object(inv, "selinux_mode", lambda: "Enforcing"), \
                mock.patch.object(dinst, "run", self._selinux_run(events, matchpathcon_rc=1)), \
                mock.patch.object(dinst, "which", lambda n: "/usr/bin/" + n):
            rc = self.apply()
        self.assert_rolled_back(rc)
        self.assertEqual(events, [])
        self.assertIn("SELinux-label voor /usr/sbin/dovecot niet te bepalen", self.out.getvalue())

    def test_state_write_error_after_switch_rolls_back(self):
        real_save = common.save_state

        def save(state):
            if state.get("status") == "geïnstalleerd":
                raise OSError(28, "nagebootst: geen ruimte")
            return real_save(state)
        with mock.patch.object(dinst, "save_state", save):
            rc = self.apply()
        self.assert_rolled_back(rc)

    def test_everything_is_durable_before_the_final_state(self):
        """Labels van restorecon en dergelijke krijgen geen eigen fsync. Alles
        wordt daarom vastgelegd vóór de status 'geïnstalleerd' wordt; de
        statusmap kan op een ander bestandssysteem staan dan /usr."""
        seen = []
        real = fl.settle

        def settle(rels, root="/"):
            seen.append((self.state()["status"], self.svc.running, sorted(rels) == sorted(self.art.files)))
            return real(rels, root)
        with mock.patch.object(fl, "settle", settle):
            rc = self.apply()
        self.assertEqual(rc, common.EXIT_OK, self.out.getvalue()[-3000:])
        self.assertEqual(seen, [("omschakelen", True, True)])
        self.assert_installed()

    def test_error_while_making_the_result_durable_rolls_back(self):
        calls = []
        real = fl.settle

        def settle(rels, root="/"):
            calls.append(self.state()["status"])
            if len(calls) == 1:
                raise OSError(5, "nagebootst: I/O-fout bij fsync")
            return real(rels, root)
        with mock.patch.object(fl, "settle", settle):
            rc = self.apply()
        self.assert_rolled_back(rc)
        # Ook het terugzetten legt zijn resultaat vast voordat het 'teruggezet' meldt.
        self.assertEqual(calls, ["omschakelen", "terugzetten"])

    def test_foreign_module_appearing_during_switch_rolls_back(self):
        """Een module die niet uit het artifact komt en tijdens de
        omschakeling verschijnt, mag nooit bij de nieuwe build blijven staan."""
        real_place = fl.place
        state = {"done": False}

        def place(temps):
            n = real_place(temps)
            if not state["done"]:
                state["done"] = True
                with open("/usr/lib64/dovecot/lib99_vreemd_plugin.so", "wb") as f:
                    f.write(b"\x7fELF vreemd")
            return n
        with mock.patch.object(fl, "place", place):
            rc = self.apply()
        self.assertEqual(rc, common.EXIT_ROLLED_BACK, self.out.getvalue()[-2000:])
        self.assertIn("niet uit het artifact", self.out.getvalue())
        os.unlink("/usr/lib64/dovecot/lib99_vreemd_plugin.so")
        self.assert_original()

    def test_third_party_start_between_stop_and_removal(self):
        """De servicebewaking start Dovecot opnieuw tussen onze stop en het
        weghalen van de programma's: opnieuw stoppen en dan pas vervangen."""
        real_remove = fl.remove_programs

        def remove(rels, root="/", failed=None):
            n = real_remove(rels, root, failed)
            self.procs = [(4242, "/usr/sbin/dovecot", True)]
            return n
        real_stop = self.svc.stop

        def stop(timeout=90, allow_commands=False):
            r = real_stop(timeout, allow_commands)
            if self.svc.calls.count("stop") >= 2:
                self.procs = []
            return r
        self.svc.stop = stop
        with mock.patch.object(fl, "remove_programs", remove):
            rc = self.apply()
        self.assertEqual(rc, common.EXIT_OK, self.out.getvalue()[-2000:])
        self.assertEqual(self.svc.calls.count("stop"), 2)
        self.assert_installed()

    def test_processes_that_do_not_stop_roll_back(self):
        real_remove = fl.remove_programs

        armed = []

        def remove(rels, root="/", failed=None):
            n = real_remove(rels, root, failed)
            if not armed:      # alleen bij het vervangen, niet bij het terugzetten
                armed.append(1)
                self.procs = [(4242, "/usr/libexec/dovecot/imap", True)]
                self.svc.fail_stop = 1
            return n
        real_stop = self.svc.stop

        def stop(timeout=90, allow_commands=False):
            r = real_stop(timeout, allow_commands)
            if r[0]:
                self.procs = []    # bij het terugzetten stopt het proces alsnog
            return r
        self.svc.stop = stop
        with mock.patch.object(fl, "remove_programs", remove):
            rc = self.apply()
        self.assert_rolled_back(rc)
        self.assertIn("er draaien nog Dovecot-processen", self.out.getvalue())

    def test_processes_that_never_stop_leave_nothing_startable(self):
        """Stopt een Dovecot-proces ook bij het terugzetten niet, dan wordt er
        niets teruggezet onder een draaiend proces: exitcode 4, geen
        masterprogramma op schijf en een duidelijke aanwijzing."""
        real_remove = fl.remove_programs

        def remove(rels, root="/", failed=None):
            n = real_remove(rels, root, failed)
            self.procs = [(4242, "/usr/libexec/dovecot/imap", True)]
            self.svc.fail_stop = 99
            return n
        with mock.patch.object(fl, "remove_programs", remove):
            rc = self.apply()
        out = self.out.getvalue()
        self.assertEqual(rc, common.EXIT_CRITICAL, out[-2000:])
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertFalse(os.path.lexists("/usr/sbin/dovecot"))
        self.assertNotIn("start", self.svc.calls)
        self.assertIn("KRITIEK", out)
        self.assertIn("start daarna de rollback opnieuw", out)
        # Daarna, als het proces weg is, herstelt het rollback-script alles.
        self.procs = []
        self.svc.fail_stop = 0
        ok, rep = dinst.rollback_core(self.state(), self.svc, "handmatig")
        self.assertTrue(ok, rep.render())
        self.assert_original()


class SignalTests(EngineCase):
    def _signal_in_check(self, signum):
        def fn(tick):
            self.jobctl = signal.getsignal(signal.SIGTSTP)
            os.kill(os.getpid(), signum)
            time.sleep(0.05)
            tick()
        return fn

    def test_stop_signals_during_switch_roll_back(self):
        for s in (signal.SIGTERM, signal.SIGINT, signal.SIGQUIT):
            self.behave = {"na installatie": self._signal_in_check(s)}
            with common.SignalGuard() as g:
                rc = self.apply(g)
            self.assert_rolled_back(rc)
            self.assertIn(signal.Signals(s).name, self.out.getvalue())
            # Ctrl-Z werd tijdens de omschakeling genegeerd.
            self.assertEqual(self.jobctl, signal.SIG_IGN)

    def test_lost_terminal_does_not_abort_switch(self):
        """SIGHUP (verbroken SSH-verbinding) tijdens de omschakeling: de
        installatie loopt door en eindigt gecontroleerd."""
        self.behave = {"na installatie": self._signal_in_check(signal.SIGHUP)}
        with common.SignalGuard() as g:
            rc = self.apply(g)
            self.assertEqual(g.seen, ["SIGHUP"])
        self.assertEqual(rc, common.EXIT_OK, self.out.getvalue()[-2000:])
        self.assert_installed()
        self.assertIn("SIGHUP", self.out.getvalue())

    def test_dead_terminal_output_does_not_abort_switch(self):
        """Na een verbroken verbinding geeft elke schrijfopdracht naar de
        terminal EIO. Dat mag de omschakeling niet afbreken en het logboek
        moet de afloop bevatten."""
        class Dead(object):
            encoding = "utf-8"

            def write(self, s):
                raise OSError(5, "Input/output error")

            def flush(self):
                raise OSError(5, "Input/output error")
        with mock.patch.object(common, "_out", Dead()):
            rc = self.apply()
        self.assertEqual(rc, common.EXIT_OK)
        self.assert_installed()
        log = _read(os.path.join(self.state()["back-up"], "installatie.log")).decode()
        self.assertIn("GEÏNSTALLEERD", log)
        self.assertIn("9. Omschakelen", log)

    def test_signal_before_switch_cleans_up(self):
        real_prepare = fl.prepare
        for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            def prepare(*a, **k):
                r = real_prepare(*a, **k)
                os.kill(os.getpid(), s)
                time.sleep(0.2)
                return r
            with mock.patch.object(fl, "prepare", prepare), common.SignalGuard() as g:
                with self.assertRaises(Abort) as cm:
                    self.apply(g)
            self.assertEqual(cm.exception.code, common.EXIT_BLOCKED)
            self.assertIn("er is niets vervangen", str(cm.exception))
            self.assertEqual(self.state()["status"], "afgebroken")
            self.assert_original(running=True)
            self.assertNotIn("stop", self.svc.calls)

    def test_signals_during_rollback_are_held(self):
        """Tijdens het terugzetten wordt geen signaal gehonoreerd."""
        self.behave = {"na installatie": lambda tick: FAIL,
                       "na rollback": lambda tick: (os.kill(os.getpid(), signal.SIGTERM),
                                                    os.kill(os.getpid(), signal.SIGINT), time.sleep(0.05), None)[-1]}
        with common.SignalGuard() as g:
            rc = self.apply(g)
            self.assertEqual(g.seen, ["SIGTERM", "SIGINT"])
        self.assert_rolled_back(rc)

    def test_guard_modes(self):
        with common.SignalGuard() as g:
            with self.assertRaises(common.Interrupted):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(0.2)
            g.defer()
            os.kill(os.getpid(), signal.SIGHUP)
            os.kill(os.getpid(), signal.SIGUSR1)
            time.sleep(0.05)
            g.checkpoint()                      # SIGHUP en SIGUSR1 breken niets af
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0.05)
            with self.assertRaises(common.Interrupted):
                g.checkpoint()
            g.hold()
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.05)
            g.checkpoint()                      # tijdens het terugzetten nooit afbreken
            self.assertEqual(g.seen, ["SIGTERM", "SIGHUP", "SIGUSR1", "SIGINT", "SIGTERM"])
        self.assertNotEqual(signal.getsignal(signal.SIGTSTP), signal.SIG_IGN)

    def test_nohup_is_respected(self):
        old = signal.signal(signal.SIGHUP, signal.SIG_IGN)
        try:
            with common.SignalGuard():
                os.kill(os.getpid(), signal.SIGHUP)   # blijft genegeerd, ook vóór de omschakeling
                time.sleep(0.05)
            self.assertEqual(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGHUP, old)


class BeforeSwitchTests(EngineCase):
    """Alles wat vóór de onderbreking misgaat: opruimen, niets vervangen,
    Dovecot niet gestopt, exitcode 2."""

    def blocked(self, text, patch=None):
        with self.assertRaises(Abort) as cm:
            if patch:
                with patch:
                    self.apply()
            else:
                self.apply()
        self.assertEqual(cm.exception.code, common.EXIT_BLOCKED)
        self.assertRegex(str(cm.exception), text)
        self.assertIn("er is niets vervangen", str(cm.exception))
        self.assertEqual(self.state()["status"], "afgebroken")
        self.assertNotIn("stop", self.svc.calls)
        self.assert_no_temps()
        self.assertFalse(os.path.exists("/usr/lib64/dovecot/auth"), "nieuwe map opgeruimd")

    def _after_prepare(self, fn):
        real_prepare = fl.prepare

        def prepare(*a, **k):
            r = real_prepare(*a, **k)
            fn()
            return r
        return mock.patch.object(fl, "prepare", prepare)

    def test_unhealthy_baseline(self):
        self.behave["Nulmeting"] = lambda tick: FAIL
        self.blocked("niet gezond")
        self.assert_original()

    def test_file_changed_since_backup(self):
        def change():
            with open("/usr/lib64/dovecot/lib10_quota_plugin.so", "ab") as f:
                f.write(b" gewijzigd door iets anders")
        self.blocked("gewijzigd sinds de back-up", self._after_prepare(change))

    def test_new_file_since_backup(self):
        def add():
            with open("/usr/share/doc/dovecot/NIEUW", "w") as f:
                f.write("x")
        self.blocked("gewijzigd sinds de back-up", self._after_prepare(add))

    def test_foreign_module_before_switch(self):
        with open("/usr/lib64/dovecot/lib99_vreemd_plugin.so", "wb") as f:
            f.write(b"\x7fELF vreemd")
        self.blocked("niet in het artifact")

    def test_config_changed_since_preflight(self):
        self.facts["doveconf_norm"] = inv.normalized_doveconf("mail_driver = mdbox\n")
        self.blocked("configuratie is gewijzigd")
        self.assert_original()

    def test_custombuild_started(self):
        self.blocked("CustomBuild is bezig",
                     mock.patch.object(inv, "custombuild_activity", lambda *a, **k: ["pid 1: da build dovecot"]))
        self.assert_original()

    def test_command_outside_service(self):
        self.procs = [(777, "/usr/bin/doveadm", False)]
        with mock.patch.object(time, "sleep", lambda s: None), \
                mock.patch.object(time, "time", iter(range(0, 100000, 7)).__next__):
            self.blocked("buiten de service")
        self.assert_original()

    def test_stale_process(self):
        self.procs = [(778, "/usr/libexec/dovecot/imap", True)]
        with mock.patch.object(inv, "standalone_processes", lambda procs=None: []), \
                mock.patch.object(time, "sleep", lambda s: None), \
                mock.patch.object(time, "time", iter(range(0, 100000, 7)).__next__):
            self.blocked("niet meer op schijf")

    def test_tampered_temp_file(self):
        def tamper():
            p = fl.tmp_name("/usr/lib64/dovecot/libdovecot.so.0.0.0", "t1")
            with open(p, "ab") as f:
                f.write(b"x")
        self.blocked("wijken af van het artifact", self._after_prepare(tamper))
        self.assert_original()

    def test_backup_damaged_before_switch(self):
        def damage():
            b = self.state()["back-up"]
            with open(os.path.join(b, "files.tar.gz"), "r+b") as f:
                f.seek(40)
                f.write(b"\\x00\\x00\\x00\\x00")
        self.blocked("beschadigd", self._after_prepare(damage))
        self.assert_original()

    def test_fsync_error_before_switch(self):
        real = dinst.fsync_tree

        def bad(path):
            if "backup-" in path:
                raise OSError(5, "nagebootste I/O-fout")
            return real(path)
        with mock.patch.object(dinst, "fsync_tree", bad):
            self.blocked("niet duurzaam")
        self.assert_original()

    def test_fsync_error_while_saving_scripts(self):
        def bad(path):
            raise OSError(5, "nagebootste I/O-fout")
        with mock.patch.object(dinst, "fsync_tree", bad):
            self.blocked("er is niets vervangen en Dovecot is niet gestopt")
        self.assert_original()

    def test_unexpected_exception_before_switch(self):
        def boom():
            raise RuntimeError("onverwacht")
        self.blocked("Onverwachte fout vóór de omschakeling", self._after_prepare(boom))
        self.assert_original()

    def test_unreadable_password_file(self):
        self.args.test_password_file = os.path.join(self.d, "bestaat-niet")
        with self.assertRaises(Abort) as cm:
            dinst._password(self.args)
        self.assertEqual(cm.exception.code, common.EXIT_USAGE)


class RollbackTests(EngineCase):
    def installed(self):
        self.assertEqual(self.apply(), common.EXIT_OK, self.out.getvalue()[-2000:])
        self.svc.calls[:] = []
        return self.state()

    def test_manual_rollback_and_idempotence(self):
        st = self.installed()
        ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertTrue(ok, rep.render())
        self.assertEqual(self.state()["status"], "teruggezet")
        self.assert_original()
        self.assertFalse(os.path.exists("/usr/lib64/dovecot/auth"), "toegevoegde module en map verwijderd")
        self.assertEqual(self.svc.calls, ["stop", "reload", "start"])
        self.assertRegex(rep.render(), r"onderbreking van de mailtoegang: [0-9.]+ s")
        # Tweede keer: niets terug te zetten, Dovecot wordt niet gestopt.
        self.svc.calls[:] = []
        ok, rep = dinst.rollback_core(self.state(), self.svc, "test")
        self.assertTrue(ok, rep.render())
        self.assertEqual(self.svc.calls, [])
        self.assertNotIn("onderbreking van de mailtoegang", rep.render())
        self.assert_original()

    def test_rollback_order(self):
        st = self.installed()
        events = []
        real_restore, real_remove = fl.restore_backup, fl.remove_programs

        def restore(arch, rels, root="/"):
            progs_on_disk = sorted(r for r in OLD_FILES if fl.is_program(r) and os.path.lexists("/" + r))
            events.append((sorted(rels), progs_on_disk, self.svc.running))
            return real_restore(arch, rels, root)

        def remove(rels, root="/", failed=None):
            events.append(("remove", sorted(rels), self.svc.running))
            return real_remove(rels, root, failed)
        with mock.patch.object(fl, "restore_backup", restore), mock.patch.object(fl, "remove_programs", remove):
            ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertTrue(ok, rep.render())
        self.assertEqual(events[0][0], "remove")
        self.assertIn("usr/libexec/dovecot/nieuw-programma", events[0][1])
        rest, progs, master = events[1], events[2], events[3]
        self.assertTrue(all(not fl.is_program(r) for r in rest[0]))
        self.assertEqual(rest[1], [], "geen programma op schijf terwijl bibliotheken worden teruggezet")
        self.assertTrue(all(fl.is_program(r) and r != "usr/sbin/dovecot" for r in progs[0]))
        self.assertEqual(master[0], ["usr/sbin/dovecot"])
        self.assertNotIn("usr/sbin/dovecot", master[1])
        self.assertTrue(all(e[2] is False for e in events))

    def test_damaged_backup_touches_nothing(self):
        st = self.installed()
        with open(os.path.join(st["back-up"], "files.tar.gz"), "ab") as f:
            f.write(b"x")
        ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertEqual(self.svc.calls, [], "Dovecot is niet gestopt")
        self.assert_installed_files()
        self.assertIn("beschadigd", rep.render())

    def assert_installed_files(self):
        live = fl.manifest(self.art.files)
        self.assertEqual([r for r in self.art.files if not dinst._matches(live.get(r), self.art, r)], [])

    def test_missing_plan_or_manifest(self):
        st = self.installed()
        os.unlink(os.path.join(st["back-up"], "files.manifest.json"))
        ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.svc.calls, [])
        os.unlink(os.path.join(st["back-up"], "plan.json"))
        ok, rep = dinst.rollback_core(self.state(), self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")

    def test_restore_failure_leaves_nothing_startable(self):
        """Mislukt het terugzetten halverwege, dan ontbreekt het
        masterprogramma, wordt Dovecot niet gestart en is het resultaat nooit
        'teruggezet'. Een tweede poging herstelt alles."""
        st = self.installed()
        real_restore = fl.restore_backup
        calls = {"n": 0}

        def restore(arch, rels, root="/"):
            calls["n"] += 1
            if calls["n"] == 1:
                # de helft terugzetten en dan falen, zoals tar bij een I/O-fout
                real_restore(arch, sorted(rels)[:2], root)
                raise Abort("Terugzetten uit de back-up mislukt (tar, rc=2): nagebootst")
            return real_restore(arch, rels, root)
        with mock.patch.object(fl, "restore_backup", restore):
            ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertFalse(os.path.lexists("/usr/sbin/dovecot"), "masterprogramma ontbreekt bewust")
        self.assertFalse(any(os.path.lexists("/" + r) for r in OLD_FILES if fl.is_program(r)))
        self.assertNotIn("start", self.svc.calls)
        self.assertFalse(self.svc.running)
        ok, rep = dinst.rollback_core(self.state(), self.svc, "tweede poging")
        self.assertTrue(ok, rep.render())
        self.assert_original()

    def test_content_mismatch_after_restore_is_never_success(self):
        st = self.installed()
        real_restore = fl.restore_backup

        def restore(arch, rels, root="/"):
            real_restore(arch, rels, root)
            if "usr/lib64/dovecot/lib10_quota_plugin.so" in rels:
                with open("/usr/lib64/dovecot/lib10_quota_plugin.so", "ab") as f:
                    f.write(b"beschadigd")
        with mock.patch.object(fl, "restore_backup", restore):
            ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertFalse(os.path.lexists("/usr/sbin/dovecot"))
        self.assertNotIn("start", self.svc.calls)

    def test_metadata_mismatch_is_reported_as_failure(self):
        """Inhoud klopt maar rechten of eigenaar niet: Dovecot draait weer met
        de oude code, maar de rollback geldt niet als geslaagd."""
        st = self.installed()
        real_restore = fl.restore_backup

        def restore(arch, rels, root="/"):
            real_restore(arch, rels, root)
            if "usr/lib64/dovecot/lib10_quota_plugin.so" in rels:
                os.chown("/usr/lib64/dovecot/lib10_quota_plugin.so", 0, 0)
        with mock.patch.object(fl, "restore_backup", restore):
            ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertTrue(self.svc.running)
        self.assertEqual(_disk_version(), OLD_VERSION)
        self.assertIn("verschilt in", rep.render())

    def test_rollback_that_cannot_be_made_durable_is_not_a_success(self):
        st = self.installed()
        with mock.patch.object(fl, "settle", side_effect=OSError(5, "nagebootst: I/O-fout bij fsync")):
            ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertIn("duurzaam vastgelegd", rep.render())
        # De bestanden zelf zijn wel teruggezet en Dovecot draait met de oude build.
        self.assert_original()
        ok, rep = dinst.rollback_core(self.state(), self.svc, "test")
        self.assertTrue(ok, rep.render())
        self.assertEqual(self.state()["status"], "teruggezet")

    def test_settle_syncs_files_and_directories(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "usr/lib64/dovecot/auth"))
        for rel in ("usr/lib64/dovecot/a.so", "usr/lib64/dovecot/auth/b.so"):
            with open(os.path.join(d, rel), "wb") as f:
                f.write(b"x")
        os.symlink("a.so", os.path.join(d, "usr/lib64/dovecot/a.so.0"))
        seen = []
        with mock.patch.object(fl, "syncfs_of", side_effect=lambda paths: seen.append(("syncfs", len(paths))) or 0), \
                mock.patch.object(fl, "fsync_file", side_effect=lambda p: seen.append(("f", os.path.relpath(p, d)))), \
                mock.patch.object(fl, "fsync_dir", side_effect=lambda p: seen.append(("d", os.path.relpath(p, d)))):
            fl.settle(["usr/lib64/dovecot/a.so", "usr/lib64/dovecot/a.so.0", "usr/lib64/dovecot/auth/b.so",
                       "usr/lib64/dovecot/weg/c.so"], root=d)
        self.assertEqual(seen, [("syncfs", 2), ("f", "usr/lib64/dovecot/a.so"), ("f", "usr/lib64/dovecot/auth/b.so"),
                                ("d", "usr/lib64/dovecot"), ("d", "usr/lib64/dovecot/auth")])

    def test_exceptions_inside_rollback_never_escape(self):
        for exc in (RuntimeError("x"), KeyboardInterrupt(), SystemExit(1), OSError(5, "I/O")):
            st = self.installed()

            def boom(*a, **k):
                raise exc
            with mock.patch.object(fl, "cleanup_temps", boom):
                ok, rep = dinst.rollback_core(st, self.svc, "test")
            self.assertFalse(ok)
            self.assertEqual(self.state()["status"], "rollback-mislukt")
            self.assertFalse(os.path.lexists("/usr/sbin/dovecot"))
            ok, rep = dinst.rollback_core(self.state(), self.svc, "opnieuw")
            self.assertTrue(ok, rep.render())
            self.assert_original()

    def test_failed_start_or_health_after_rollback(self):
        st = self.installed()
        self.svc.fail_start = 1
        ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        ok, rep = dinst.rollback_core(self.state(), self.svc, "opnieuw")
        self.assertTrue(ok, rep.render())
        self.assertEqual(self.svc.calls.count("stop"), 1, "tweede keer niet opnieuw gestopt: bestanden waren al goed")
        self.installed()
        self.behave["na rollback"] = lambda tick: FAIL
        ok, rep = dinst.rollback_core(self.state(), self.svc, "test")
        self.assertFalse(ok)
        self.assertEqual(self.state()["status"], "rollback-mislukt")

    def test_install_failure_plus_rollback_failure_is_critical(self):
        self.behave["na installatie"] = lambda tick: FAIL
        self.behave["na rollback"] = lambda tick: FAIL
        rc = self.apply()
        self.assertEqual(rc, common.EXIT_CRITICAL)
        out = self.out.getvalue()
        self.assertIn("KRITIEK", out)
        self.assertIn("Handmatig ingrijpen", out)
        self.assertIn("CustomBuild", out)
        self.assertEqual(self.state()["status"], "rollback-mislukt")

    def test_abort_inside_automatic_rollback_is_not_exit_2(self):
        """Een beschadigde back-up tijdens de automatische rollback gaf
        vroeger exitcode 2 ('er is niets gewijzigd') terwijl de bestanden al
        vervangen waren."""
        self.behave["na installatie"] = lambda tick: FAIL
        real_check = self._check

        def check(*a, **k):
            if "na installatie" in k.get("title", ""):
                with open(os.path.join(self.state()["back-up"], "files.tar.gz"), "ab") as f:
                    f.write(b"x")
            return real_check(*a, **k)
        with mock.patch.object(health, "check", check):
            rc = self.apply()
        self.assertEqual(rc, common.EXIT_CRITICAL)
        self.assertEqual(self.state()["status"], "rollback-mislukt")
        self.assertIn("KRITIEK", self.out.getvalue())

    def test_interrupted_before_switch_then_rollback_script(self):
        """Hard afgebroken tijdens het voorbereiden (status 'voorbereiden'):
        de rollback ruimt alleen op en stopt Dovecot niet."""
        real_prepare = fl.prepare

        class Killed(BaseException):
            pass

        def prepare(*a, **k):
            real_prepare(*a, **k)
            raise Killed()
        real_abort = dinst._aborted_before_switch
        with mock.patch.object(fl, "prepare", prepare), \
                mock.patch.object(dinst, "_aborted_before_switch", lambda e, *a: e):
            with self.assertRaises(Killed):
                self.apply()
        self.assertTrue(callable(real_abort))
        self.assertEqual(self.state()["status"], "voorbereiden")
        self.assertTrue(fl.find_stray_temps(["usr/sbin", "usr/lib64/dovecot"]))
        ok, rep = dinst.rollback_core(self.state(), self.svc, "opruimen")
        self.assertTrue(ok, rep.render())
        self.assertNotIn("stop", self.svc.calls)
        self.assert_original()
        self.assertFalse(os.path.exists("/usr/lib64/dovecot/auth"))

    def test_killed_mid_switch_then_rollback_script(self):
        """Hard afgebroken midden in het vervangen (kill -9, stroomuitval):
        er staat geen startbaar Dovecot, de status is 'omschakelen' en de
        rollback herstelt alles."""
        real_place = fl.place

        class Killed(BaseException):
            pass

        def place(temps):
            real_place(temps[:len(temps) // 2])
            raise Killed()
        with mock.patch.object(fl, "place", place), \
                mock.patch.object(dinst, "rollback_core", lambda *a, **k: (_ for _ in ()).throw(Killed())):
            with self.assertRaises(Killed):
                self.apply()
        self.assertEqual(self.state()["status"], "omschakelen")
        self.assertFalse(os.path.lexists("/usr/sbin/dovecot"), "na een harde onderbreking is niets startbaar")
        self.svc.running = False
        ok, rep = dinst.rollback_core(self.state(), self.svc, "na onderbreking")
        self.assertTrue(ok, rep.render())
        self.assert_original()

    def test_added_code_is_always_removed(self):
        st = self.installed()
        with open("/usr/lib64/dovecot/auth/libauthdb_nieuw.so", "ab") as f:
            f.write(b"door iemand gewijzigd")
        ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertTrue(ok, rep.render())
        self.assertFalse(os.path.lexists("/usr/lib64/dovecot/auth/libauthdb_nieuw.so"))
        self.assert_original()

    def test_stale_service_process_forces_restart(self):
        st = self.installed()
        ok, rep = dinst.rollback_core(st, self.svc, "test")
        self.assertTrue(ok)
        self.svc.calls[:] = []
        self.procs = [(900, "/usr/libexec/dovecot/imap", True)]
        real_stop = self.svc.stop

        def stop(timeout=90, allow_commands=False):
            self.procs = []
            return real_stop(timeout, allow_commands)
        self.svc.stop = stop
        ok, rep = dinst.rollback_core(self.state(), self.svc, "test")
        self.assertTrue(ok, rep.render())
        self.assertEqual(self.svc.calls[0], "stop")


class OutputTests(unittest.TestCase):
    def test_say_never_raises(self):
        class Dead(object):
            encoding = "ascii"

            def write(self, s):
                raise OSError(5, "Input/output error")

            def flush(self):
                pass
        with mock.patch.object(common, "_out", Dead()):
            common.say("regel")
        buf = io.BytesIO()
        w = io.TextIOWrapper(buf, encoding="ascii")
        with mock.patch.object(common, "_out", w):
            common.say("geïnstalleerd é")
        w.flush()
        self.assertEqual(buf.getvalue(), b"ge?nstalleerd ?\n")

        class Closed(object):
            def write(self, s):
                raise ValueError("I/O operation on closed file")
        with mock.patch.object(common, "_out", Closed()):
            common.say("regel")

    def test_transcript_gets_history(self):
        d = tempfile.mkdtemp()
        try:
            with mock.patch.object(common, "_out", io.StringIO()), mock.patch.object(common, "_transcript", None), \
                    mock.patch.object(common, "_history", []):
                common.say("vóór het logboek")
                self.assertTrue(common.open_transcript(os.path.join(d, "log")))
                common.say("erna")
                common.sync_transcript()
                text = _read(os.path.join(d, "log")).decode()
                common._transcript.close()
            self.assertIn("vóór het logboek\nerna\n", text)
            self.assertEqual(os.stat(os.path.join(d, "log")).st_mode & 0o777, 0o600)
        finally:
            shutil.rmtree(d)

    def test_run_uses_own_session_and_kills_group(self):
        rc, out, err = common.run([sys.executable, "-c", "import os; print(os.getsid(0), os.getpid())"])
        sid, pid = out.split()
        self.assertEqual(sid, pid, "kind is leider van een eigen sessie")
        self.assertNotEqual(int(sid), os.getsid(0))
        t0 = time.time()
        rc, out, err = common.run(["sh", "-c", "sleep 60 & echo $!; wait"], timeout=1)
        self.assertEqual(rc, 124)
        self.assertLess(time.time() - t0, 20)
        child = int(out.split()[0])
        time.sleep(0.3)
        self.assertFalse(os.path.exists("/proc/%d" % child) and
                         "sleep" in _read("/proc/%d/cmdline" % child).decode(), "kleinkind is ook beëindigd")
        self.assertEqual(common.run(["bestaat-niet-da8"])[0], 127)
        rc, out, err = common.run([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'caf\\xe9 \\xc3\\xa9')"])
        self.assertEqual(out, "caf\ufffd é")

    def test_syncfs_is_only_a_speedup(self):
        """syncfs_of mag nooit een fout geven; de fsync per bestand blijft
        de controle (ook als syncfs niets doet)."""
        self.assertEqual(common.syncfs_of(["/bestaat-niet-%d" % os.getpid()]), 0)
        self.assertIn(common.syncfs_of(["/tmp", "/tmp"]), (0, 1))
        seen = []
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "root/usr/lib64/dovecot"))
        p = os.path.join(d, "root/usr/lib64/dovecot/lib.so")
        with open(p, "wb") as f:
            f.write(b"x" * 100)
        fl.create_backup(["usr/lib64/dovecot/lib.so"], d, root=os.path.join(d, "root"))
        arch = fl.verify_backup_archive(d)
        with mock.patch.object(fl, "syncfs_of", side_effect=lambda paths: seen.append("syncfs") or 0), \
                mock.patch.object(fl, "fsync_file", side_effect=lambda path: seen.append(path)):
            fl.restore_backup(arch, ["usr/lib64/dovecot/lib.so"], root=os.path.join(d, "root"))
        self.assertEqual(seen, ["syncfs", p])

    def test_fsync_dir_reports_errors(self):
        with self.assertRaises(OSError):
            common.fsync_dir("/bestaat/niet/da8")

    def test_no_test_hooks_in_production_code(self):
        """De testhaken zijn uit de productiecode verdwenen; fouten worden in
        de tests van buitenaf opgewekt."""
        base = os.path.dirname(os.path.abspath(common.__file__))
        for dp, dns, fns in os.walk(os.path.dirname(base)):
            for fn in fns:
                if fn.endswith((".py", ".sh", ".md")):
                    text = _read(os.path.join(dp, fn)).decode("utf-8")
                    for bad in ("DA8_TEST", "da8-security-ci-test", "test_hook", "shell=True", "os.system("):
                        self.assertNotIn(bad, text, "%s in %s" % (bad, fn))


class InventoryTests(unittest.TestCase):
    CONF = """# 2.4.1-4 (7d8c0e5759): /etc/dovecot/dovecot.conf
mail_plugins {
  quota = yes
  mail_compress = yes
  oud = no
}
protocol imap {
  mail_plugins {
    imap_quota = yes
  }
}
protocol lmtp {
  mail_plugins = quota sieve
}
sieve_plugins = sieve_imapsieve sieve_extprograms
login_plugins {
  loginplug = yes
}
userdb static {
  fields {
    mail_plugins/+fts = yes
  }
}
passdb passwd-file {
  passwd_file_path = /etc/virtual/%{user | domain}/passwd
}
"""

    def test_active_plugins_all_forms(self):
        entries, header = inv.parse_doveconf(self.CONF)
        pl = inv.active_plugins(entries)
        self.assertEqual(sorted(pl), ["fts", "imap_quota", "loginplug", "mail_compress", "quota", "sieve",
                                      "sieve_extprograms", "sieve_imapsieve"])
        self.assertIn("protocol imap", pl["imap_quota"][0])
        self.assertIn("userdb static", pl["fts"][0])

    def test_plugin_dir_and_dynamic_sources(self):
        entries, _ = inv.parse_doveconf("mail_plugin_dir = /opt/dovecot/modules\nlogin_plugin_dir = /usr/lib64/dovecot/login\n"
                                        "userdb sql {\n  query = SELECT home, 'quota' AS mail_plugins FROM u\n}\n")
        self.assertEqual(inv.plugin_dir_overrides(entries, "/usr/lib64/dovecot"),
                         [("globaal", "mail_plugin_dir", "/opt/dovecot/modules")])
        self.assertEqual(inv.dynamic_plugin_sources(entries), [("userdb sql", "query")])
        entries, _ = inv.parse_doveconf(self.CONF)
        self.assertEqual(inv.plugin_dir_overrides(entries, "/usr/lib64/dovecot"), [])
        self.assertEqual(inv.dynamic_plugin_sources(entries), [])

    def test_userdb_overrides_without_user_data(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "passwd")
            with open(p, "w") as f:
                f.write("jan:$6$geheimehash:1001:12::/home/a/imap/x/jan:/bin/false\n"
                        "piet:$6$anderehash:1001:12::/home/a/imap/x/piet:/bin/false:userdb_mail_plugins=quota,fts "
                        "userdb_quota_storage_size=5G\n"
                        "klaas:$6$h:1001:12::/home/a/imap/x/klaas:/bin/false:userdb_mail_plugins/+virtual=yes "
                        "userdb_mail_plugins/-quota=no userdb_sieve_plugin_dir=/home/klaas/sieve-plugins\n"
                        "# opmerking userdb_mail_plugins=uitgezet\n")
            names, counts, unreadable = inv.userdb_plugin_overrides([p, os.path.join(d, "ontbreekt")])
            self.assertEqual(names, {"mail_plugins": {"quota", "fts", "virtual"},
                                     "sieve_plugin_dir": {"/home/klaas/sieve-plugins"}})
            self.assertEqual(counts, {"mail_plugins": 2, "sieve_plugin_dir": 1})
            self.assertEqual(unreadable, 1)
            flat = repr((names, counts))
            for secret in ("jan", "piet", "geheimehash", "anderehash", "5G", "/home/a"):
                self.assertNotIn(secret, flat)
        finally:
            shutil.rmtree(d)

    def test_proc_path(self):
        self.assertEqual(inv._proc_path("/usr/sbin/dovecot"), ("/usr/sbin/dovecot", False))
        self.assertEqual(inv._proc_path("/usr/sbin/dovecot (deleted)"), ("/usr/sbin/dovecot", True))
        self.assertEqual(inv._proc_path("/usr/libexec/dovecot/.da8new.20261211-221500-a1b2c3.imap"),
                         ("/usr/libexec/dovecot/imap", True))
        self.assertTrue(inv._PROGRAM.match("/usr/bin/doveadm"))
        self.assertTrue(inv._PROGRAM.match("/usr/libexec/dovecot/imap-login"))
        self.assertFalse(inv._PROGRAM.match("/usr/bin/python3.6"))
        self.assertTrue(inv.is_command("/usr/bin/dsync"))
        self.assertFalse(inv.is_command("/usr/libexec/dovecot/imap"))

    def test_real_process_detection(self):
        """Een echt proces dat een bestand uit de Dovecot-bibliotheekmap heeft
        geladen wordt gevonden, en als 'verouderd' gemeld zodra dat bestand
        is vervangen."""
        if REAL_DOVECOT:
            self.skipTest("echte Dovecot aanwezig")
        libdir = "/usr/lib64/dovecot"
        made = not os.path.isdir(libdir)
        os.makedirs(libdir, exist_ok=True)
        lib = os.path.join(libdir, "libda8test.so")
        shutil.copy(sys.executable, lib)
        code = ("import mmap,sys,time; f=open(sys.argv[1],'rb'); m=mmap.mmap(f.fileno(),0,prot=mmap.PROT_READ); "
                "print('klaar'); sys.stdout.flush(); time.sleep(60)")
        p = subprocess.Popen([sys.executable, "-c", code, lib], stdout=subprocess.PIPE)
        try:
            p.stdout.readline()
            found = [x for x in inv.dovecot_processes() if x[0] == p.pid]
            self.assertEqual(len(found), 1)
            self.assertFalse(found[0][2])
            self.assertEqual([x[0] for x in inv.standalone_processes(found)], [p.pid])
            os.unlink(lib)
            found = [x for x in inv.dovecot_processes() if x[0] == p.pid]
            self.assertTrue(found and found[0][2], "vervangen bibliotheek maakt het proces verouderd")
        finally:
            p.kill()
            p.wait()
            p.stdout.close()
            if os.path.exists(lib):
                os.unlink(lib)
            if made:
                shutil.rmtree(libdir, ignore_errors=True)

    def test_foreign_code(self):
        d = tempfile.mkdtemp()
        try:
            for rel, data in (("usr/lib64/dovecot/auth/libauthdb_oud.so", b"\x7fELF oud"),
                              ("usr/lib64/dovecot/lib10_quota_plugin.so", b"\x7fELF quota"),
                              ("usr/libexec/dovecot/eigen-script.sh", b"#!/bin/sh\n"),
                              ("usr/lib64/dovecot/.da8new.x-1.lib10_quota_plugin.so", b"\x7fELF tijdelijk"),
                              ("usr/bin/doveadm", b"\x7fELF doveadm")):
                p = os.path.join(d, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(data)
            elf, other = inv.foreign_code(["usr/lib64/dovecot/lib10_quota_plugin.so"], root=d)
            self.assertEqual(elf, ["usr/bin/doveadm", "usr/lib64/dovecot/auth/libauthdb_oud.so"])
            self.assertEqual(other, ["usr/libexec/dovecot/eigen-script.sh"])
        finally:
            shutil.rmtree(d)

    def test_foreign_code_symlinks(self):
        """Een symlink naar een bestand van het artifact is geen vreemde code
        (zoals /usr/bin/dsync -> doveadm, achtergebleven van Dovecot 2.3).
        Een symlink naar iets anders telt als zijn doel."""
        d = tempfile.mkdtemp()
        try:
            for rel, data in (("usr/bin/doveadm", b"\x7fELF doveadm"),
                              ("usr/lib64/dovecot/libdovecot.so.0.0.0", b"\x7fELF lib"),
                              ("usr/lib64/dovecot/auth/libauthdb_oud.so", b"\x7fELF oud"),
                              ("buiten/programma", b"\x7fELF buiten")):
                p = os.path.join(d, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(data)
            for rel, target in (("usr/bin/dsync", "doveadm"),                         # naar het artifact
                                ("usr/lib64/dovecot/libdovecot.so.0", "libdovecot.so.0.0.0"),   # zit in het artifact
                                ("usr/lib64/dovecot/libketen.so", "libdovecot.so.0"),  # via een koppeling van het artifact
                                ("usr/lib64/dovecot/auth/libauthdb_link.so", "libauthdb_oud.so"),  # naar vreemde code
                                ("usr/libexec/dovecot/buiten", "../../../buiten/programma"),   # naar code elders
                                ("usr/libexec/dovecot/dood", "bestaat-niet")):         # wijst nergens heen
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                os.symlink(target, os.path.join(d, rel))
            known = ["usr/bin/doveadm", "usr/lib64/dovecot/libdovecot.so.0.0.0", "usr/lib64/dovecot/libdovecot.so.0"]
            elf, other = inv.foreign_code(known, root=d)
            self.assertEqual(elf, ["usr/lib64/dovecot/auth/libauthdb_link.so", "usr/lib64/dovecot/auth/libauthdb_oud.so",
                                   "usr/libexec/dovecot/buiten"])
            self.assertEqual(other, ["usr/bin/dsync", "usr/lib64/dovecot/libketen.so", "usr/libexec/dovecot/dood"])
            # Zonder doveadm in het artifact is dezelfde koppeling wel vreemde code.
            elf, other = inv.foreign_code(known[1:], root=d)
            self.assertIn("usr/bin/dsync", elf)
        finally:
            shutil.rmtree(d)


class DaHelperTests(unittest.TestCase):
    """Het DirectAdmin-hulpprogramma maildirlock telt alleen niet als vreemde
    code als het exact het gecontroleerde profiel heeft. Echte ELF-bestanden,
    hier gebouwd met gcc tegen nagemaakte Dovecot-bibliotheken."""

    FUNCS = sorted(inv.DA_HELPERS["usr/libexec/dovecot/maildirlock"]["dovecot"])

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.lib = os.path.join(cls.tmp, "lib")
        os.makedirs(cls.lib)
        for so, funcs in (("libdovecot.so.0", cls.FUNCS + ["mail_storage_create"]),
                          ("libdovecot-storage.so.0", ["maildir_dummy"]),
                          ("libextra.so.0", ["extra_func"])):
            src = os.path.join(cls.tmp, so + ".c")
            with open(src, "w") as f:
                f.write("".join("void %s(void) {}\n" % n for n in funcs))
            subprocess.check_call(["gcc", "-shared", "-fPIC", "-Wl,-soname," + so, "-o",
                                   os.path.join(cls.lib, so), src])
            os.symlink(so, os.path.join(cls.lib, so[:-2]))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def build(self, root, funcs, libs=("dovecot-storage", "dovecot", "m", "dl"), extra=()):
        rel = "usr/libexec/dovecot/maildirlock"
        out = os.path.join(root, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        src = os.path.join(self.tmp, "prog.c")
        with open(src, "w") as f:
            f.write("#include <stdio.h>\n#include <math.h>\n#include <dlfcn.h>\n")
            f.write("".join("void %s(void);\n" % n for n in funcs))
            f.write("int main(int c, char **v) { if (c > 5) {")
            f.write("".join("%s();" % n for n in funcs))
            f.write("} printf(\"%f %p\", sqrt((double)c), dlsym(0, v[0])); return 0; }\n")
        cmd = ["gcc", "-O2", "-fPIE", "-pie", "-Wl,--no-as-needed", "-o", out, src, "-L" + self.lib]
        cmd += ["-l" + l for l in libs] + list(extra)
        subprocess.check_call(cmd)
        os.chmod(out, 0o755)
        return rel

    def test_profile(self):
        d = tempfile.mkdtemp()
        try:
            rel = self.build(d, self.FUNCS)
            ok, why = inv.da_helper_check(rel, d)
            self.assertTrue(ok, why)
            info = elfinfo.read(os.path.join(d, rel))
            self.assertIn("libdovecot.so.0", info["needed"])
            self.assertTrue(any(n == "__libc_start_main" and l == "libc.so.6" for n, w, l in info["imports"]))
            self.assertEqual(inv.foreign_code([], root=d), ([], []))
            self.assertEqual(inv.da_helpers_present([], root=d), [(rel, True, why)])
            # Minder functies mag ook.
            self.build(d, self.FUNCS[:3])
            self.assertTrue(inv.da_helper_check(rel, d)[0])
            # Een functie buiten het profiel: vreemde code.
            self.build(d, self.FUNCS + ["mail_storage_create"])
            ok, why = inv.da_helper_check(rel, d)
            self.assertFalse(ok)
            self.assertIn("mail_storage_create", why)
            self.assertEqual(inv.foreign_code([], root=d)[0], [rel])
            # Een extra bibliotheek.
            self.build(d, self.FUNCS, libs=("dovecot-storage", "dovecot", "m", "dl", "extra"))
            self.assertFalse(inv.da_helper_check(rel, d)[0])
            # Een zoekpad buiten de Dovecot-map.
            self.build(d, self.FUNCS, extra=["-Wl,-rpath," + self.lib])
            self.assertFalse(inv.da_helper_check(rel, d)[0])
            self.build(d, self.FUNCS, extra=["-Wl,-rpath,/usr/lib64/dovecot:/opt/elders"])
            self.assertFalse(inv.da_helper_check(rel, d)[0])
            # Een zoekpad naar de Dovecot-map zelf mag (RPATH en RUNPATH).
            for flag in ("-Wl,--disable-new-dtags", "-Wl,--enable-new-dtags"):
                self.build(d, self.FUNCS, extra=["-Wl,-rpath,/usr/lib64/dovecot", flag])
                ok, why = inv.da_helper_check(rel, d)
                self.assertTrue(ok, why)
            # Schrijfbaar voor de groep.
            self.build(d, self.FUNCS)
            os.chmod(os.path.join(d, rel), 0o775)
            self.assertFalse(inv.da_helper_check(rel, d)[0])
            # Een symlink naar een programma dat wel aan het profiel voldoet.
            self.build(d, self.FUNCS)
            os.rename(os.path.join(d, rel), os.path.join(d, rel + ".echt"))
            os.symlink("maildirlock.echt", os.path.join(d, rel))
            self.assertFalse(inv.da_helper_check(rel, d)[0])
            self.assertIn(rel, inv.foreign_code([], root=d)[0])
            # Geen ELF.
            os.unlink(os.path.join(d, rel))
            with open(os.path.join(d, rel), "wb") as f:
                f.write(b"\x7fELF kapot")
            self.assertFalse(inv.da_helper_check(rel, d)[0])
            self.assertIn(rel, inv.foreign_code([], root=d)[0])
        finally:
            shutil.rmtree(d)

    def test_same_profile_elsewhere_is_foreign(self):
        """Hetzelfde programma onder een andere naam of in een modulemap blijft vreemde code."""
        d = tempfile.mkdtemp()
        try:
            rel = self.build(d, self.FUNCS)
            os.rename(os.path.join(d, rel), os.path.join(d, "usr/libexec/dovecot/maildirlock2"))
            self.assertEqual(inv.foreign_code([], root=d)[0], ["usr/libexec/dovecot/maildirlock2"])
        finally:
            shutil.rmtree(d)

    def test_standalone_dsync_stays_foreign(self):
        """Een los programma /usr/bin/dsync (geen koppeling) blijft vreemde code."""
        d = tempfile.mkdtemp()
        try:
            rel = self.build(d, self.FUNCS)
            os.makedirs(os.path.join(d, "usr/bin"))
            os.rename(os.path.join(d, rel), os.path.join(d, "usr/bin/dsync"))
            with open(os.path.join(d, "usr/bin/doveadm"), "wb") as f:
                f.write(b"\x7fELF doveadm")
            self.assertEqual(inv.foreign_code(["usr/bin/doveadm"], root=d)[0], ["usr/bin/dsync"])
        finally:
            shutil.rmtree(d)


class PreflightAbiTests(unittest.TestCase):
    """Elke module op de server die niet uit het artifact komt is een FAIL,
    ook als hij nu niet actief is en ook buiten de mappen die Dovecot
    automatisch laadt."""

    def _run(self, files, passwd=None):
        from da8.preflight import run_preflight
        if REAL_DOVECOT:
            self.skipTest("echte Dovecot aanwezig")
        d = tempfile.mkdtemp()
        made = []
        try:
            p = os.path.join(d, TOP + ".tar.gz")
            make_artifact(p)
            a = Artifact(p)
            a.verify_digest(None)
            a.scan()
            a.inspect()
            for rel, data in files:
                path = "/" + rel
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as f:
                    f.write(data)
                made.append(path)
            ps = []
            if passwd is not None:
                pf = os.path.join(d, "passwd")
                with open(pf, "w") as f:
                    f.write(passwd)
                ps.append(mock.patch.object(inv, "passwd_files", lambda entries: [pf]))
            for x in ps:
                x.start()
            try:
                rep, facts = run_preflight(a, Sanitizer())
            finally:
                for x in ps:
                    x.stop()
            return dict((c.id, c) for c in rep.checks), rep
        finally:
            for path in made:
                os.unlink(path)
            for t in TREES:
                shutil.rmtree(t, ignore_errors=True)
            shutil.rmtree(d)

    def test_foreign_module_in_any_directory_fails(self):
        for rel in ("usr/lib64/dovecot/auth/libauthdb_oud.so", "usr/lib64/dovecot/dict/libdriver_oud.so",
                    "usr/lib64/dovecot/settings/libsettings_oud.so", "usr/lib64/dovecot/doveadm/lib10_oud_plugin.so",
                    "usr/lib64/dovecot/lib21_fts_flatcurve_plugin.so", "usr/libexec/dovecot/oud-programma"):
            checks, rep = self._run([(rel, b"\x7fELF oud")])
            self.assertEqual(checks["modules"].status, FAIL, rel)
            self.assertIn("/" + rel, "\n".join(checks["modules"].detail))
        checks, rep = self._run([("usr/libexec/dovecot/quota-waarschuwing.sh", b"#!/bin/sh\n")])
        self.assertNotEqual(checks["modules"].status, FAIL)

    def test_per_user_plugin_missing_from_artifact_fails(self):
        line = "u:$6$hash:1:1::/h:/s:userdb_mail_plugins=%s\n"
        checks, rep = self._run([], passwd=line % "quota")
        self.assertEqual(checks["plugins-per-gebruiker"].status, PASS)
        checks, rep = self._run([], passwd=line % "quota,fts_flatcurve")
        self.assertEqual(checks["plugins-per-gebruiker"].status, FAIL)
        self.assertIn("fts_flatcurve ONTBREEKT", "\n".join(checks["plugins-per-gebruiker"].detail))
        self.assertNotIn("hash", rep.render())
        checks, rep = self._run([], passwd="u:$6$hash:1:1::/h:/s:userdb_mail_plugin_dir=/tmp/x\n")
        self.assertEqual(checks["plugins-per-gebruiker"].status, FAIL)


class SourceArchiveTests(unittest.TestCase):
    """De bronarchieven in de cache van CustomBuild zijn de invoer voor
    herstelstap 3 (docs/rollback.md). De preflight leest ze alleen en
    vergelijkt ze met de SHA-256 van de releases waaruit het artifact is
    gebouwd."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cb = os.path.join(self.d, "custombuild")
        self.cache = os.path.join(self.cb, "cache")
        os.makedirs(self.cache)
        self.patch = mock.patch.object(inv, "CB_DIR", self.cb)
        self.patch.start()
        self.data = {"dovecot-2.4.1-4.tar.gz": b"bron van dovecot " * 4000,
                     "dovecot-pigeonhole-2.4.1-4.tar.gz": b"bron van pigeonhole " * 900}
        self.want = dict((k, _sha(v)) for k, v in self.data.items())
        self.names = sorted(self.data)

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.d)

    def _put(self, name, data):
        with open(os.path.join(self.cache, name), "wb") as f:
            f.write(data)

    def _states(self, want=None):
        return [(n, s) for n, s, _ in inv.source_archives(self.want if want is None else want)]

    def test_states(self):
        self.assertEqual(self._states(), [(n, "ontbreekt") for n in self.names])
        for n in self.names:
            self._put(n, self.data[n])
        self.assertEqual(inv.source_archives(self.want), [(n, "gelijk", self.want[n]) for n in self.names])
        # Eén gewijzigde byte, een afgekapt bestand en een leeg bestand.
        good = self.data[self.names[0]]
        for bad in (good[:100] + b"X" + good[101:], good[:-1], b""):
            self._put(self.names[0], bad)
            self.assertEqual(inv.source_archives(self.want)[0], (self.names[0], "afwijkend", _sha(bad)))
            self.assertEqual(self._states()[1], (self.names[1], "gelijk"))
        # Een map met die naam is geen archief.
        os.unlink(os.path.join(self.cache, self.names[0]))
        os.mkdir(os.path.join(self.cache, self.names[0]))
        self.assertEqual(self._states()[0], (self.names[0], "ontbreekt"))
        os.rmdir(os.path.join(self.cache, self.names[0]))
        self._put(self.names[0], good)
        # Een leesfout is geen 'gelijk' en geen exception.
        with mock.patch.object(inv, "sha256_file", side_effect=OSError(5, "Input/output error")):
            self.assertEqual(self._states(), [(n, "onleesbaar") for n in self.names])
        # Een ontbrekende cache (geen CustomBuild) is hetzelfde als ontbrekende archieven.
        shutil.rmtree(self.cache)
        self.assertEqual(self._states(), [(n, "ontbreekt") for n in self.names])
        self.assertEqual(inv.source_archives({}), [])
        self.assertEqual(inv.source_archives(None), [])

    def test_only_plain_names_inside_the_cache_are_read(self):
        outside = os.path.join(self.d, "geheim.tar.gz")
        with open(outside, "wb") as f:
            f.write(b"niet lezen")
        opened = []
        real = inv.sha256_file

        def spy(path, *a):
            opened.append(path)
            return real(path, *a)
        want = {"../geheim.tar.gz": _sha(b"niet lezen"), outside: _sha(b"niet lezen"), "sub/x.tar.gz": "0" * 64,
                "passwd": "0" * 64, ".verborgen.tar.gz": "0" * 64}
        with mock.patch.object(inv, "sha256_file", spy):
            self.assertEqual(inv.source_archives(want), [])
        self.assertEqual(opened, [])

    def test_cache_is_not_modified(self):
        for n in self.names:
            self._put(n, self.data[n])
        os.chmod(os.path.join(self.cache, self.names[0]), 0o400)
        before = _snapshot([self.cb], "/nergens")
        self.assertEqual(self._states(), [(n, "gelijk") for n in self.names])
        self.assertEqual(_snapshot([self.cb], "/nergens"), before)
        self.assertEqual(sorted(os.listdir(self.cache)), self.names)

    def _preflight(self, meta):
        from da8.preflight import run_preflight
        if REAL_DOVECOT:
            self.skipTest("echte Dovecot aanwezig")
        p = os.path.join(self.d, TOP + ".tar.gz")
        make_artifact(p, meta=meta)
        a = Artifact(p)
        a.verify_digest(None)
        a.scan()
        a.inspect()
        try:
            rep, facts = run_preflight(a, Sanitizer())
        finally:
            for t in TREES:
                shutil.rmtree(t, ignore_errors=True)
        return dict((c.id, c) for c in rep.checks), facts, rep

    def test_preflight_reports_the_archives(self):
        meta = {"bronarchieven": self.want}
        checks, facts, rep = self._preflight(meta)
        c = checks["bronarchieven"]
        self.assertEqual(c.status, WARN)
        text = "\n".join(c.detail)
        for n in self.names:
            self.assertIn("%s: ONTBREEKT" % n, text)
        self.assertIn("docs/rollback.md", text)
        self.assertEqual(facts["bronarchieven"], dict((n, "ontbreekt") for n in self.names))

        for n in self.names:
            self._put(n, self.data[n])
        checks, facts, rep = self._preflight(meta)
        c = checks["bronarchieven"]
        self.assertEqual(c.status, PASS)
        self.assertEqual(len(c.detail), 2)
        self.assertNotIn("docs/rollback.md", "\n".join(c.detail))
        self.assertIn("[PASS   ] Bronarchieven voor herstel via CustomBuild", rep.render())

        bad = self.data[self.names[1]] + b"\n"
        self._put(self.names[1], bad)
        checks, facts, rep = self._preflight(meta)
        c = checks["bronarchieven"]
        self.assertEqual(c.status, WARN)
        text = "\n".join(c.detail)
        self.assertIn("%s: WIJKT AF" % self.names[1], text)
        self.assertIn(_sha(bad), text)
        self.assertIn(self.want[self.names[1]], text)
        self.assertIn("%s: aanwezig" % self.names[0], text)
        self.assertEqual(facts["bronarchieven"], {self.names[0]: "gelijk", self.names[1]: "afwijkend"})
        self.assertIn("[WARNING] Bronarchieven voor herstel via CustomBuild", rep.render())

    def test_preflight_without_the_field_or_with_odd_names(self):
        # Een artifact zonder het veld (oudere build): geen controle, geen fout.
        checks, facts, rep = self._preflight({})
        self.assertNotIn("bronarchieven", checks)
        # Een onverwachte naam wordt niet gelezen en telt niet als geslaagd.
        for n in self.names:
            self._put(n, self.data[n])
        want = dict(self.want)
        want["../x.tar.gz"] = "0" * 64
        checks, facts, rep = self._preflight({"bronarchieven": want})
        self.assertEqual(checks["bronarchieven"].status, WARN)
        self.assertIn("onverwachte naam", "\n".join(checks["bronarchieven"].detail))


def _snapshot(dirs, skip):
    res = {}
    for base in dirs:
        for dp, dns, fns in os.walk(base):
            if dp.startswith(skip):
                continue
            for n in fns + dns:
                p = os.path.join(dp, n)
                try:
                    st = os.lstat(p)
                    res[p] = (st.st_mode, st.st_size, st.st_mtime)
                except OSError:
                    pass
    return res


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("moet als root draaien (eigenaren, xattrs)")
    unittest.main(verbosity=2)
