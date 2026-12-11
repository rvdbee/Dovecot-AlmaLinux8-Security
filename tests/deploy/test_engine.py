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


def make_artifact(path, extra=None, drop_from_sums=None, bad_sum=None, meta=None, drop_meta=()):
    """Bouwt een klein artifact in het echte formaat. 'extra' is een lijst
    (naam, type, data/doel, mode) die erbij komt (ook kwaadaardige)."""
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
        done = fl.switch(temps, os.path.join(self.d, "journal"))
        self.assertEqual(sorted(done), rels)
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
