# -*- coding: utf-8 -*-
"""Back-up, controle, atomaire vervanging en herstel van bestanden.

- Metadata-manifest: type, rechten, eigenaar, groep, grootte, mtime,
  SHA-256, symlinkdoel en alle extended attributes (waaronder het
  SELinux-label security.selinux en ACL's system.posix_acl_*).
- Back-up met GNU tar (--acls --xattrs --selinux --numeric-owner); de
  back-up wordt gecontroleerd door hem in een aparte map uit te pakken en
  het manifest daarvan te vergelijken met het origineel.
- Installatie in twee fasen: eerst alle nieuwe bestanden als verborgen
  tijdelijke bestanden naast hun doel (terwijl Dovecot nog draait), daarna
  alleen rename()-aanroepen (atomair per bestand) tijdens de onderbreking.
"""
import json
import os
import shutil
import stat

from .common import Abort, fsync_dir, run, sha256_file

TAR_META = ["--numeric-owner", "--acls", "--xattrs", "--xattrs-include=*", "--selinux"]


def meta(path):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISDIR(st.st_mode):
        t = "d"
    elif stat.S_ISLNK(st.st_mode):
        t = "l"
    elif stat.S_ISREG(st.st_mode):
        t = "f"
    else:
        t = "o"
    m = {"type": t, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}
    if t == "f":
        m["size"] = st.st_size
        m["sha256"] = sha256_file(path)
        m["mtime"] = int(st.st_mtime)
    elif t == "l":
        m["target"] = os.readlink(path)
    x = {}
    try:
        for n in sorted(os.listxattr(path, follow_symlinks=False)):
            try:
                x[n] = os.getxattr(path, n, follow_symlinks=False).hex()
            except OSError:
                x[n] = "?"
    except OSError:
        pass
    m["xattrs"] = x
    return m


def manifest(relpaths, root="/"):
    return dict((rel, meta(os.path.join(root, rel))) for rel in relpaths)


def diff_manifest(want, have, ignore_xattrs=False):
    """Verschillen tussen twee manifesten: [(pad, omschrijving)]."""
    res = []
    for rel in sorted(set(want) | set(have)):
        a, b = want.get(rel), have.get(rel)
        if a == b:
            continue
        if a is None:
            res.append((rel, "extra aanwezig"))
            continue
        if b is None:
            res.append((rel, "ontbreekt"))
            continue
        keys = [k for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]
        if ignore_xattrs:
            keys = [k for k in keys if k != "xattrs"]
        if a.get("type") == "d":
            keys = [k for k in keys if k != "mtime"]
        if keys:
            res.append((rel, "verschilt in " + ", ".join(keys)))
    return res


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=0, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _listfile(path, relpaths):
    with open(path, "wb") as f:
        for rel in relpaths:
            f.write(rel.encode("utf-8", "surrogateescape") + b"\0")


def create_backup(relpaths, bdir, name="files", root="/"):
    """Maakt <bdir>/<name>.tar.gz en <name>.manifest.json en controleert de
    back-up door hem uit te pakken in <bdir>/verify."""
    existing = [r for r in relpaths if os.path.lexists(os.path.join(root, r))]
    lst = os.path.join(bdir, name + ".list")
    _listfile(lst, existing)
    arch = os.path.join(bdir, name + ".tar.gz")
    rc, out, err = run(["tar", "--create", "--gzip", "--file", arch, "--format=posix"] + TAR_META +
                       ["--no-recursion", "--null", "-C", root, "-T", lst], timeout=1800)
    if rc != 0:
        raise Abort("Back-up mislukt (tar, rc=%d): %s" % (rc, (err or out).strip()[:2000]))
    man = manifest(existing, root)
    save_json(os.path.join(bdir, name + ".manifest.json"), man)
    # Controle: uitpakken in een aparte map en vergelijken (inhoud, rechten,
    # eigenaar, mtime, symlinks, SELinux-labels, ACL's en andere xattrs).
    vdir = os.path.join(bdir, "verify-" + name)
    if os.path.exists(vdir):
        shutil.rmtree(vdir)
    os.makedirs(vdir, 0o700)
    rc, out, err = run(["tar", "--extract", "--gzip", "--file", arch, "--preserve-permissions",
                        "--same-owner"] + TAR_META + ["-C", vdir], timeout=1800)
    if rc != 0:
        raise Abort("Controle van de back-up mislukt (uitpakken, rc=%d): %s" % (rc, (err or out).strip()[:2000]))
    got = manifest(existing, vdir)
    d = diff_manifest(man, got)
    shutil.rmtree(vdir)
    if d:
        raise Abort("Back-up is niet gelijk aan het origineel:\n  " +
                    "\n  ".join("%s: %s" % x for x in d[:20]))
    h = sha256_file(arch)
    with open(os.path.join(bdir, "SHA256SUMS"), "a", encoding="utf-8") as f:
        f.write("%s  %s\n" % (h, os.path.basename(arch)))
        f.flush()
        os.fsync(f.fileno())
    return arch, man


def verify_backup_archive(bdir, name="files"):
    arch = os.path.join(bdir, name + ".tar.gz")
    sums = os.path.join(bdir, "SHA256SUMS")
    if not (os.path.isfile(arch) and os.path.isfile(sums)):
        raise Abort("Back-up onvolledig in %s" % bdir)
    want = None
    with open(sums, encoding="utf-8") as f:
        for line in f:
            p = line.split()
            if len(p) == 2 and p[1] == os.path.basename(arch):
                want = p[0]
    if want is None or sha256_file(arch) != want:
        raise Abort("Back-up %s is beschadigd (SHA-256 klopt niet)" % arch)
    return arch


def restore_backup(arch, relpaths, root="/"):
    """Zet de opgegeven paden terug uit de back-up (tar verwijdert het
    bestaande bestand eerst; draaiende processen houden hun oude inode)."""
    if not relpaths:
        return
    lst = arch + ".restore.list"
    _listfile(lst, relpaths)
    rc, out, err = run(["tar", "--extract", "--gzip", "--file", arch, "--preserve-permissions", "--same-owner"] +
                       TAR_META + ["--null", "-C", root, "-T", lst], timeout=1800)
    if rc != 0:
        raise Abort("Terugzetten uit de back-up mislukt (tar, rc=%d): %s" % (rc, (err or out).strip()[:2000]))


# ---------------------------------------------------------------------------
# Installatie

def tmp_name(dst, install_id):
    return os.path.join(os.path.dirname(dst), ".da8new.%s.%s" % (install_id, os.path.basename(dst)))


def prepare(stage, relfiles, install_id, root="/"):
    """Fase 1 (Dovecot draait nog): mappen aanmaken en alle nieuwe bestanden
    als verborgen tijdelijke bestanden naast hun doel zetten."""
    created_dirs, temps = [], []
    for rel in relfiles:
        d = os.path.dirname(os.path.join(root, rel))
        todo = []
        while d and not os.path.lexists(d):
            todo.append(d)
            d = os.path.dirname(d)
        for nd in reversed(todo):
            os.mkdir(nd, 0o755)
            os.chown(nd, 0, 0)
            created_dirs.append(os.path.relpath(nd, root))
    for rel in relfiles:
        src = os.path.join(stage, rel)
        dst = os.path.join(root, rel)
        if os.path.isdir(dst) and not os.path.islink(dst):
            raise Abort("Kan %s niet vervangen: het is een map" % dst)
        tmp = tmp_name(dst, install_id)
        if os.path.lexists(tmp):
            os.unlink(tmp)
        if os.path.islink(src):
            os.symlink(os.readlink(src), tmp)
            os.lchown(tmp, 0, 0)
        else:
            shutil.copyfile(src, tmp)
            os.chown(tmp, 0, 0)
            os.chmod(tmp, stat.S_IMODE(os.lstat(src).st_mode) & 0o755)
            fd = os.open(tmp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        temps.append((tmp, dst, rel))
    for d in sorted(set(os.path.dirname(t[1]) for t in temps)):
        fsync_dir(d)
    return created_dirs, temps


def switch(temps, journal_path, kill_after=None):
    """Fase 2 (onderbreking): alleen rename(), atomair per bestand."""
    done = []
    with open(journal_path, "a", encoding="utf-8") as j:
        for i, (tmp, dst, rel) in enumerate(temps):
            os.rename(tmp, dst)
            done.append(rel)
            j.write(rel + "\n")
            j.flush()
            os.fsync(j.fileno())
            if kill_after is not None and i + 1 >= kill_after:
                # Alleen in CI (testhaak): simuleert een afgebroken installatie.
                os.kill(os.getpid(), 9)
    for d in sorted(set(os.path.dirname(t[1]) for t in temps)):
        fsync_dir(d)
    return done


def cleanup_temps(relfiles, install_id, root="/"):
    n = 0
    for rel in relfiles:
        t = tmp_name(os.path.join(root, rel), install_id)
        if os.path.lexists(t):
            os.unlink(t)
            n += 1
    return n


def find_stray_temps(dirs, root="/"):
    res = []
    for d in dirs:
        p = os.path.join(root, d)
        try:
            for n in os.listdir(p):
                if n.startswith(".da8new."):
                    res.append(os.path.join(d, n))
        except OSError:
            pass
    return res


def remove_dirs(created_dirs, root="/"):
    """Verwijdert door de installatie aangemaakte mappen, alleen als ze leeg zijn."""
    left = []
    for rel in sorted(created_dirs, key=lambda x: -x.count("/")):
        p = os.path.join(root, rel)
        try:
            os.rmdir(p)
        except OSError:
            if os.path.exists(p):
                left.append(rel)
    return left
