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
  alleen unlink() en rename() tijdens de onderbreking.
- Volgorde tijdens de onderbreking (installatie en rollback): eerst
  verdwijnen alle Dovecot-programma's, dan worden bibliotheken en modules
  vervangen, dan komen de programma's terug en als allerlaatste het
  masterprogramma /usr/sbin/dovecot. Zolang er iets wordt vervangen kan dus
  niets en niemand (systemd, de servicebewaking van DirectAdmin, cron, een
  beheerder) een Dovecot-programma starten met een half vervangen set, en
  het bestaan van /usr/sbin/dovecot betekent: de set is compleet en staat
  duurzaam op schijf.
"""
import json
import os
import shutil
import stat

from .common import Abort, fsync_dir, fsync_file, run, sha256_file, sha256_from_disk, syncfs_of, write_atomic

TAR_META = ["--numeric-owner", "--acls", "--xattrs", "--xattrs-include=*", "--selinux"]

# Alles wat rechtstreeks gestart kan worden: het masterprogramma, doveadm en
# de andere opdrachten, en de serviceprogramma's in libexec.
PROGRAM_DIRS = ("usr/sbin/", "usr/bin/", "usr/libexec/dovecot/")
MASTER = "usr/sbin/dovecot"


def is_program(rel):
    return rel.startswith(PROGRAM_DIRS)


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
    """Atomair en duurzaam (zie common.write_atomic)."""
    write_atomic(path, json.dumps(data, indent=0, sort_keys=True), 0o600)


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _listfile(path, relpaths):
    with open(path, "wb") as f:
        for rel in relpaths:
            f.write(rel.encode("utf-8", "surrogateescape") + b"\0")
        f.flush()
        os.fsync(f.fileno())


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
    # De SHA-256 wordt berekend over wat werkelijk op de schijf staat (na
    # fsync, buiten het paginacache om).
    h = sha256_from_disk(arch)
    with open(os.path.join(bdir, "SHA256SUMS"), "a", encoding="utf-8") as f:
        f.write("%s  %s\n" % (h, os.path.basename(arch)))
        f.flush()
        os.fsync(f.fileno())
    fsync_dir(bdir)
    return arch, man


def verify_backup_archive(bdir, name="files", from_disk=False):
    """Controleert de SHA-256 van het back-uparchief. Met from_disk wordt het
    archief van de schijf gelezen in plaats van uit het paginacache."""
    arch = os.path.join(bdir, name + ".tar.gz")
    sums = os.path.join(bdir, "SHA256SUMS")
    if not (os.path.isfile(arch) and os.path.isfile(sums)):
        raise Abort("Back-up onvolledig in %s" % bdir)
    want = None
    try:
        with open(sums, encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) == 2 and p[1] == os.path.basename(arch):
                    want = p[0]
        have = sha256_from_disk(arch) if from_disk else sha256_file(arch)
    except (IOError, OSError) as e:
        raise Abort("Back-up %s is niet leesbaar: %s" % (arch, e))
    if want is None or have != want:
        raise Abort("Back-up %s is beschadigd (SHA-256 klopt niet)" % arch)
    return arch


def restore_backup(arch, relpaths, root="/"):
    """Zet de opgegeven paden terug uit de back-up en legt ze duurzaam vast
    (fsync van elk teruggezet bestand en van de mappen). tar verwijdert een
    bestaand bestand eerst; draaiende processen houden hun oude inode."""
    if not relpaths:
        return
    lst = arch + ".restore.list"
    _listfile(lst, relpaths)
    rc, out, err = run(["tar", "--extract", "--gzip", "--file", arch, "--preserve-permissions", "--same-owner"] +
                       TAR_META + ["--null", "-C", root, "-T", lst], timeout=1800)
    if rc != 0:
        raise Abort("Terugzetten uit de back-up mislukt (tar, rc=%d): %s" % (rc, (err or out).strip()[:2000]))
    try:
        dirs = set(os.path.dirname(os.path.join(root, rel)) for rel in relpaths)
        # Eerst alles in één keer wegschrijven; de fsync per bestand hierna
        # is dan alleen nog de controle dat het gelukt is.
        syncfs_of(sorted(dirs))
        for rel in relpaths:
            p = os.path.join(root, rel)
            if os.path.isfile(p) and not os.path.islink(p):
                fsync_file(p)
        for d in sorted(dirs):
            fsync_dir(d)
    except OSError as e:
        raise Abort("Teruggezette bestanden konden niet duurzaam worden vastgelegd (fsync): %s" % e)


# ---------------------------------------------------------------------------
# Installatie

def tmp_name(dst, install_id):
    return os.path.join(os.path.dirname(dst), ".da8new.%s.%s" % (install_id, os.path.basename(dst)))


def new_dirs(relfiles, root="/"):
    """Mappen die voor deze bestanden nog niet bestaan (relatief, ouders
    eerst). De installatie legt ze vast vóór ze worden aangemaakt, zodat ook
    een afgebroken installatie ze kan opruimen."""
    res = []
    for rel in relfiles:
        d = os.path.dirname(rel)
        todo = []
        while d and d not in res and d not in todo and not os.path.lexists(os.path.join(root, d)):
            todo.append(d)
            d = os.path.dirname(d)
        res.extend(reversed(todo))
    return res


def prepare(stage, relfiles, install_id, root="/", dirs=None):
    """Fase 1 (Dovecot draait nog): mappen aanmaken en alle nieuwe bestanden
    als verborgen tijdelijke bestanden naast hun doel zetten. Geeft
    (aangemaakte mappen, [(tijdelijk, doel, relatief pad)])."""
    created_dirs, temps = [], []
    for rel in (new_dirs(relfiles, root) if dirs is None else dirs):
        nd = os.path.join(root, rel)
        if not os.path.lexists(nd):
            os.mkdir(nd, 0o755)
            os.chown(nd, 0, 0)
            created_dirs.append(rel)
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
    _sync_dirs(t[1] for t in temps)
    return created_dirs, temps


def _sync_dirs(paths):
    for d in sorted(set(os.path.dirname(p) for p in paths)):
        fsync_dir(d)


def temps_differ(temps, manifest, symlinks):
    """Tijdelijke bestanden die niet (meer) gelijk zijn aan het artifact."""
    bad = []
    for tmp, dst, rel in temps:
        try:
            if rel in symlinks:
                ok = os.path.islink(tmp) and os.readlink(tmp) == symlinks[rel]
            else:
                ok = os.path.isfile(tmp) and not os.path.islink(tmp) and sha256_file(tmp) == manifest.get(rel)
        except OSError:
            ok = False
        if not ok:
            bad.append(rel)
    return bad


def split_programs(temps):
    """Verdeelt de klaargezette bestanden in (overige bestanden, programma's
    zonder het masterprogramma, het masterprogramma of None)."""
    rest = [t for t in temps if not is_program(t[2])]
    progs = [t for t in temps if is_program(t[2]) and t[2] != MASTER]
    master = [t for t in temps if t[2] == MASTER]
    return rest, progs, (master[0] if master else None)


def remove_programs(relpaths, root="/", failed=None):
    """Stap 1 van de onderbreking: haalt de bestaande programma's weg en legt
    dat duurzaam vast. Daarna kan niets meer gestart worden. Het
    masterprogramma gaat als eerste weg.

    Bij het installeren is elke fout een exception. Bij het terugzetten
    geeft de aanroeper een lijst 'failed' mee: een programma dat niet weg
    kan (bijvoorbeeld onveranderbaar gemaakt met chattr +i), wordt daarin
    genoteerd als (pad, fout) en de rest gaat gewoon door. Of zo'n bestand
    mag blijven staan, beslist de aanroeper."""
    rels = sorted(relpaths, key=lambda r: (r != MASTER, r))
    n = 0
    for rel in rels:
        p = os.path.join(root, rel)
        if not os.path.lexists(p):
            continue
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                raise Abort("Kan %s niet vervangen: het is een map" % p)
            os.unlink(p)
            n += 1
        except (OSError, Abort) as e:
            if failed is None:
                raise
            failed.append((rel, "%s" % e))
    _sync_dirs(os.path.join(root, r) for r in rels)
    return n


def place(temps):
    """Zet klaargezette bestanden op hun plek (rename(), atomair per
    bestand) en legt dat duurzaam vast."""
    for tmp, dst, rel in temps:
        os.rename(tmp, dst)
    _sync_dirs(t[1] for t in temps)
    return len(temps)


def settle(relpaths, root="/"):
    """Legt alles wat aan deze bestanden is veranderd duurzaam vast, ook wat
    geen eigen fsync kreeg (SELinux-labels van restorecon, rechten): eerst
    alles in één keer (syncfs), daarna als controle een fsync van elk
    bestand en elke map. Een fout is een OSError. De status 'geïnstalleerd'
    of 'teruggezet' wordt pas hierna vastgelegd; de statusmap kan op een
    ander bestandssysteem staan dan /usr."""
    paths = [os.path.join(root, r) for r in relpaths]
    dirs = sorted(set(os.path.dirname(p) for p in paths))
    dirs = [d for d in dirs if os.path.isdir(d)]
    syncfs_of(dirs)
    for p in paths:
        if os.path.isfile(p) and not os.path.islink(p):
            fsync_file(p)
    for d in dirs:
        fsync_dir(d)


def cleanup_temps(relfiles, install_id, root="/"):
    n = 0
    for rel in relfiles:
        t = tmp_name(os.path.join(root, rel), install_id)
        if os.path.lexists(t):
            os.unlink(t)
            n += 1
    return n


def find_temps(relfiles, install_id, root="/"):
    """Nog aanwezige tijdelijke bestanden van deze installatie."""
    res = []
    for rel in relfiles:
        t = tmp_name(os.path.join(root, rel), install_id)
        if os.path.lexists(t):
            res.append(t)
    return res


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
