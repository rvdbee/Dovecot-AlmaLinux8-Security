# -*- coding: utf-8 -*-
"""Inventarisatie van de server. Uitsluitend lezen: deze module schrijft
niets, installeert niets en herstart niets. Commando's die hier worden
uitgevoerd zijn alleen-lezen (versie-opvragingen, rpm -q, doveconf -n,
systemctl show, ss, getenforce, ldconfig -p)."""
import glob
import os
import re
import stat
import struct

from . import elfinfo
from .common import DOVECOT, DOVECONF, read_text, run, sha256_file, which

# Dovecot-bibliotheken en -modules: /usr/lib64/dovecot op AlmaLinux 8 (de
# config.site van het systeem zet libdir op lib64), /usr/lib/dovecot elders.
LIB_DIRS = ("/usr/lib64/dovecot", "/usr/lib/dovecot")
# Alle uitvoerbare code van Dovecot: bibliotheken en modules, de
# serviceprogramma's en de opdrachten.
CODE_TREES = ("usr/lib64/dovecot", "usr/lib/dovecot", "usr/libexec/dovecot")
CODE_FILES = ("usr/sbin/dovecot", "usr/bin/doveadm", "usr/bin/doveconf", "usr/bin/dsync", "usr/bin/dovecot-sysreport",
              "usr/bin/sievec", "usr/bin/sieve-dump", "usr/bin/sieve-test", "usr/bin/sieve-filter")
# Instellingen die modules bij naam laden. Daarnaast laadt Dovecot ALLES in
# de mappen settings/, auth/, dict/ en doveadm/ onder de bibliotheekmap
# (module_dir_load zonder namenlijst), en op verzoek van een instelling
# bestandssysteem-, SSL-, dcrypt- en var_expand-modules uit de hoofdmap.
PLUGIN_SETTINGS = ("mail_plugins", "sieve_plugins", "login_plugins")
PLUGIN_DIR_SETTINGS = {"mail_plugin_dir": "", "login_plugin_dir": "/login", "sieve_plugin_dir": "/sieve"}
DA_DIR = "/usr/local/directadmin"
CB_DIR = DA_DIR + "/custombuild"


# ---------------------------------------------------------------------------
# Besturingssysteem en pakketten

def os_info():
    rel = {}
    for line in read_text("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            rel[k] = v.strip().strip('"')
    u = os.uname()
    return {"id": rel.get("ID", ""), "id_like": rel.get("ID_LIKE", ""),
            "version_id": rel.get("VERSION_ID", ""), "pretty": rel.get("PRETTY_NAME", ""),
            "almalinux": read_text("/etc/almalinux-release").strip(),
            "arch": u.machine, "kernel": u.release}


def _rpm():
    """rpm-query's als 'nobody': rpm opent de database dan alleen-lezen met een
    privé-omgeving. Als root zou rpm de omgevingsbestanden /var/lib/rpm/__db.*
    aanmaken of bijwerken, en de preflight mag niets wijzigen."""
    sp = which("setpriv")
    if os.geteuid() == 0 and sp:
        return [sp, "--reuid=65534", "--regid=65534", "--clear-groups", "--", "rpm"]
    return ["rpm"]


def rpm_q(names):
    """Geeft {naam: [versie-release.arch, ...]} (lege lijst = niet geïnstalleerd)."""
    res = dict((n, []) for n in names)
    if not names:
        return res
    rc, out, _ = run(_rpm() + ["-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n"] + list(names), timeout=60)
    for line in out.splitlines():
        p = line.split()
        if len(p) == 2 and p[0] in res:
            res[p[0]].append(p[1])
    return res


def rpm_owner(path):
    rc, out, _ = run(_rpm() + ["-qf", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n", path], timeout=30)
    if rc != 0 or "not owned" in out:
        return None
    return out.strip().splitlines()[0] if out.strip() else None


def ldconfig_cache():
    """{soname: [paden]} voor x86-64 uit 'ldconfig -p'."""
    ld = which("ldconfig") or "/sbin/ldconfig"
    rc, out, _ = run([ld, "-p"], timeout=30)
    d = {}
    for line in out.splitlines()[1:]:
        m = re.match(r'\s*(\S+)\s+\(([^)]*)\)\s+=>\s+(\S+)', line)
        if m and "x86-64" in m.group(2):
            d.setdefault(m.group(1), []).append(m.group(3))
    return d


# ---------------------------------------------------------------------------
# Dovecot

def dovecot_version(binary=DOVECOT, env=None):
    rc, out, err = run([binary, "--version"], timeout=30, env=env)
    return out.strip() if rc == 0 else None


def build_options(binary=DOVECOT, env=None):
    rc, out, err = run([binary, "--build-options"], timeout=30, env=env)
    return out if rc == 0 else ""


def parse_build_options(text):
    """{'Mail storages': {'maildir', ...}, ...}"""
    res = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            res[k.strip()] = set(v.split())
    return res


def doveconf_n(binary=DOVECONF, env=None):
    return run([binary, "-n"], timeout=60, env=env)


def parse_doveconf(text):
    """Leest de uitvoer van 'doveconf -n'. Geeft (entries, header) met
    entries = [(pad-tuple, sleutel, waarde)]."""
    stack, entries, header = [], [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            header.append(line)
            continue
        if line == "}":
            if stack:
                stack.pop()
            continue
        if line.endswith("{") and "=" not in line.split("{", 1)[0]:
            stack.append(line[:-1].strip())
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            entries.append((tuple(stack), k.strip(), v.strip()))
        else:
            entries.append((tuple(stack), line, None))
    return entries, header


def normalized_doveconf(text):
    """doveconf -n zonder de koptekst (versie, OS, hostnaam)."""
    return "\n".join(l for l in text.splitlines() if not l.startswith("#")) + "\n"


def setting_keys(entries):
    """Instellingsnamen met hun blokpad, zonder waarden (voor vergelijking
    met de geteste configuratie)."""
    keys = set()
    for path, k, v in entries:
        p = [re.sub(r'\s+.*$', '', s) for s in path]   # 'service imap' -> 'service'
        keys.add("/".join(p + [k]))
    return keys


def active_plugins(entries):
    """Actieve mail-, Sieve- en login-plugins op elk niveau van de
    configuratie (globaal, per protocol, per filter, in userdb-velden):
    {naam: [context, ...]}."""
    plugins = {}

    def add(name, scope):
        name = name.strip().lstrip("+")
        if name:
            plugins.setdefault(name, []).append(scope)

    for path, k, v in entries:
        if path and path[-1] in PLUGIN_SETTINGS:
            # blokvorm: mail_plugins { quota = yes }
            if (v or "").lower() == "yes":
                add(k, " / ".join(path[:-1]) or "globaal")
            continue
        base, _, sub = k.partition("/")
        if base.lstrip("+") not in PLUGIN_SETTINGS:
            continue
        scope = " / ".join(path) or "globaal"
        if sub:
            # mail_plugins/quota = yes (ook als userdb-veld in de configuratie)
            if (v or "").lower() not in ("no", ""):
                add(sub, scope)
        elif v and v.lower() not in ("yes", "no"):
            for n in v.replace("$mail_plugins", "").replace("$SET:mail_plugins", "").replace(",", " ").split():
                add(n, scope)
    return plugins


def plugin_dir_overrides(entries, libdir):
    """Instellingen die Dovecot modules uit een ANDERE map laten laden dan
    de map die het artifact vervangt: [(context, instelling, waarde)]."""
    res = []
    for path, k, v in entries:
        if k in PLUGIN_DIR_SETTINGS and v and libdir and \
                os.path.normpath(v) != os.path.normpath(libdir + PLUGIN_DIR_SETTINGS[k]):
            res.append((" / ".join(path) or "globaal", k, v))
    return res


def dynamic_plugin_sources(entries):
    """Plaatsen waar plugin-instellingen uit een bron komen die niet statisch
    te beoordelen is (een SQL- of LDAP-query of een sjabloon dat een
    plugin-instelling teruggeeft): [(context, instelling)]. Alleen namen."""
    res = []
    for path, k, v in entries:
        if not v or k.partition("/")[0].lstrip("+") in PLUGIN_SETTINGS or k in PLUGIN_DIR_SETTINGS:
            continue
        if path and path[-1] in PLUGIN_SETTINGS:
            continue
        if re.search(r'\b(mail|sieve|login)_plugin(s|_dir)\b', v):
            res.append((" / ".join(path) or "globaal", k))
    return res


def passwd_files(entries):
    """passwd-bestanden waaruit Dovecot gebruikers leest: de paden uit de
    configuratie (variabelen als jokerteken) en de DirectAdmin-indeling."""
    pats = set(["/etc/virtual/*/passwd"])
    for path, k, v in entries:
        if k == "passwd_file_path" and v and v.startswith("/"):
            pats.add(re.sub(r'%\{[^}]*\}|%[A-Za-z]', '*', v))
    files = set()
    for p in pats:
        files.update(f for f in glob.glob(p) if os.path.isfile(f))
    return sorted(files)


def userdb_plugin_overrides(files):
    """Plugin-instellingen per gebruiker in de extra velden van
    passwd-bestanden (userdb_<instelling>=<waarde>). Geeft
    ({instelling: {pluginnamen}}, {instelling: aantal accounts}, onleesbaar).

    Gelezen wordt alleen wat ná het zevende veld staat. Gebruikersnamen,
    wachtwoordhashes en andere velden worden niet bewaard of getoond."""
    names, counts, unreadable = {}, {}, 0
    for fn in files:
        try:
            with open(fn, "rb") as f:
                data = f.read().decode("utf-8", "replace")
        except (IOError, OSError):
            unreadable += 1
            continue
        for line in data.splitlines():
            if "userdb_" not in line or line.startswith("#"):
                continue
            extra = ":".join(line.split(":")[7:])
            seen = set()
            for tok in extra.split():
                key, eq, val = tok.partition("=")
                if not key.startswith("userdb_") or "plugin" not in key:
                    continue
                key = key[len("userdb_"):]
                base, _, sub = key.partition("/")
                base = base.lstrip("+")
                s = names.setdefault(base, set())
                if base in PLUGIN_DIR_SETTINGS:
                    s.add(val)
                elif sub:
                    if val.lower() not in ("no", ""):
                        s.add(sub.lstrip("+"))
                else:
                    s.update(n.lstrip("+") for n in val.replace(",", " ").split() if n.lstrip("+"))
                seen.add(base)
            for base in seen:
                counts[base] = counts.get(base, 0) + 1
    return names, counts, unreadable


def setting(entries, key, path=None):
    vals = [v for p, k, v in entries if k == key and (path is None or p == tuple(path))]
    return vals


def auth_drivers(entries):
    drivers = set()
    for path, k, v in entries:
        if k in ("passdb_driver", "userdb_driver", "driver") and path and path[-1].split()[0] in ("passdb", "userdb"):
            drivers.add(v)
    return drivers


def dovecot_libdir():
    """Map met libdovecot.so.0 op de server (None als niet gevonden)."""
    for d in LIB_DIRS:
        if os.path.exists(os.path.join(d, "libdovecot.so.0")):
            return d
    return None


def module_files(base=None):
    """Alle .so-bestanden onder de Dovecot-bibliotheekmap (relatief), dus
    plugins, auth-, doveadm-, settings- en sieve-modules."""
    base = base or dovecot_libdir()
    res = []
    if not base:
        return res
    for dp, dns, fns in os.walk(base):
        for fn in fns:
            if fn.endswith(".so"):
                res.append(os.path.relpath(os.path.join(dp, fn), base))
    return sorted(res)


def plugin_module(name, modules):
    pat = re.compile(r'(^|/)lib\d+_%s_plugin\.so$' % re.escape(name))
    return [m for m in modules if pat.search(m)]


def is_code(rel):
    """Hoort dit pad (relatief aan /) bij de uitvoerbare Dovecot-code?"""
    return rel in CODE_FILES or rel.startswith(tuple(t + "/" for t in CODE_TREES))


def code_files(root="/"):
    """Alle bestanden op de plaatsen waar Dovecot-code staat (relatief aan
    /): programma's, bibliotheken en modules, ook in submappen."""
    res = set()
    for t in CODE_TREES:
        base = os.path.join(root, t)
        for dp, dns, fns in os.walk(base):
            for n in fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]:
                res.add(os.path.relpath(os.path.join(dp, n), root))
    for f in CODE_FILES:
        if os.path.lexists(os.path.join(root, f)):
            res.add(f)
    return sorted(res)


def is_elf(path):
    """Gecompileerde code (programma, bibliotheek of module)? Een symlink
    telt als zijn doel. Een onleesbaar bestand telt voor de zekerheid mee."""
    try:
        if not os.path.isfile(path):
            return False
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except (IOError, OSError):
        return True


def _link_to_artifact(path, known, root):
    """Is dit een symlink die uitkomt bij een bestand dat het artifact zelf
    levert? Zo'n koppeling bevat geen eigen code: na de installatie wijst ze
    naar het bestand uit het artifact. Voorbeeld: /usr/bin/dsync -> doveadm,
    achtergebleven van Dovecot 2.3 (Dovecot 2.4 levert die koppeling niet)."""
    if not os.path.islink(path):
        return False
    try:
        rel = os.path.relpath(os.path.realpath(path), os.path.realpath(root))
    except (OSError, ValueError):
        return False
    return rel in known


# Eén afzonderlijk hulpprogramma van DirectAdmin: CustomBuild bouwt
# maildirlock zelf tegen de Dovecot-bibliotheken, en DirectAdmins
# scripts/dovecot_compress.sh roept het aan via `doveadm exec maildirlock`.
# Het telt alleen NIET als vreemde code als het precies dit profiel heeft:
# alleen deze bibliotheken, geen eigen zoekpad, en uit Dovecot uitsluitend de
# functies hieronder. Die functies en de structuur die het programma zelf
# meegeeft (struct dotlock_settings) zijn door geen enkele patch gewijzigd
# (file-dotlock, ioloop, lib-signals, failures, strfuncs, strnum,
# write-full, fd-util); lib_init zet alleen ook een willekeurige hash-seed.
# Zie docs/productie-gereedheid.md, §7 (maildirlock). Elke afwijking (andere
# functie, andere bibliotheek, symlink, schrijfbaar voor anderen, een
# zoekpad buiten /usr/lib64/dovecot) blijft FAIL.
DA_HELPERS = {
    "usr/libexec/dovecot/maildirlock": {
        "needed": ("libdovecot-storage.so.0", "libdovecot.so.0", "libm.so.6", "libdl.so.2", "libc.so.6"),
        "dovecot": ("dec2str", "file_dotlock_create", "file_dotlock_delete", "i_close_fd_path", "i_error",
                    "i_fatal", "io_loop_create", "io_loop_destroy", "io_loop_run", "io_loop_stop", "lib_deinit",
                    "lib_init", "lib_signals_deinit", "lib_signals_init", "lib_signals_set_expected",
                    "lib_signals_set_handler", "str_to_uint", "t_strconcat", "write_full"),
    },
}
_WEAK_OK = ("__gmon_start__", "_ITM_deregisterTMCloneTable", "_ITM_registerTMCloneTable")
_SYSTEM_LIBS = ("libc.so.6", "libm.so.6", "libdl.so.2", "ld-linux-x86-64.so.2")


def da_helper_check(rel, root="/"):
    """Toets een bekend DirectAdmin-hulpprogramma aan zijn profiel.
    Geeft (in orde, toelichting)."""
    prof = DA_HELPERS.get(rel)
    if prof is None:
        return False, "geen bekend hulpprogramma"
    path = os.path.join(root, rel)
    try:
        st = os.lstat(path)
    except OSError as e:
        return False, "niet leesbaar (%s)" % e
    if not stat.S_ISREG(st.st_mode):
        return False, "geen gewoon bestand (bijv. een symlink)"
    if st.st_uid != 0 or st.st_mode & 0o022:
        return False, "niet van root of schrijfbaar voor anderen"
    try:
        info = elfinfo.read(path)
    except (OSError, IOError, elfinfo.ElfError, struct.error) as e:
        return False, "ELF niet te lezen (%s)" % e
    if info["type"] not in (2, 3) or not info["interp"]:
        return False, "geen uitvoerbaar programma"
    # Een zoekpad mag alleen naar de map van de Dovecot-bibliotheken wijzen
    # (daar staan na de installatie die van het artifact); elk ander pad kan
    # andere bibliotheken laden.
    paths = [d for r in info["rpath"] for d in r.split(":") if d]
    bad_paths = [d for d in paths if os.path.normpath(d) not in LIB_DIRS]
    if bad_paths:
        return False, "bibliotheekzoekpad (RPATH/RUNPATH) buiten de Dovecot-map: %s" % ", ".join(bad_paths[:3])
    extra = sorted(set(info["needed"]) - set(prof["needed"]))
    if extra or "libdovecot.so.0" not in info["needed"]:
        return False, "andere bibliotheken: %s" % ", ".join(extra or ["libdovecot.so.0 ontbreekt"])
    bad = []
    for name, weak, lib in info["imports"]:
        if lib is not None:
            if lib not in _SYSTEM_LIBS:
                bad.append("%s (%s)" % (name, lib))
        elif weak:
            if name not in _WEAK_OK:
                bad.append(name)
        elif name not in prof["dovecot"]:
            bad.append(name)
    if bad:
        return False, "gebruikt functies buiten het gecontroleerde profiel: %s" % ", ".join(sorted(bad)[:10])
    used = sorted(n for n, w, l in info["imports"] if l is None and not w)
    return True, "%d Dovecot-functies, alle binnen het gecontroleerde profiel; bibliotheken: %s" % (
        len(used), ", ".join(info["needed"]))


def foreign_code(artifact_files, root="/"):
    """Gecompileerde Dovecot-code op de server die NIET uit het artifact
    komt: (gecompileerd, overig). Beide builds dragen dezelfde ABI-versie,
    terwijl de indeling van interne structuren verschilt; Dovecot laadt een
    module van de andere build dus zonder enige melding. Onze tijdelijke
    bestanden tellen niet mee. Een symlink naar een bestand van het artifact
    is geen vreemde code en valt onder 'overig'; een symlink naar iets
    anders telt als zijn doel."""
    known = set(artifact_files)
    elf, other = [], []
    for rel in code_files(root):
        if rel in known or _TMP_NAME.match(os.path.basename(rel)):
            continue
        path = os.path.join(root, rel)
        if rel in DA_HELPERS and da_helper_check(rel, root)[0]:
            continue
        (elf if is_elf(path) and not _link_to_artifact(path, known, root) else other).append(rel)
    return elf, other


def da_helpers_present(artifact_files, root="/"):
    """Bekende DirectAdmin-hulpprogramma's die op de server staan en niet uit
    het artifact komen, met de uitkomst van hun toets: [(rel, ok, toelichting)]."""
    known = set(artifact_files)
    res = []
    for rel in sorted(DA_HELPERS):
        if rel not in known and os.path.lexists(os.path.join(root, rel)):
            ok, why = da_helper_check(rel, root)
            res.append((rel, ok, why))
    return res


def listening():
    """Luisterende TCP-poorten en unix-sockets van dovecot."""
    ports, sockets = set(), set()
    rc, out, _ = run(["ss", "-H", "-ltnp"], timeout=20)
    for line in out.splitlines():
        if '"dovecot"' in line:
            f = line.split()
            if len(f) >= 4:
                ports.add(int(f[3].rsplit(":", 1)[1]))
    rc, out, _ = run(["ss", "-H", "-lxp"], timeout=20)
    for line in out.splitlines():
        if '"dovecot"' in line:
            for f in line.split():
                if f.startswith("/"):
                    sockets.add(f)
    return sorted(ports), sorted(sockets)


def master_pid():
    for p in ("/run/dovecot/master.pid", "/var/run/dovecot/master.pid"):
        t = read_text(p).strip()
        if t.isdigit() and os.path.exists("/proc/" + t):
            return int(t)
    return None


_PROGRAM = re.compile(r'^/usr/(sbin/dovecot|bin/(doveadm|doveconf|dsync|sievec|sieve-dump|sieve-test|sieve-filter)|'
                      r'libexec/dovecot/.+)$')
_TMP_NAME = re.compile(r'^\.da8new\.[0-9A-Za-z-]+\.')
_LIB_PREFIXES = tuple(d + "/" for d in LIB_DIRS)


def _proc_path(path):
    """Pad uit /proc zonder ' (deleted)' en zonder onze tijdelijke naam.
    Geeft (pad, verouderd): verouderd betekent dat het bestand waarmee het
    proces draait niet meer onder die naam op schijf staat."""
    stale = path.endswith(" (deleted)")
    if stale:
        path = path[:-len(" (deleted)")]
    d, n = os.path.split(path)
    m = _TMP_NAME.match(n)
    if m:
        path, stale = os.path.join(d, n[m.end():]), True
    return path, stale


def dovecot_processes():
    """Alle processen die Dovecot-code uitvoeren: [(pid, programma,
    verouderd)].

    Een proces telt mee als het programma zelf een Dovecot-programma is (ook
    doveadm, doveconf, dsync en de Sieve-opdrachten, die buiten de service om
    draaien) of als het een bibliotheek of module uit de Dovecot-map heeft
    geladen. 'verouderd': het programma of een geladen Dovecot-bibliotheek
    staat niet meer op schijf (vervangen of verwijderd terwijl het draaide)."""
    res = []
    me = os.getpid()
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == me:
            continue
        try:
            exe = os.readlink("/proc/%s/exe" % pid)
        except OSError:
            continue
        path, stale = _proc_path(exe)
        ours = bool(_PROGRAM.match(path))
        try:
            with open("/proc/%s/maps" % pid, "rb") as f:
                maps = f.read().decode("utf-8", "replace")
        except (IOError, OSError):
            maps = ""
        for line in maps.splitlines():
            i = line.find("/")
            if i < 0 or not line.startswith(_LIB_PREFIXES, i):
                continue
            ours = True
            if _proc_path(line[i:])[1]:
                stale = True
        if ours:
            res.append((int(pid), path, stale))
    return res


def is_command(prog):
    """Losse opdracht (doveadm, doveconf, dsync, sieve-*) in plaats van een
    proces van de service."""
    return prog.startswith("/usr/bin/")


def service_processes(procs=None):
    """Dovecot-processen zonder de losse opdrachten."""
    return [p for p in (dovecot_processes() if procs is None else procs) if not is_command(p[1])]


def _ppid(pid):
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            return int(f.read().decode("utf-8", "replace").rsplit(")", 1)[1].split()[1])
    except (IOError, OSError, ValueError, IndexError):
        return None


def standalone_processes(procs=None):
    """Dovecot-processen die niet bij de service horen (geen nakomeling van
    het masterproces), bijvoorbeeld een doveadm- of dsync-opdracht uit cron
    of van een beheerder. 'systemctl stop dovecot' stopt die niet."""
    master = master_pid()
    res = []
    for pid, prog, stale in (dovecot_processes() if procs is None else procs):
        p, hops = pid, 0
        while p not in (None, 0, 1, master) and hops < 64:
            p, hops = _ppid(p), hops + 1
        if master is None or p != master:
            res.append((pid, prog, stale))
    return res


def describe_processes(procs, limit=8):
    """Korte, niet-gevoelige omschrijving: programmanaam en pid."""
    out = ["%s (pid %d%s)" % (os.path.basename(prog), pid, ", verouderd" if stale else "")
           for pid, prog, stale in procs[:limit]]
    if len(procs) > limit:
        out.append("en %d andere" % (len(procs) - limit))
    return ", ".join(out)


# ---------------------------------------------------------------------------
# DirectAdmin en CustomBuild

DA_OPTION_KEYS = (
    "dovecot", "dovecot_conf", "pigeonhole", "dovecot_fts", "exim", "eximconf", "eximconf_release",
    "roundcube", "webserver", "php1_release", "php1_mode", "mysql", "mysql_inst", "mariadb",
    "clamav", "clamav_exim", "spamd", "spamassassin_utils", "easy_spam_fighter", "blockcracking",
    "cron", "cron_frequency", "updates", "webapps_updates", "da_autoupdate", "mail_sni",
)


def da_version():
    binary = DA_DIR + "/directadmin"
    if not os.path.exists(binary):
        return None
    for arg in ("version", "v"):
        rc, out, err = run([binary, arg], timeout=20)
        m = re.search(r'\b(1\.\d{2,3}(?:\.\d+)?)\b', out + " " + err)
        if m:
            return m.group(1)
    return "onbekend"


def da_options():
    """Alleen de toegestane, niet-gevoelige sleutels uit options.conf."""
    res = {}
    for line in read_text(CB_DIR + "/options.conf").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            k = k.strip()
            if k in DA_OPTION_KEYS:
                res[k] = v.strip()
    return res


def da_versions(fname):
    res = {}
    for line in read_text(os.path.join(CB_DIR, fname)).splitlines():
        p = line.strip().split(":")
        if len(p) >= 2 and p[0] in ("dovecot", "pigeonhole", "exim", "roundcubemail", "xapian-core"):
            res[p[0]] = p[1]
    return res


def custom_overrides():
    d = os.path.join(CB_DIR, "custom", "dovecot")
    res = []
    for dp, _, fns in os.walk(d):
        for fn in fns:
            res.append(os.path.relpath(os.path.join(dp, fn), CB_DIR))
    return sorted(res)


def custombuild_cache():
    res = []
    d = os.path.join(CB_DIR, "cache")
    try:
        for fn in os.listdir(d):
            if fn.startswith(("dovecot-2.", "dovecot-pigeonhole-", "pigeonhole-")):
                res.append(fn)
    except OSError:
        pass
    return sorted(res)


SOURCE_ARCHIVE_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]*\.tar\.(gz|bz2|xz)$')


def source_archives(expected):
    """De bronarchieven in de cache van CustomBuild, vergeleken met de
    SHA-256 van de ondertekende releases waaruit het artifact is gebouwd
    ('bronarchieven' in artifact.json: naam -> SHA-256). Alleen lezen.

    Geeft een lijst (naam, toestand, gevonden SHA-256). De toestand is
    'gelijk', 'afwijkend', 'ontbreekt' of 'onleesbaar'."""
    res = []
    for name in sorted(expected or {}):
        if not SOURCE_ARCHIVE_NAME.match(name):
            continue
        path = os.path.join(CB_DIR, "cache", name)
        if not os.path.isfile(path):
            res.append((name, "ontbreekt", None))
            continue
        try:
            got = sha256_file(path)
        except (IOError, OSError):
            res.append((name, "onleesbaar", None))
            continue
        res.append((name, "gelijk" if got == str(expected[name]).lower() else "afwijkend", got))
    return res


def custombuild_activity(exclude_pids=()):
    """Processen die op een lopende CustomBuild-build wijzen."""
    hits = []
    me = set(exclude_pids) | {os.getpid(), os.getppid()}
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) in me:
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except (IOError, OSError):
            continue
        try:
            cwd = os.readlink("/proc/%s/cwd" % pid)
        except OSError:
            cwd = ""
        if not cmd:
            continue
        if (re.search(r'(^|/)(da|directadmin)\s+build\b', cmd) or "/custombuild/build" in cmd
                or cwd.startswith(CB_DIR)):
            hits.append("pid %s: %s" % (pid, cmd[:120]))
    queue = read_text(DA_DIR + "/data/task.queue")
    for line in queue.splitlines():
        if re.search(r'custombuild|action=build|build_', line, re.I):
            hits.append("DirectAdmin-takenwachtrij: build-taak gepland")
            break
    return hits


# ---------------------------------------------------------------------------
# Exim, Roundcube, systemd, SELinux, schijfruimte

def exim_info():
    exim = which("exim") or ("/usr/sbin/exim" if os.path.exists("/usr/sbin/exim") else None)
    info = {"binary": exim}
    if not exim:
        return info
    rc, out, err = run([exim, "-bV"], timeout=30)
    m = re.search(r'Exim version (\S+)', out)
    info["version"] = m.group(1) if m else None
    conf = "/etc/exim.conf"
    m = re.search(r'Configuration file(?: search path)? is (\S+)', out)
    if m and os.path.exists(m.group(1)):
        conf = m.group(1)
    text = read_text(conf)
    info["config"] = conf if text else None
    info["lmtp_transport"] = bool(re.search(r'(?m)^\s*driver\s*=\s*lmtp\b', text))
    info["lmtp_sockets"] = sorted(set(re.findall(r'(?m)^\s*socket\s*=\s*(\S+)', text)))
    info["dovecot_auth"] = bool(re.search(r'(?m)^\s*driver\s*=\s*dovecot\b', text))
    info["dovecot_lda"] = "dovecot-lda" in text
    rc, out, err = run([exim, "-bpc"], timeout=30)
    info["queue"] = int(out.strip()) if rc == 0 and out.strip().isdigit() else None
    return info


def roundcube_info():
    for d in ("/var/www/html/roundcube", "/var/www/roundcube", "/var/www/html/webmail"):
        ini = os.path.join(d, "program/include/iniset.php")
        if os.path.exists(ini):
            m = re.search(r"RCMAIL_VERSION'\s*,\s*'([^']+)'", read_text(ini))
            conf = read_text(os.path.join(d, "config/config.inc.php"))
            plugins = []
            m2 = re.search(r"\$config\['plugins'\]\s*=\s*(?:array\(|\[)(.*?)(?:\)|\])\s*;", conf, re.S)
            if m2:
                plugins = re.findall(r"['\"]([\w-]+)['\"]", m2.group(1))
            ms = {}
            for k in ("managesieve_host", "managesieve_port", "managesieve_usetls"):
                m3 = re.search(r"\$config\['%s'\]\s*=\s*([^;]+);" % k, conf)
                if m3:
                    ms[k] = m3.group(1).strip()
            imap = re.search(r"\$config\['(?:imap_host|default_host)'\]\s*=\s*([^;]+);", conf)
            return {"dir": d, "version": m.group(1) if m else None, "plugins": plugins,
                    "managesieve": ms, "imap_host": imap.group(1).strip() if imap else None}
    return None


def unit_info(name):
    props = "Id,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,ExecStart,MainPID,Type"
    rc, out, _ = run(["systemctl", "show", name, "-p", props], timeout=20)
    res = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            res[k] = v
    return res


def selinux_mode():
    rc, out, _ = run(["getenforce"], timeout=10)
    if rc == 0 and out.strip():
        return out.strip()
    t = read_text("/sys/fs/selinux/enforce").strip()
    if t == "1":
        return "Enforcing"
    if t == "0":
        return "Permissive"
    return "Disabled"


def free_bytes(path):
    """(vrije bytes, vrije inodes, bestaand pad). Bestandssystemen zonder
    vaste inodetabel (bijv. btrfs) melden 0 inodes; die tellen als onbeperkt."""
    while path and not os.path.exists(path):
        path = os.path.dirname(path)
    st = os.statvfs(path or "/")
    inodes = st.f_favail if st.f_files else 2 ** 31
    return st.f_bavail * st.f_frsize, inodes, path or "/"


def same_fs(a, b):
    def dev(p):
        while p and not os.path.exists(p):
            p = os.path.dirname(p)
        return os.stat(p or "/").st_dev
    return dev(a) == dev(b)


def security_measures(entries):
    res = []

    def first(key, path=None):
        v = setting(entries, key, path)
        return v[0] if v else None

    for k in ("auth_cache_size", "auth_mechanisms", "auth_allow_cleartext", "ssl", "ssl_min_protocol",
              "auth_failure_delay", "mail_max_userip_connections", "login_trusted_networks"):
        v = first(k)
        if v is not None:
            res.append("%s = %s" % (k, v))
    for p, k, v in entries:
        if p and p[0] in ("service imap-login", "service pop3-login", "service imap",
                          "service managesieve-login") and k in (
                "restart_request_count", "client_limit", "process_limit", "service_count"):
            res.append("%s: %s = %s" % (p[0], k, v))
    fw = []
    if os.path.exists("/etc/csf/csf.conf"):
        fw.append("CSF/LFD")
    rc, out, _ = run(["systemctl", "is-active", "firewalld", "fail2ban", "lfd", "csf"], timeout=20)
    for name, st in zip(("firewalld", "fail2ban", "lfd", "csf"), out.split()):
        if st == "active":
            fw.append(name)
    if fw:
        res.append("firewall/blokkering: " + ", ".join(sorted(set(fw))))
    da_conf = read_text(DA_DIR + "/conf/directadmin.conf")
    m = re.search(r'(?m)^brute_force_log_scanner=(\d+)', da_conf)
    if m:
        res.append("DirectAdmin brute-force-monitor: %s" % ("aan" if m.group(1) != "0" else "uit"))
    return res
