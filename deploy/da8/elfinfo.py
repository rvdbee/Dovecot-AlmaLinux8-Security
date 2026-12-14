# -*- coding: utf-8 -*-
"""Minimale, alleen-lezende ELF-lezer (64-bit little-endian, x86_64).

Leest uit de sectiekoppen van een programma: de benodigde bibliotheken
(DT_NEEDED), RPATH/RUNPATH, en de ongedefinieerde dynamische symbolen met de
bibliotheek waaruit hun versie komt (bijv. libc.so.6 voor GLIBC_2.2.5).
Dovecot gebruikt geen symboolversies; een import zonder versie kan dus uit
een Dovecot-bibliotheek komen. Er wordt niets uitgevoerd (geen ldd of
objdump nodig) en de lezer werkt onder Python 3.6."""
import struct

SHT_DYNSYM = 11
SHT_DYNAMIC = 6
SHT_GNU_VERSYM = 0x6fffffff
SHT_GNU_VERNEED = 0x6ffffffe
DT_NEEDED, DT_RPATH, DT_RUNPATH = 1, 15, 29
SHN_UNDEF = 0
STB_WEAK = 2
STT_FUNC, STT_NOTYPE = 2, 0


class ElfError(Exception):
    pass


def _cstr(data, off):
    end = data.find(b"\0", off)
    if end < 0:
        raise ElfError("ongeldige stringtabel")
    return data[off:end].decode("ascii", "replace")


def read(path, max_size=64 * 1024 * 1024):
    """Geeft een dict met type, interp (bool), needed, rpath, imports.
    imports: lijst van (naam, zwak, versiebibliotheek of None)."""
    with open(path, "rb") as f:
        data = f.read(max_size + 1)
    if len(data) > max_size:
        raise ElfError("bestand te groot")
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ElfError("geen ELF-bestand")
    if data[4] != 2 or data[5] != 1:
        raise ElfError("geen 64-bit little-endian ELF")
    (e_type, e_machine, _v, _entry, e_phoff, e_shoff, _fl, _eh, e_phentsize, e_phnum,
     e_shentsize, e_shnum, _shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    if e_machine != 62:
        raise ElfError("geen x86_64")
    if not e_shoff or e_shentsize != 64 or e_shoff + e_shnum * 64 > len(data):
        raise ElfError("geen of ongeldige sectiekoppen")
    interp = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 4 > len(data):
            raise ElfError("ongeldige programmakoppen")
        if struct.unpack_from("<I", data, off)[0] == 3:  # PT_INTERP
            interp = True

    secs = []
    for i in range(e_shnum):
        (_name, typ, _flags, _addr, off, size, link, _info, _align, entsize) = \
            struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * 64)
        if typ and off + size > len(data):
            raise ElfError("sectie buiten het bestand")
        secs.append((typ, off, size, link, entsize))

    def strtab(idx):
        if idx >= len(secs):
            raise ElfError("ongeldige stringtabel")
        _t, off, size, _l, _e = secs[idx]
        return data[off:off + size]

    needed, rpath = [], []
    for typ, off, size, link, _e in secs:
        if typ != SHT_DYNAMIC:
            continue
        strs = strtab(link)
        for j in range(size // 16):
            tag, val = struct.unpack_from("<qQ", data, off + j * 16)
            if tag == 0:
                break
            if tag == DT_NEEDED:
                needed.append(_cstr(strs, val))
            elif tag in (DT_RPATH, DT_RUNPATH):
                rpath.append(_cstr(strs, val))

    dynsym = [s for s in secs if s[0] == SHT_DYNSYM]
    if len(dynsym) != 1:
        raise ElfError("geen (of meer dan één) dynamische symbooltabel")
    _t, doff, dsize, dlink, _e = dynsym[0]
    dstr = strtab(dlink)
    nsym = dsize // 24

    # Versie-index -> bibliotheek (uit .gnu.version_r).
    ver_lib = {}
    for typ, off, size, link, _e in secs:
        if typ != SHT_GNU_VERNEED:
            continue
        strs = strtab(link)
        p = off
        while True:
            _ver, cnt, vn_file, vn_aux, vn_next = struct.unpack_from("<HHIII", data, p)
            lib = _cstr(strs, vn_file)
            a = p + vn_aux
            for _k in range(cnt):
                _hash, _flags, other, _name, vna_next = struct.unpack_from("<IHHII", data, a)
                ver_lib[other & 0x7fff] = lib
                if not vna_next:
                    break
                a += vna_next
            if not vn_next:
                break
            p += vn_next
    versym = None
    for typ, off, size, _l, _e in secs:
        if typ == SHT_GNU_VERSYM:
            versym = [struct.unpack_from("<H", data, off + 2 * k)[0] & 0x7fff for k in range(size // 2)]

    imports = []
    for k in range(1, nsym):
        st_name, st_info, _other, st_shndx, _val, _size = struct.unpack_from("<IBBHQQ", data, doff + k * 24)
        if st_shndx != SHN_UNDEF:
            continue
        name = _cstr(dstr, st_name)
        if not name:
            continue
        lib = ver_lib.get(versym[k]) if versym and k < len(versym) else None
        imports.append((name, (st_info >> 4) == STB_WEAK, lib))
    return {"type": e_type, "interp": interp, "needed": needed, "rpath": rpath, "imports": imports}
