# -*- coding: utf-8 -*-
"""Statische controle van de testprogramma's die hun stappen op moduleniveau
uitvoeren (tests/vm, tests/stability, tests/functional).

Zo'n programma draait in de VM of in een container, lang nadat de build is
begonnen. Een fout die Python pas tijdens de run ziet, kost dan een hele run
en laat de server in de test halverwege een scenario achter. Twee soorten
zijn vooraf te vinden:

1. het bestand compileert niet met de Python van AlmaLinux 8
   (platform-python 3.6), waar deze programma's mee draaien;
2. een aanroep op moduleniveau gebruikt, rechtstreeks of via andere
   functies, een functie of variabele die pas verderop in het bestand wordt
   gedefinieerd. Dat geeft een NameError op het moment van de aanroep.

Gebruik: platform-python -I -B check_drivers.py <bestand>...
Voert eerst een zelftest uit: de controle moet de bekende fout herkennen."""
import ast
import sys


def module_names(tree):
    """Definities en eerste toekenningen op moduleniveau: ({naam: knoop},
    {naam: regel})."""
    defs, assigns = {}, {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            defs[node.name] = node
            continue
        for sub in ast.walk(node):
            if isinstance(sub, (ast.FunctionDef, ast.ClassDef)):
                defs.setdefault(sub.name, sub)
            elif isinstance(sub, ast.Assign):
                for target in sub.targets:
                    for n in ast.walk(target):
                        if isinstance(n, ast.Name):
                            assigns.setdefault(n.id, sub.lineno)
    return defs, assigns


def globals_used(fn):
    """Namen die een functie of klasse leest zonder ze zelf te binden."""
    local, declared = set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            local.add(n.id)
        elif isinstance(n, ast.arg):
            local.add(n.arg)
        elif isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n is not fn:
            local.add(n.name)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            local.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                local.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, ast.Global):
            declared.update(n.names)
    local -= declared
    return set(n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)) - local


def check_source(src, name):
    """Geeft (aantal gecontroleerde aanroepen, [meldingen])."""
    tree = compile(src, name, "exec", ast.PyCF_ONLY_AST)
    compile(src, name, "exec")
    defs, assigns = module_names(tree)

    def closure(g, seen):
        if g in seen or g not in defs:
            return
        seen.add(g)
        for n in globals_used(defs[g]):
            closure(n, seen)

    calls, problems = 0, []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            continue
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            used = set()
            for part in list(sub.args) + [k.value for k in sub.keywords] + [sub.func]:
                for n in ast.walk(part):
                    if isinstance(n, ast.Name):
                        closure(n.id, used)
            if used:
                calls += 1
            # 'used' bevat elke functie en klasse die deze aanroep kan bereiken.
            for u in sorted(used):
                if defs[u].lineno > sub.lineno:
                    problems.append("%s:%d: gebruikt %s(), pas gedefinieerd op regel %d" % (
                        name, sub.lineno, u, defs[u].lineno))
                for g in sorted(globals_used(defs[u])):
                    if g not in defs and assigns.get(g, 0) > sub.lineno:
                        problems.append("%s:%d: gebruikt %s(), die de variabele %s nodig heeft; pas toegekend op "
                                        "regel %d" % (name, sub.lineno, u, g, assigns[g]))
    return calls, sorted(set(problems))


SELFTEST = [
    # (naam, bron, aantal verwachte meldingen)
    ("te-laat-via-hulpfunctie",
     "def controle():\n    return hulp()\n\n\ndef scenario():\n    controle()\n\n\nstart(scenario)\n\n\n"
     "def hulp():\n    return 1\n", 1),
    ("te-laat-rechtstreeks", "stap(later)\n\n\ndef later():\n    pass\n", 1),
    ("variabele-te-laat", "def f():\n    return WAARDE\n\n\nf()\nWAARDE = 1\n", 1),
    ("goed", "WAARDE = 1\n\n\ndef hulp():\n    return WAARDE\n\n\ndef scenario():\n    lokaal = hulp()\n"
     "    return lokaal\n\n\nstart(scenario)\n", 0),
    ("lokale-naam-is-geen-globale", "def f():\n    later = 1\n    return later\n\n\nf()\nlater = 2\n", 0),
]


def selftest():
    bad = []
    for name, src, want in SELFTEST:
        got = check_source(src, "<zelftest %s>" % name)[1]
        if len(got) != want:
            bad.append("%s: %d meldingen, verwacht %d (%s)" % (name, len(got), want, got))
    return bad


def main(paths):
    bad = selftest()
    if bad:
        print("ZELFTEST MISLUKT:\n  " + "\n  ".join(bad))
        return 2
    print("zelftest: %d gevallen in orde (Python %s)" % (len(SELFTEST), sys.version.split()[0]))
    failed = 0
    for path in paths:
        try:
            with open(path, encoding="utf-8") as f:
                calls, problems = check_source(f.read(), path)
        except SyntaxError as e:
            print("%s:%s: compileert niet met Python %s: %s" % (path, e.lineno, sys.version.split()[0], e.msg))
            failed += 1
            continue
        print("%s: %d aanroepen op moduleniveau gecontroleerd, %d problemen" % (path, calls, len(problems)))
        for p in problems:
            print("  " + p)
        failed += bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
