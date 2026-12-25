"""Подготовка данных для страницы примера: исходники и diff между уязвимой и безопасной версией."""
import os, difflib, inspect

BASE = os.path.dirname(os.path.abspath(__file__))


def diff_lines(a, b):
    out = []
    for line in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=200):
        if line.startswith(("---", "+++", "@@")):
            continue
        kind = "add" if line.startswith("+") else "del" if line.startswith("-") else "ctx"
        out.append((kind, line[1:]))
    return out


def read_template(lab, mode, name):
    with open(os.path.join(BASE, "labs", lab, "templates", mode, name + ".html"), encoding="utf-8") as f:
        return f.read().rstrip("\n")


def code_context(L, lab, name):
    vsrc = inspect.getsource(getattr(L["vulnerable"], name)).rstrip("\n")
    ssrc = inspect.getsource(getattr(L["safe"], name)).rstrip("\n")
    vt, st = read_template(lab, "vulnerable", name), read_template(lab, "safe", name)
    return dict(vuln_src=vsrc, vuln_tpl=vt, backend_diff=diff_lines(vsrc, ssrc),
                template_diff=diff_lines(vt, st) if vt != st else None)
