"""Реестр тем. У каждой темы: __init__.py (описание), vulnerable.py, safe.py и templates/."""
import importlib

GROUPS = {
    "xss": ("XSS", ["xss_reflected", "xss_stored", "xss_dom"]),
    "sqli": ("SQL Injection", ["sqli"]),
    "a01": ("A01 Broken Access Control", ["a01_idor", "a01_access", "a01_path", "csrf"]),
    "a02": ("A02 Security Misconfiguration", ["a02_config", "a02_integrations"]),
    "a04": ("A04 Cryptographic Failures", ["a04"]),
}

LABS = {}
for _slug, (_title, _keys) in GROUPS.items():
    for key in _keys:
        pkg = importlib.import_module(f"labs.{key}")
        LABS[key] = dict(
            info=pkg.INFO, examples=pkg.EXAMPLES,
            patterns=getattr(pkg, "PATTERNS", []), tips=getattr(pkg, "TIPS", []), snippets=getattr(pkg, "SNIPPETS", []),
            group=_slug,
            vulnerable=importlib.import_module(f"labs.{key}.vulnerable"),
            safe=importlib.import_module(f"labs.{key}.safe"),
        )
