"""Reflected XSS: уязвимый бэкенд. Данные отдаются в шаблон как есть, а шаблон отключает экранирование."""
import re


def html_body(v):
    return dict(q=v.get("q", ""))


def attribute(v):
    return dict(name=v.get("name", ""))


def href(v):
    return dict(url=v.get("url", ""))


def js_string(v):
    return dict(name=v.get("name", ""))


def blacklist(v):
    q = re.sub(r"<script.*?>.*?</script>", "", v.get("q", ""), flags=re.I | re.S)   # чёрный список
    return dict(q=q)
