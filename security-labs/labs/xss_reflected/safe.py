"""Reflected XSS: безопасный бэкенд. Валидация там, где нужна, и CSP. Экранирование выполняет шаблон."""
from urllib.parse import urlparse


def html_body(v):
    return dict(q=v.get("q", ""), csp=True)


def attribute(v):
    return dict(name=v.get("name", ""), csp=True)


def href(v):
    url = v.get("url", "")
    if urlparse(url).scheme not in ("http", "https"):    # белый список схем: javascript:, data: и т.п. отбрасываются
        url = "#"
    return dict(url=url, csp=True)


def js_string(v):
    return dict(name=v.get("name", ""))                  # inline-скрипт нужен, поэтому защищаемся через tojson в шаблоне


def blacklist(v):
    return dict(q=v.get("q", ""), csp=True)              # никакой фильтрации: просто экранируем вывод
