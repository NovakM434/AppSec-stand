"""Stored XSS: безопасный бэкенд. Валидация при сохранении, экранирование и санитайзинг при выводе."""
import html
from urllib.parse import urlparse
from flask import request
from state import box

ALLOWED = ("<b>", "</b>", "<i>", "</i>")


def comment(v):
    if request.method == "POST" and v.get("text"):
        box("s", "comment").append(v["text"])
    return dict(items=box("s", "comment"), csp=True)


def username(v):
    name = v.get("username", "")
    if request.method == "POST" and name:
        if len(name) <= 32 and name.replace("_", "").replace("-", "").isalnum():   # валидация при сохранении
            box("s", "username").append((name, v.get("email", "")))
    return dict(rows=box("s", "username"), csp=True)


def avatar(v):
    url = v.get("url", "")
    if request.method == "POST" and urlparse(url).scheme in ("http", "https"):     # белый список схем
        box("s", "avatar").append(url)
    return dict(urls=box("s", "avatar"), csp=True)


def rich_text(v):
    if request.method == "POST" and v.get("text"):
        clean = html.escape(v["text"])                       # 1) экранируем всё
        for tag in ALLOWED:                                  # 2) возвращаем только разрешённые теги
            clean = clean.replace(html.escape(tag), tag)
        box("s", "rich_text").append(clean)
    return dict(items=box("s", "rich_text"), csp=True)


def json_script(v):
    if request.method == "POST" and v.get("bio"):
        box("s", "json_script").append(v["bio"])
    items = box("s", "json_script")
    return dict(bio=items[-1] if items else "")
