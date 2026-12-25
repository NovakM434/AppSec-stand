"""Stored XSS: уязвимый бэкенд. Сохраняет ввод как есть и отдаёт в шаблон, где экранирование отключено."""
import re
from flask import request
from state import box


def comment(v):
    if request.method == "POST" and v.get("text"):
        box("v", "comment").append(v["text"])
    return dict(items=box("v", "comment"))


def username(v):
    if request.method == "POST" and v.get("username"):
        box("v", "username").append((v["username"], v.get("email", "")))
    return dict(rows=box("v", "username"))


def avatar(v):
    if request.method == "POST" and v.get("url"):
        box("v", "avatar").append(v["url"])
    return dict(urls=box("v", "avatar"))


def rich_text(v):
    if request.method == "POST" and v.get("text"):
        box("v", "rich_text").append(re.sub(r"<script", "", v["text"]))     # наивный фильтр
    return dict(items=box("v", "rich_text"))


def json_script(v):
    if request.method == "POST" and v.get("bio"):
        box("v", "json_script").append(v["bio"])
    items = box("v", "json_script")
    return dict(bio=items[-1] if items else "")
