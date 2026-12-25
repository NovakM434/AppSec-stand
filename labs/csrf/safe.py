"""CSRF: безопасный бэкенд. Только POST, проверка Origin и CSRF-токена, привязанного к сессии."""
from urllib.parse import urlparse
from flask import request
from state import USERS, current_user, dumps
from labs.csrf.common import BALANCES, ITEMS, token_ok

DENY = dict(out="403 Forbidden: CSRF-проверка не пройдена", status=403)


def update_email(v):
    if request.method != "POST":                              # 1. изменения только через POST
        return dict(out="405 Method Not Allowed", status=405, headers={"Allow": "POST"})
    origin = request.headers.get("Origin") or request.headers.get("Referer", "")
    if origin and urlparse(origin).netloc != request.host:    # 2. запрос должен идти с нашего сайта
        return DENY
    if not token_ok(v.get("csrf_token")):                     # 3. токен сессии совпадает с присланным
        return DENY
    user = current_user()
    USERS[user["id"]]["email"] = v.get("email", "")
    return dict(out="Email обновлён:\n" + dumps(USERS[user["id"]]))


def transfer(v):
    if request.method != "POST":                              # 1. изменения только через POST
        return dict(out="405 Method Not Allowed", status=405, headers={"Allow": "POST"})
    origin = request.headers.get("Origin") or request.headers.get("Referer", "")
    if origin and urlparse(origin).netloc != request.host:    # 2. запрос должен идти с нашего сайта
        return DENY
    if not token_ok(v.get("csrf_token")):                     # 3. токен сессии совпадает с присланным
        return DENY
    user = current_user()
    to = int(v.get("to", "0") or 0)
    amount = int(v.get("amount", "0") or 0)
    if to not in BALANCES or amount <= 0 or BALANCES[user["id"]] < amount:
        return dict(out="400: неверные параметры перевода", status=400)
    BALANCES[user["id"]] -= amount
    BALANCES[to] += amount
    return dict(out=f"Переведено {amount} пользователю {to}.\nБаланс: {BALANCES[user['id']]}")


def delete_item(v):
    if request.method != "POST":                              # 1. изменения только через POST
        return dict(out="405 Method Not Allowed", status=405, headers={"Allow": "POST"})
    origin = request.headers.get("Origin") or request.headers.get("Referer", "")
    if origin and urlparse(origin).netloc != request.host:    # 2. запрос должен идти с нашего сайта
        return DENY
    if not token_ok(v.get("csrf_token")):                     # 3. токен сессии совпадает с присланным
        return DENY
    user = current_user()
    item = ITEMS.get(int(v.get("id", "0") or 0))
    if not item or item["owner"] != user["id"]:
        return dict(out="404 Not Found", status=404)
    del ITEMS[item["id"]]
    return dict(out=f"Запись {item['id']} удалена.")
