"""Крипто: уязвимый бэкенд. Слабая или неверно применённая криптография."""
import json, hmac, hashlib, secrets
from flask import request
from state import dumps
from labs.a04.common import PW, CARD, XOR_KEY, LOGINS, WEAK_SECRET, b64d, hs256


def weak_hash(v):
    words = [w.strip() for w in v.get("wordlist", "").split(",") if w.strip()]
    dump = {u: hashlib.md5(p.encode()).hexdigest() for u, p in PW.items()}     # MD5 без соли
    table = {hashlib.md5(w.encode()).hexdigest(): w for w in words}
    found = {u: table[h] for u, h in dump.items() if h in table}
    return dict(out="Дамп БД:\n" + dumps(dump) + "\n\nВзломано по словарю:\n" + dumps(found))


def jwt(v):
    tok = v.get("token", "").strip()
    try:
        h, p, s = tok.split(".")
        header, payload = json.loads(b64d(h)), json.loads(b64d(p))
    except Exception:
        return dict(out="Невалидный токен", status=400)
    alg = header.get("alg")
    if alg == "none":                                                          # подпись не проверяется
        valid = True
    elif alg == "HS256":
        valid = hmac.compare_digest(hs256(h + "." + p, WEAK_SECRET), s)        # слабый ключ "secret"
    else:
        valid = False
    admin = valid and payload.get("role") == "admin"
    return dict(out=f"Подпись верна: {valid}\nЗаголовок: {dumps(header)}\nДанные: {dumps(payload)}\n\nДоступ к админке: {'ДА' if admin else 'нет'}",
                status=200 if valid else 401)


def reset_token(v):
    u, tok = v.get("username", ""), v.get("token", "").strip()
    if u not in PW:
        return dict(out="Пользователь не найден", status=404)
    if not tok:
        return dict(out="Ссылка для сброса отправлена на email. Токен вам не показывается.")
    if hmac.compare_digest(hashlib.md5(u.encode()).hexdigest(), tok):          # токен вычисляется из имени
        return dict(out=f"Пароль пользователя {u} изменён (симуляция).")
    return dict(out="Неверный токен", status=403)


def weak_crypto(v):
    ct = bytes(ord(c) ^ XOR_KEY for c in CARD)                                 # XOR одним байтом
    try:
        k = int(v.get("key", "0"), 16) & 0xFF
    except ValueError:
        k = 0
    pt = "".join(chr(b ^ k) for b in ct)
    return dict(out=f"Шифртекст в БД: {ct.hex()}\nПопытка с ключом {k:02x}: {pt!r}" + ("\n\nКлюч подобран!" if pt.isdigit() else ""))


def cookie(v):
    u, p = v.get("username", ""), v.get("password", "")
    if LOGINS.get(u) != p:                                                     # GET тоже принимается, пароль в URL
        return dict(out="Неверный логин или пароль", status=401)
    val = secrets.token_hex(16)
    return dict(out=f"Вход выполнен.\n\nSet-Cookie: session={val}\n\nURL запроса: {request.full_path}", cookie=("session", val, {}))
