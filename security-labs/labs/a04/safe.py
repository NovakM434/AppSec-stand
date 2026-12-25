"""Крипто: безопасный бэкенд. Соль и медленный хэш, сильные секреты, строгая проверка JWT."""
import json, hmac, hashlib, secrets
from flask import request
from state import dumps, RESET_TOKENS
from labs.a04.common import PW, SALTS, PBK_ITER, CARD, LOGINS, SAFE_SECRET, b64d, hs256


def weak_hash(v):
    dump = {u: f"pbkdf2_sha256${PBK_ITER}${SALTS[u].hex()}${hashlib.pbkdf2_hmac('sha256', p.encode(), SALTS[u], PBK_ITER).hex()}"
            for u, p in PW.items()}
    return dict(out="Дамп БД:\n" + dumps(dump) + "\n\nПоиск по готовым хэшам не работает: у каждого пользователя своя соль, "
                f"и каждую догадку нужно считать отдельно ({PBK_ITER} итераций).")


def jwt(v):
    tok = v.get("token", "").strip()
    try:
        h, p, s = tok.split(".")
        header, payload = json.loads(b64d(h)), json.loads(b64d(p))
    except Exception:
        return dict(out="Невалидный токен", status=400)
    valid = header.get("alg") == "HS256" and hmac.compare_digest(hs256(h + "." + p, SAFE_SECRET), s)   # alg фиксирован, ключ случайный
    admin = valid and payload.get("role") == "admin"
    return dict(out=f"Подпись верна: {valid}\nЗаголовок: {dumps(header)}\nДанные: {dumps(payload)}\n\nДоступ к админке: {'ДА' if admin else 'нет'}",
                status=200 if valid else 401)


def reset_token(v):
    u, tok = v.get("username", ""), v.get("token", "").strip()
    if u not in PW:
        return dict(out="Пользователь не найден", status=404)
    if not tok:
        RESET_TOKENS[u] = secrets.token_urlsafe(16)                            # случайный токен
        return dict(out="Ссылка для сброса отправлена на email. Токен вам не показывается.")
    expected = RESET_TOKENS.get(u, "")
    if expected and hmac.compare_digest(expected, tok):
        return dict(out=f"Пароль пользователя {u} изменён (симуляция).")
    return dict(out="Неверный токен", status=403)


def weak_crypto(v):
    tok = "tok_" + hmac.new(SAFE_SECRET.encode(), CARD.encode(), hashlib.sha256).hexdigest()[:12]
    return dict(out=dumps({"card_token": tok, "last4": CARD[-4:]}) + "\n\nПолный номер карты в БД не хранится, расшифровывать нечего.")


def cookie(v):
    if request.method != "POST":                                               # пароль не должен попадать в URL
        return dict(out="405: вход принимается только через POST", status=405)
    u, p = v.get("username", ""), v.get("password", "")
    if LOGINS.get(u) != p:
        return dict(out="Неверный логин или пароль", status=401)
    val = secrets.token_hex(16)
    return dict(out=f"Вход выполнен.\n\nSet-Cookie: session={val}; HttpOnly; Secure; SameSite=Strict\n\nURL запроса: {request.full_path}",
                cookie=("session", val, dict(httponly=True, secure=True, samesite="Strict")))
