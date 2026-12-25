"""Конфигурация: уязвимый бэкенд. Небезопасные настройки по умолчанию."""
import traceback
from state import USERS, DB, dumps
from labs.a02_config.common import DEFAULT_CREDS, WEB


def default_creds(v):
    cred = (v.get("username", ""), v.get("password", ""))
    if cred in DEFAULT_CREDS:                                                  # заводские пароли работают
        return dict(out=f"Вход выполнен как {cred[0]} (администратор)!\n\n" + dumps(USERS[1]))
    return dict(out="Неверный логин или пароль", status=401)


def debug(v):
    try:
        return dict(out=f"Заказ #{100 // int(v.get('id', '1'))}")
    except Exception:
        cfg = {"DEBUG": True, "DB_PATH": DB, "SECRET_KEY": "dev-secret-key", "DB_PASSWORD": "Pr0d_Passw0rd!"}
        return dict(out=traceback.format_exc() + "\nКонфигурация:\n" + dumps(cfg), status=500)    # утечка деталей


def dir_listing(v):
    d = v.get("path", "/")
    names = [p for p in WEB if p.startswith(d)]                                # листинг включён
    return dict(out=f"Index of {d}\n" + "\n".join(names)) if names else dict(out="404 Not Found", status=404)


def sensitive_files(v):
    p = v.get("path", "/")
    return dict(out=WEB.get(p, "404 Not Found"), status=200 if p in WEB else 404)     # отдаётся любой файл


def headers(v):
    h = {"Server": "Apache/2.4.49 (Ubuntu)", "X-Powered-By": "PHP/7.4.3"}     # версии ПО, нет защитных заголовков
    out = "Заголовки ответа:\n" + "\n".join(f"{k}: {x}" for k, x in h.items()) + "\n\nСтраницу можно встроить в чужой iframe."
    return dict(out=out, headers=h)
