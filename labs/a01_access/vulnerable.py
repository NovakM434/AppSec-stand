"""Контроль доступа: уязвимый бэкенд. Нет серверных проверок роли, доверие клиентским данным."""
import json
from state import USERS, CURRENT, dumps


def _users():
    return dumps({k: u["name"] for k, u in USERS.items()})


def admin_panel(v):
    msg = ""
    d = v.get("delete_id", "")
    if d.isdigit() and int(d) in USERS and int(d) != 1:
        msg = f"\n\nПользователь {USERS[int(d)]['name']} удалён (симуляция)."
    return dict(out="Админ-панель. Пользователи:\n" + _users() + msg)         # роль не проверяется


def role_param(v):
    if v.get("role", "user") == "admin":                                       # роль приходит от клиента
        return dict(out="Данные администратора:\n" + dumps(USERS[1]))
    return dict(out="403 Forbidden", status=403)


def mass_assign(v):
    try:
        data = json.loads(v.get("json", "{}"))
        assert isinstance(data, dict)
    except Exception:
        return dict(out="Невалидный JSON", status=400)
    USERS[CURRENT].update(data)                                                # принимаются любые поля, включая role
    return dict(out="Профиль alice:\n" + dumps(USERS[CURRENT]))


def url_bypass(v):
    p, xo = v.get("path", "/"), v.get("x_original_url", "")
    if p.startswith("/admin"):
        return dict(out="Front-end: 403 Forbidden (путь /admin заблокирован)", status=403)
    real = xo or p                                                             # back-end доверяет заголовку
    log = f"Front-end: путь {p} пропущен\nBack-end: обрабатывает {real}"
    if real.startswith("/admin"):
        return dict(out=log + "\n\nАдмин-действие выполнено!")
    return dict(out=log + "\n\nОбычная страница.")


def method_bypass(v):
    method = v.get("method", "POST").upper()
    if method == "POST":                                                       # проверка только для одного метода
        return dict(out="403 Forbidden: нужна роль admin", status=403)
    return dict(out=f"{method} /admin/delete?user_id={v.get('user_id', '')}\nАдмин-действие выполнено!")
