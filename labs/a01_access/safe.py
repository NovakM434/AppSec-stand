"""Контроль доступа: безопасный бэкенд. Роль из сессии, запрет по умолчанию, белые списки."""
import json
from state import USERS, current_user, dumps

ALLOWED_FIELDS = {"email"}


def _is_admin():
    return current_user()["role"] == "admin"


def admin_panel(v):
    if not _is_admin():                                                        # серверная проверка роли
        return dict(out="403 Forbidden: нужна роль admin", status=403)
    return dict(out="Админ-панель. Пользователи:\n" + dumps({k: u["name"] for k, u in USERS.items()}))


def role_param(v):
    if _is_admin():                                                            # роль из сессии, а не из запроса
        return dict(out="Данные администратора:\n" + dumps(USERS[1]))
    return dict(out="403 Forbidden", status=403)


def mass_assign(v):
    try:
        data = json.loads(v.get("json", "{}"))
        assert isinstance(data, dict)
    except Exception:
        return dict(out="Невалидный JSON", status=400)
    user = current_user()
    ignored = [k for k in data if k not in ALLOWED_FIELDS]
    user.update({k: x for k, x in data.items() if k in ALLOWED_FIELDS})       # только поля из белого списка
    return dict(out="Профиль alice:\n" + dumps(user) + (f"\n\nИгнорировано: {ignored}" if ignored else ""))


def url_bypass(v):
    p, xo = v.get("path", "/"), v.get("x_original_url", "")
    if p.startswith("/admin"):
        return dict(out="Front-end: 403 Forbidden (путь /admin заблокирован)", status=403)
    log = f"Front-end: путь {p} пропущен\nBack-end: обрабатывает {p}" + ("\nЗаголовок X-Original-URL проигнорирован." if xo else "")
    return dict(out=log + "\n\nОбычная страница.")


def method_bypass(v):
    method = v.get("method", "POST").upper()
    if not _is_admin():                                                        # проверка для любого метода
        return dict(out=f"403 Forbidden: {method} /admin/delete требует роль admin", status=403)
    return dict(out=f"{method} /admin/delete?user_id={v.get('user_id', '')}\nАдмин-действие выполнено!")
