"""IDOR: безопасный бэкенд. Всегда сверяем объект с пользователем из серверной сессии."""
from state import USERS, ORDERS, INVOICES, current_user, dumps
from labs.a01_idor.common import authorize

NOT_FOUND = dict(out="404 Not Found", status=404)       # одинаковый ответ для «нет» и «чужой»


def profile(v):
    try:
        uid = int(v.get("id", "0"))
    except ValueError:
        return dict(out="Некорректный id", status=400)
    user = current_user()
    if uid != user["id"] and user["role"] != "admin":      # сравниваем запрошенный id с пользователем сессии
        return NOT_FOUND
    return dict(out=dumps(USERS[uid])) if uid in USERS else NOT_FOUND


def order(v):
    o = ORDERS.get(int(v.get("id", "0") or 0))
    return dict(out=dumps(o)) if authorize(o) else NOT_FOUND


def invoice(v):
    inv = INVOICES.get(int(v.get("id", "0") or 0))
    return dict(out=inv["text"]) if authorize(inv) else NOT_FOUND


def update_email(v):
    user = current_user()
    requested = v.get("user_id", "")
    if requested and int(requested) != user["id"]:         # чужой id в запросе отклоняем
        return dict(out="403 Forbidden: можно менять только свой профиль", status=403)
    USERS[user["id"]]["email"] = v.get("email", "")        # цель берём из сессии
    return dict(out="Email обновлён:\n" + dumps(USERS[user["id"]]))


def delete_order(v):
    oid = int(v.get("order_id", "0") or 0)
    if not authorize(ORDERS.get(oid)):
        return NOT_FOUND
    del ORDERS[oid]
    return dict(out=f"Заказ {oid} удалён.")
