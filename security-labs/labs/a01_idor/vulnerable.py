"""IDOR: уязвимый бэкенд. Объекты отдаются и изменяются по id из запроса, владелец не проверяется."""
from state import USERS, ORDERS, INVOICES, dumps


def profile(v):
    try:
        uid = int(v.get("id", "2"))
    except ValueError:
        return dict(out="Некорректный id", status=400)
    return dict(out=dumps(USERS[uid]) if uid in USERS else "404 Not Found")


def order(v):
    oid = int(v.get("id", "0") or 0)
    o = ORDERS.get(oid)
    return dict(out=dumps(o) if o else "404 Not Found", status=200 if o else 404)


def invoice(v):
    inv = INVOICES.get(int(v.get("id", "0") or 0))
    return dict(out=inv["text"] if inv else "404 Not Found", status=200 if inv else 404)


def update_email(v):
    uid = int(v.get("user_id", "0") or 0)
    if uid not in USERS:
        return dict(out="404 Not Found", status=404)
    USERS[uid]["email"] = v.get("email", "")                  # user_id берётся из запроса
    return dict(out="Email обновлён:\n" + dumps(USERS[uid]))


def delete_order(v):
    oid = int(v.get("order_id", "0") or 0)
    if ORDERS.pop(oid, None) is None:
        return dict(out="404 Not Found", status=404)
    return dict(out=f"Заказ {oid} удалён.")
