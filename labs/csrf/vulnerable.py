"""CSRF: уязвимый бэкенд. Действие выполняется по одной сессии: токена, проверки источника и метода нет."""
from state import USERS, current_user, dumps
from labs.csrf.common import BALANCES, ITEMS


def update_email(v):
    # Нет проверки CSRF-токена, Origin и метода запроса
    user = current_user()
    USERS[user["id"]]["email"] = v.get("email", "")           # любой сайт может отправить такой запрос
    return dict(out="Email обновлён:\n" + dumps(USERS[user["id"]]))


def transfer(v):
    # Нет проверки CSRF-токена, Origin и метода запроса
    user = current_user()
    to = int(v.get("to", "0") or 0)
    amount = int(v.get("amount", "0") or 0)
    if to not in BALANCES or amount <= 0 or BALANCES[user["id"]] < amount:
        return dict(out="400: неверные параметры перевода", status=400)
    BALANCES[user["id"]] -= amount                            # деньги уходят по запросу с чужого сайта
    BALANCES[to] += amount
    return dict(out=f"Переведено {amount} пользователю {to}.\nБаланс: {BALANCES[user['id']]}")


def delete_item(v):
    # Нет проверки токена; метод не ограничен, поэтому сработает и GET (<img src=".../delete_item?id=1">)
    user = current_user()
    item = ITEMS.get(int(v.get("id", "0") or 0))
    if not item or item["owner"] != user["id"]:
        return dict(out="404 Not Found", status=404)
    del ITEMS[item["id"]]
    return dict(out=f"Запись {item['id']} удалена.")
