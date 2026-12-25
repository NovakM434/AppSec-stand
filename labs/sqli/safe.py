"""SQLi: безопасный бэкенд. Параметры, проверка типов и белые списки."""
from labs.sqli.common import run_sql

SORT_COLUMNS = {"name": "name", "price": "price"}      # белый список допустимых столбцов


def login(v):
    u, p = v.get("username", ""), v.get("password", "")
    txt, rows = run_sql("SELECT username, role FROM users WHERE username=? AND password=?", (u, p))
    return dict(out=txt + "\n\nВход: " + ("УСПЕШНО" if rows else "отказ"))


def union(v):
    txt, _ = run_sql("SELECT name, price FROM products WHERE category=? AND hidden=0", (v.get("category", ""),))
    return dict(out=txt)


def blind(v):
    pid = v.get("id", "1")
    if not pid.isdigit():
        return dict(out="Некорректный id", status=400)
    txt, rows = run_sql("SELECT name FROM products WHERE id=? AND hidden=0", (int(pid),))
    return dict(out=txt.split("\n\nРезультат:")[0] + "\n\nТовар " + ("найден" if rows else "не найден"))


def search(v):
    txt, _ = run_sql("SELECT name, price FROM products WHERE hidden=0 AND name LIKE ?", (f"%{v.get('q', '')}%",))
    return dict(out=txt)


def order_by(v):
    column = SORT_COLUMNS.get(v.get("sort", "name"))
    if column is None:
        return dict(out="400: недопустимое поле сортировки", status=400)
    txt, _ = run_sql(f"SELECT name, price FROM products WHERE hidden=0 ORDER BY {column}")   # column взят из белого списка
    return dict(out=txt)
