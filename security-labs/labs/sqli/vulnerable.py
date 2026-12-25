"""SQLi: уязвимый бэкенд. Ввод пользователя склеивается в SQL через f-строки."""
from labs.sqli.common import run_sql


def login(v):
    u, p = v.get("username", ""), v.get("password", "")
    txt, rows = run_sql(f"SELECT username, role FROM users WHERE username='{u}' AND password='{p}'")
    return dict(out=txt + "\n\nВход: " + ("УСПЕШНО" if rows else "отказ"))


def union(v):
    c = v.get("category", "")
    txt, _ = run_sql(f"SELECT name, price FROM products WHERE category='{c}' AND hidden=0")
    return dict(out=txt)


def blind(v):
    pid = v.get("id", "1")
    txt, rows = run_sql(f"SELECT name FROM products WHERE id={pid} AND hidden=0")
    return dict(out=txt.split("\n\nРезультат:")[0] + "\n\nТовар " + ("найден" if rows else "не найден"))


def search(v):
    s = v.get("q", "")
    txt, _ = run_sql(f"SELECT name, price FROM products WHERE hidden=0 AND name LIKE '%{s}%'")
    return dict(out=txt)


def order_by(v):
    sort = v.get("sort", "name")
    txt, _ = run_sql(f"SELECT name, price FROM products WHERE hidden=0 ORDER BY {sort}")
    return dict(out=txt)
