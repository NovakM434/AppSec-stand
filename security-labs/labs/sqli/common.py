import sqlite3
from state import DB, dumps


def run_sql(sql, params=()):
    """Выполняет запрос и возвращает (текст для показа, строки)."""
    c = sqlite3.connect(DB)
    rows = None
    try:
        rows = c.execute(sql, params).fetchall()
        body = dumps(rows)
    except Exception as e:
        body = "Ошибка: " + str(e)
    finally:
        c.close()
    head = "SQL: " + sql + (f"\nПараметры: {list(params)}" if params else "")
    return head + "\n\nРезультат:\n" + body, rows
