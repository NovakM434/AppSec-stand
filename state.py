"""Общее состояние лаб: пользователи, заказы, БД, виртуальные файлы."""
import os, copy, json, sqlite3

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "lab.db")

CURRENT = 2  # id пользователя alice, под ним мы "вошли"
USERS0 = {
    1: dict(id=1, name="admin", email="admin@lab.local", role="admin", note="FLAG{admin-secret}"),
    2: dict(id=2, name="alice", email="alice@lab.local", role="user", note="личные заметки alice"),
    3: dict(id=3, name="bob", email="bob@lab.local", role="user", note="личные заметки bob"),
}
ORDERS0 = {
    101: dict(owner_id=2, item="Ноутбук", total=900),
    102: dict(owner_id=3, item="Телефон", total=500),
    103: dict(owner_id=1, item="Сервер", total=7000),
}
INVOICES0 = {
    1: dict(owner_id=2, text="Счёт alice: 900 USD"),
    2: dict(owner_id=3, text="Счёт bob: 500 USD"),
    3: dict(owner_id=1, text="Счёт admin: 7000 USD (конфиденциально)"),
}
USERS = copy.deepcopy(USERS0)
ORDERS = copy.deepcopy(ORDERS0)
INVOICES = copy.deepcopy(INVOICES0)
STORE = {}          # хранилища для stored XSS: (режим, пример) -> список
RESET_TOKENS = {}

VFS = {"docs/readme.txt": "Публичная документация.", "docs/faq.txt": "Частые вопросы.",
       "secret/passwd.txt": "admin:S3cretAdm1n", "secret/keys.txt": "API_KEY=sk_live_demo"}


def current_user():
    """Пользователь текущей сессии (на сервере, а не из запроса)."""
    return USERS[CURRENT]


def box(mode, name):
    return STORE.setdefault((mode, name), [])


def dumps(o):
    return json.dumps(o, ensure_ascii=False, indent=2)


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
    CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, category TEXT, price REAL, hidden INTEGER DEFAULT 0);
    INSERT INTO users(username,password,role) VALUES ('admin','S3cretAdm1n','admin'),('alice','alicepw','user'),('bob','bobpw','user');
    INSERT INTO products(name,category,price,hidden) VALUES ('Ноутбук','tech',900,0),('Мышь','tech',15,0),('Книга','books',12,0),('Секретный прототип','tech',99999,1);
    """)
    c.commit()
    c.close()


def reset_state():
    STORE.clear(); RESET_TOKENS.clear()
    for cur, orig in ((USERS, USERS0), (ORDERS, ORDERS0), (INVOICES, INVOICES0)):
        cur.clear(); cur.update(copy.deepcopy(orig))
    init_db()
