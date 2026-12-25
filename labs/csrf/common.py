"""CSRF: общее состояние лабы и токены."""
import hmac
import secrets
from state import current_user

BALANCES = {}
ITEMS = {}
TOKENS = {}                      # user_id -> токен (в реальном приложении хранится в серверной сессии)


def reset_csrf():
    """Вызвать из state.reset_state()."""
    BALANCES.clear(); BALANCES.update({1: 5000, 2: 1000, 3: 500})
    ITEMS.clear(); ITEMS.update({1: dict(id=1, owner=2, title="Заметка Алисы"),
                                 2: dict(id=2, owner=2, title="Черновик отчёта"),
                                 3: dict(id=3, owner=3, title="Заметка Боба")})
    TOKENS.clear()


reset_csrf()


def issue_token():
    uid = current_user()["id"]
    return TOKENS.setdefault(uid, secrets.token_urlsafe(24))


def token_ok(value):
    expected = TOKENS.get(current_user()["id"], "")
    return bool(expected) and hmac.compare_digest(expected, value or "")
