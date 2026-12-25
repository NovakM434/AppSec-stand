from state import current_user


def authorize(obj):
    """Авторизация на уровне объекта: владелец или администратор."""
    user = current_user()
    return obj is not None and (obj["owner_id"] == user["id"] or user["role"] == "admin")
