"""Path traversal: безопасный бэкенд. Декодирование, нормализация и проверка границы каталога."""
import posixpath
from urllib.parse import unquote
from state import VFS

BASE = "docs"


def safe_join(name):
    """Возвращает путь внутри BASE или None."""
    name = unquote(name)                                                       # 1) декодируем ДО проверок
    if name.startswith("/") or "\x00" in name:                                 # 2) абсолютные пути и null-байты отклоняем
        return None
    p = posixpath.normpath(posixpath.join(BASE, name))                         # 3) нормализуем
    return p if p.startswith(BASE + "/") else None                             # 4) проверяем границу каталога


def _read(name):
    p = safe_join(name)
    if p is None:
        return dict(out="403 Forbidden: выход за пределы docs/", status=403)
    return dict(out=f"Путь: {p}\n\n" + VFS.get(p, "404 Not Found"))


def simple(v):
    return _read(v.get("name", ""))


def strip_bypass(v):
    return _read(v.get("name", ""))


def absolute(v):
    return _read(v.get("name", ""))


def encoded(v):
    return _read(v.get("name", ""))
