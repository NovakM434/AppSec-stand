"""Path traversal: уязвимый бэкенд. Пути собираются из ввода без проверки границы каталога."""
import posixpath
from urllib.parse import unquote
from state import VFS


def _read(p):
    return dict(out=f"Путь: {p}\n\n" + VFS.get(p, "404 Not Found"))


def simple(v):
    return _read(posixpath.normpath("docs/" + v.get("name", "")))              # выход через ../ не проверяется


def strip_bypass(v):
    name = v.get("name", "").replace("../", "")                                # однократная очистка
    return _read(posixpath.normpath("docs/" + name))


def absolute(v):
    name = v.get("name", "")
    p = posixpath.normpath(name.lstrip("/")) if name.startswith("/") else posixpath.normpath("docs/" + name)
    return _read(p)


def encoded(v):
    name = v.get("name", "")
    if "../" in name:                                                          # проверка ДО декодирования
        return dict(out="400: обнаружен ../", status=400)
    return _read(posixpath.normpath("docs/" + unquote(name)))
