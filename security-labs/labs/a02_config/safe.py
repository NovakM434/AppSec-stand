"""Конфигурация: безопасный бэкенд. Харденинг: отключены дефолты, скрыты детали, добавлены заголовки."""
import secrets
from labs.a02_config.common import DEFAULT_CREDS, WEB, PUBLIC


def default_creds(v):
    if (v.get("username", ""), v.get("password", "")) in DEFAULT_CREDS:
        return dict(out="403: учётная запись по умолчанию отключена, требуется задать уникальный пароль.", status=403)
    return dict(out="Неверный логин или пароль", status=401)


def debug(v):
    try:
        return dict(out=f"Заказ #{100 // int(v.get('id', '1'))}")
    except Exception:
        return dict(out=f"500 Internal Server Error\nКод обращения: {secrets.token_hex(4)}", status=500)   # без деталей


def dir_listing(v):
    d = v.get("path", "/")
    if d.endswith("/"):                                                        # автоиндекс выключен: отдаём index или 403
        return dict(out=WEB["/index.html"]) if d == "/" else dict(out="403 Forbidden: листинг каталога отключён", status=403)
    return dict(out="404 Not Found", status=404)


def sensitive_files(v):
    p = v.get("path", "/")
    if p in PUBLIC:                                                            # белый список публикуемых файлов
        return dict(out=WEB[p])
    return dict(out="404 Not Found", status=404)


def headers(v):
    h = {"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff",
         "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000"}
    out = "Заголовки ответа:\n" + "\n".join(f"{k}: {x}" for k, x in h.items()) + "\n\nСтраницу нельзя встроить в iframe."
    return dict(out=out, headers=h)
