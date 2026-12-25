# Security Labs (OWASP Top 10:2025)

Только локально и только для обучения.

    pip install -r requirements.txt
    python app.py     # http://127.0.0.1:5000

## Темы (48 примеров)
- XSS: Reflected (5), Stored (5), DOM (5)
- SQL Injection (5)
- A01: IDOR (5), обход контроля доступа (5), path traversal (4)
- A02: конфигурация сервера (5), XXE и CORS (4)
- A04: криптографические ошибки (5)

## Структура
    app.py                  # маршруты Flask
    state.py                # общие данные: пользователи, заказы, БД, reset
    viewutil.py             # исходники и diff для блока «Что исправлено»
    templates/              # общий каркас, группы, страница примера
    static/                 # CSS и JS
    labs/<тема>/
      __init__.py           # описание, примеры, payload-ы, паттерны, советы, сниппеты
      vulnerable.py         # УЯЗВИМЫЙ бэкенд (одна функция на пример)
      safe.py               # БЕЗОПАСНЫЙ бэкенд
      common.py             # общие хелперы (если нужны)
      templates/vulnerable/<пример>.html   # УЯЗВИМЫЙ шаблон
      templates/safe/<пример>.html         # БЕЗОПАСНЫЙ шаблон

URL: /<тема>/<пример> (уязвимо) и /<тема>/<пример>-safe (исправлено). /reset сбрасывает данные.
