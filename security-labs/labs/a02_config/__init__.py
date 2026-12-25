INFO = dict(title="Небезопасная конфигурация сервера", intro="OWASP A02:2025: настройки по умолчанию, лишние функции и утечки через конфигурацию.")

EXAMPLES = [
    dict(id="default_creds", title="Учётные записи по умолчанию", desc="Админ-аккаунт с заводским паролем остался включённым.",
         ref="OWASP A02:2025: default accounts and passwords", payloads=["admin / admin", "root / root"],
         fields=[("username", "Логин", "admin"), ("password", "Пароль", "admin")], method="GET",
         fix="Отключайте или принудительно меняйте заводские учётные записи. Пары логин/пароль по умолчанию должны отклоняться."),
    dict(id="debug", title="Debug-режим и подробные ошибки", desc="При ошибке пользователю показываются трейс, пути и конфигурация.",
         ref="OWASP A02:2025: verbose error messages", payloads=["id=abc", "id=0"], fields=[("id", "ID заказа", "abc")], method="GET",
         fix="Не показывайте трейс и конфигурацию. Пишите детали в лог, а клиенту отдавайте общий ответ и код обращения."),
    dict(id="dir_listing", title="Листинг каталогов", desc="Сервер показывает содержимое каталога вместо страницы.",
         ref="OWASP A02:2025: directory listing enabled", payloads=["/", "/backup/"], fields=[("path", "Каталог", "/")], method="GET",
         fix="Отключите автоиндекс (autoindex off в nginx, Options -Indexes в Apache) и отдавайте только index-страницу."),
    dict(id="sensitive_files", title="Чувствительные файлы в веб-корне", desc=".env, .git и бэкапы доступны по прямым адресам.",
         ref="OWASP A02:2025: sensitive files exposed", payloads=["/.env", "/.git/config", "/backup/db.sql.bak"], fields=[("path", "Путь", "/.env")], method="GET",
         fix="Публикуйте только явный белый список файлов. Секреты и служебные каталоги держите вне веб-корня."),
    dict(id="headers", title="Отсутствие заголовков безопасности", desc="Нет CSP, X-Frame-Options и др., сервер раскрывает версии ПО (возможен clickjacking).",
         ref="OWASP A02:2025: missing security headers", payloads=['<iframe src="http://127.0.0.1:5000/a02_config/headers"></iframe>'], fields=[], method="GET",
         fix="Добавьте заголовки безопасности (CSP, X-Frame-Options, nosniff, HSTS, Referrer-Policy) и уберите баннеры с версиями ПО."),
]

PATTERNS = [
    ("Харденинг", "Сокращаем лишнее: отключаем неиспользуемые функции, учётки и сервисы, меняем настройки по умолчанию."),
    ("Белый список публикуемого", "Веб-сервер отдаёт только явно перечисленные пути. Остальное закрыто по умолчанию."),
    ("Общие ошибки для клиента, детали в лог", "Пользователь видит код обращения, разработчик находит детали в логах по этому коду."),
    ("Заголовки безопасности", "CSP, X-Frame-Options, X-Content-Type-Options, HSTS и Referrer-Policy закрывают целые классы атак."),
    ("Разные окружения", "Debug и тестовые данные только в dev. В production режим отладки выключен, секреты берутся из окружения."),
]
TIPS = [
    "Автоматизируйте проверку конфигурации (CIS-бенчмарки, сканеры, проверки в CI).",
    "Одинаково настройте dev, test и production и отличайте их только секретами.",
    "Регулярно обновляйте ПО и убирайте неиспользуемые компоненты и демо-страницы.",
    "Не храните .env и бэкапы в каталоге, который отдаёт веб-сервер.",
    "Проверьте облачные настройки: публичные бакеты, открытые порты и права по умолчанию.",
]
SNIPPETS = [
    ("nginx", "autoindex off;\nserver_tokens off;\nadd_header X-Frame-Options DENY always;\nadd_header X-Content-Type-Options nosniff always;"),
    ("Flask", "app.config.update(DEBUG=False, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE='Strict')"),
]
