INFO = dict(title="Обход контроля доступа (вертикальная эскалация)", intro="OWASP A01:2025. Вы вошли как <b>alice</b> (роль user). Цель: получить действия администратора.")

EXAMPLES = [
    dict(id="admin_panel", title="Незащищённая админ-панель", desc="Админ-функции доступны любому вошедшему пользователю.",
         ref="PortSwigger: Unprotected admin functionality", payloads=["delete_id=3"], fields=[("delete_id", "Удалить пользователя (id)", "")], method="GET",
         fix="Проверяйте роль на сервере для каждого защищённого действия. Скрытая ссылка в интерфейсе защитой не является."),
    dict(id="role_param", title="Роль в параметре запроса", desc="Сервер доверяет параметру role, которым управляет клиент.",
         ref="PortSwigger: User role controlled by request parameter", payloads=["role=admin"], fields=[("role", "role", "user")], method="GET",
         fix="Роль берётся из серверной сессии. Параметры, cookie и скрытые поля клиент может изменить."),
    dict(id="mass_assign", title="Mass assignment", desc="Профиль обновляется всеми переданными полями, включая role.",
         ref="PortSwigger: Mass assignment (API testing)", payloads=['{"email":"x@y.z","role":"admin"}'], fields=[("json", "JSON профиля", '{"email":"new@lab.local"}')], method="GET",
         fix="Обновляйте только поля из белого списка (allowed). Остальные, включая role, игнорируются."),
    dict(id="url_bypass", title="Обход через X-Original-URL", desc="Front-end блокирует /admin, но back-end доверяет заголовку X-Original-URL.",
         ref="PortSwigger: URL-based access control can be circumvented", payloads=["path=/  x_original_url=/admin"],
         fields=[("path", "Путь запроса", "/admin"), ("x_original_url", "Заголовок X-Original-URL", "")], method="GET",
         fix="Не доверяйте заголовкам, меняющим маршрут. Права проверяйте на back-end независимо от front-end."),
    dict(id="method_bypass", title="Обход по HTTP-методу", desc="Правило блокирует только POST, а тот же эндпоинт принимает GET.",
         ref="PortSwigger: Method-based access control can be circumvented", payloads=["method=GET"],
         fields=[("method", "HTTP-метод", "POST"), ("user_id", "Удалить пользователя (id)", "3")], method="GET",
         fix="Проверка прав должна быть привязана к действию, а не к методу. Правило применяется для всех методов, а неразрешённые методы отклоняются."),
]

PATTERNS = [
    ("Серверная проверка роли", "Роль и права берутся из сессии на сервере и проверяются в каждом защищённом обработчике."),
    ("Запрет по умолчанию (deny by default)", "Если явного разрешения нет, доступ закрыт. Разрешения выдаются списком, а не запретами."),
    ("Белый список полей", "Для обновления объектов перечисляем изменяемые поля. Всё остальное игнорируется (защита от mass assignment)."),
    ("Централизованная политика", "Декоратор или middleware с правилами доступа вместо разрозненных if в обработчиках."),
    ("Не доверять заголовкам маршрутизации", "X-Original-URL, X-Forwarded-* и подобные могут прийти от клиента, если прокси не очищает их."),
]
TIPS = [
    "Начинайте с запрета: «закрыто, пока не разрешено явно».",
    "Проверяйте права для каждого запроса, а не один раз при входе.",
    "Тестируйте под ролью с минимальными правами: пытайтесь вызвать админ-эндпоинты напрямую.",
    "Логируйте отказы в доступе: серия 403 от одного пользователя часто означает разведку.",
    "Не полагайтесь на скрытие ссылок и кнопок. Скрытый URL остаётся доступным.",
]
SNIPPETS = [
    ("Flask (декоратор)", "def admin_required(f):\n    @wraps(f)\n    def wrapper(*a, **kw):\n        if current_user().role != 'admin':\n            abort(403)\n        return f(*a, **kw)\n    return wrapper"),
    ("Express.js", "const requireRole = role => (req, res, next) =>\n  req.user.role === role ? next() : res.sendStatus(403);\napp.delete('/users/:id', requireRole('admin'), handler);"),
]
