INFO = dict(title="SQL Injection", intro="Ввод пользователя попадает в SQL-запрос как код (SQLite).")

EXAMPLES = [
    dict(id="login", title="Обход авторизации", desc="Логин и пароль вставляются в SQL-строку.",
         ref="PortSwigger: SQL injection vulnerability allowing login bypass",
         payloads=["admin'--", "' OR '1'='1"], fields=[("username", "Логин", "alice"), ("password", "Пароль", "alicepw")], method="GET",
         fix="Параметризованный запрос: плейсхолдеры ? вместо f-строки. Драйвер БД передаёт данные отдельно от SQL-кода."),
    dict(id="union", title="UNION-based", desc="Параметр категории позволяет присоединить чужую таблицу.",
         ref="PortSwigger: SQL injection UNION attack, retrieving data from other tables",
         payloads=["x' UNION SELECT username, password FROM users--"], fields=[("category", "Категория", "tech")], method="GET",
         fix="Значение category передаётся параметром (?), поэтому x' UNION ... становится обычной строкой, а не частью SQL."),
    dict(id="blind", title="Boolean blind", desc="Видно только «найден / не найден». Данные добываются по одному биту.",
         ref="PortSwigger: Blind SQL injection with conditional responses",
         payloads=["1 AND 1=1", "1 AND 1=2", "1 AND (SELECT substr(password,1,1) FROM users WHERE username='admin')='S'"],
         fields=[("id", "ID товара", "1")], method="GET",
         fix="Проверяйте тип (id должен быть числом) и передавайте значение параметром. Тогда выражения вроде 1 AND 1=1 отклоняются."),
    dict(id="search", title="Поиск (LIKE)", desc="Подстрока поиска вставляется в LIKE и позволяет показать скрытые данные.",
         ref="PortSwigger: SQL injection vulnerability in WHERE clause allowing retrieval of hidden data",
         payloads=["' OR 1=1--", "' UNION SELECT sql, 0 FROM sqlite_master--"], fields=[("q", "Запрос", "Мышь")], method="GET",
         fix="Шаблон LIKE собирается в Python, а в SQL уходит одним параметром: LIKE ?. Кавычки и комментарии в нём не работают."),
    dict(id="order_by", title="Сортировка (ORDER BY)", desc="Имя столбца сортировки подставляется в запрос. Параметризовать идентификаторы нельзя.",
         ref="PortSwigger: SQL injection in ORDER BY clause",
         payloads=["(CASE WHEN 1=1 THEN name ELSE price END)", "nonexistent"], fields=[("sort", "Сортировать по", "name")], method="GET",
         fix="Плейсхолдеры работают только для значений. Имена столбцов берите из белого списка (словаря допустимых вариантов)."),
]

PATTERNS = [
    ("Параметризованный запрос", "SQL и данные передаются раздельно: cursor.execute(\"... WHERE id = ?\", (id,)). БД никогда не воспринимает данные как код."),
    ("Белый список идентификаторов", "Имена таблиц и столбцов нельзя передать параметром. Сопоставляем ввод со словарём {\"name\": \"name\", \"price\": \"price\"}."),
    ("Проверка типа", "Если ожидается число, приводим к int и отклоняем остальное. Это дополнительная защита, а не замена параметров."),
    ("Минимальные права БД", "Учётная запись приложения должна иметь только нужные права: без DROP, без доступа к чужим схемам."),
    ("Скрытие текста ошибок", "Ошибки БД пишем в лог, пользователю показываем общее сообщение. Иначе это подсказка атакующему."),
]
TIPS = [
    "Никогда не собирайте SQL через f-строки, конкатенацию или %. Используйте параметры или ORM.",
    "ORM не гарантирует безопасность: raw-запросы и динамические фильтры в нём уязвимы так же.",
    "Хэшируйте пароли и сравнивайте хэши, а не открытый пароль в SQL.",
    "Храните секреты и ключи отдельно от таблиц, к которым есть широкий доступ.",
    "Проверьте запросы с ORDER BY, LIMIT и именами таблиц: их часто забывают защитить.",
]
SNIPPETS = [
    ("Node.js (pg)", "await db.query('SELECT * FROM users WHERE id = $1', [id]);"),
    ("PHP (PDO)", "$st = $pdo->prepare('SELECT * FROM users WHERE id = ?');\n$st->execute([$id]);"),
    ("Java (JDBC)", "PreparedStatement ps = c.prepareStatement(\"SELECT * FROM users WHERE id = ?\");\nps.setInt(1, id);"),
]
