INFO = dict(title="Stored XSS", intro="Данные сохраняются и выполняются у каждого, кто откроет страницу. Включая администратора.")

EXAMPLES = [
    dict(id="comment", title="Комментарии", desc="Комментарий сохраняется и показывается всем посетителям.",
         ref="PortSwigger: Stored XSS into HTML context with nothing encoded",
         payloads=["<img src=x onerror=alert('stored')>"], fields=[("text", "Комментарий", "")], method="POST",
         fix="Экранируйте при выводе (шаблон без |safe). Данные в базе остаются исходными, а защита применяется в момент отображения."),
    dict(id="username", title="Имя в админской таблице", desc="Имя пользователя при регистрации попадает в админ-панель и выполняется у администратора.",
         ref="PortSwigger: Exploiting XSS to perform CSRF / steal cookies (stored)",
         payloads=["<img src=x onerror=alert(document.domain)>"], fields=[("username", "Имя", ""), ("email", "Email", "a@b.c")], method="POST",
         fix="Админ-интерфейсы тоже нужно экранировать. Дополнительно валидируйте имя при регистрации (длина, допустимые символы)."),
    dict(id="avatar", title="URL аватара в атрибуте", desc="Сохранённый URL вставляется в <img src=\"...\"> и позволяет выйти из кавычек.",
         ref="PortSwigger: Stored XSS into anchor href / attribute with double quotes HTML-encoded",
         payloads=['x" onerror="alert(1)'], fields=[("url", "URL аватара", "https://example.com/a.png")], method="POST",
         fix="Проверяйте схему URL (http/https) при сохранении и экранируйте атрибут при выводе."),
    dict(id="rich_text", title="Форматирование (<b>, <i>)", desc="Разрешён «безопасный» HTML, но фильтр убирает только <script.",
         ref="PortSwigger: Stored XSS with filter bypass",
         payloads=["<b>жирный</b> <img src=x onerror=alert(1)>"], fields=[("text", "Текст", "<b>привет</b>")], method="POST",
         fix="Нужно экранировать всё, а затем вернуть белый список тегов (<b>, <i>). В реальных проектах используйте проверенный санитайзер (bleach, DOMPurify)."),
    dict(id="json_script", title="Данные профиля внутри <script>", desc="Биография записывается в JS-переменную страницы.",
         ref="PortSwigger: Stored XSS into a JavaScript string",
         payloads=['";alert(1);//', "</script><img src=x onerror=alert(1)>"], fields=[("bio", "О себе", "Люблю кофе")], method="POST",
         fix="Для данных внутри <script> используйте |tojson. Он сериализует значение как JS-литерал и экранирует < > & '."),
]

PATTERNS = [
    ("Экранирование при выводе", "Храним данные как есть и экранируем в момент отображения. Так одни и те же данные безопасно выводятся в HTML, JSON и CSV."),
    ("Белый список тегов", "Если нужно форматирование, сначала экранируем всё, затем возвращаем только разрешённые теги без атрибутов."),
    ("Санитайзер", "Библиотека (bleach, DOMPurify) разбирает HTML как браузер и убирает опасное. Самописные регулярки почти всегда обходятся."),
    ("Валидация при сохранении", "Проверка типа и формата данных (URL, длина) уменьшает поверхность атаки, но не заменяет экранирование."),
    ("|tojson для <script>", "Данные для JS передавайте через JSON, а не склейкой строк."),
]
TIPS = [
    "Stored XSS опаснее reflected: жертве не нужно переходить по ссылке, достаточно открыть страницу.",
    "Особенно проверяйте то, что видят администраторы: логи, таблицы пользователей, тикеты поддержки.",
    "Не доверяйте данным из своей же базы: они могли попасть туда из внешнего источника.",
    "Используйте cookie с HttpOnly и CSP: так XSS сложнее превратить в кражу сессии.",
    "Для rich-text не пишите фильтр сами. Берите проверенную библиотеку и держите её обновлённой.",
]
SNIPPETS = [
    ("Python (bleach)", "import bleach\nclean = bleach.clean(text, tags=[\"b\", \"i\"], attributes={}, strip=True)"),
    ("JavaScript (DOMPurify)", "const clean = DOMPurify.sanitize(html, {ALLOWED_TAGS: [\"b\", \"i\"], ALLOWED_ATTR: []});"),
]
