INFO = dict(title="Reflected XSS", intro="Ввод из запроса сразу попадает в ответ. Разные контексты вывода требуют разной защиты.")

EXAMPLES = [
    dict(id="html_body", title="Вывод в теле HTML", desc="Поисковый запрос вставляется в HTML страницы.",
         ref="PortSwigger: Reflected XSS into HTML context with nothing encoded",
         payloads=["<img src=x onerror=alert(1)>", "<svg onload=alert(1)>"], fields=[("q", "Поиск", "test")], method="GET",
         fix="Экранируйте вывод: уберите |safe, и Jinja превратит < > \" в HTML-сущности. Заголовок CSP добавляет второй уровень защиты."),
    dict(id="attribute", title="Вывод в атрибуте", desc="Ввод попадает в value=\"...\" и позволяет выйти из кавычек.",
         ref="PortSwigger: Reflected XSS into attribute with angle brackets HTML-encoded",
         payloads=['" autofocus onfocus=alert(1) x="'], fields=[("name", "Имя", "Ivan")], method="GET",
         fix="Значение в атрибуте экранируется вместе с кавычками (\" становится &#34;), и выйти из value=\"...\" нельзя."),
    dict(id="href", title="Вывод в href (javascript:)", desc="URL вставляется в ссылку без проверки схемы.",
         ref="PortSwigger: Reflected XSS into a JavaScript URL / href attribute",
         payloads=["javascript:alert(1)"], fields=[("url", "URL", "https://example.com")], method="GET",
         fix="Разрешайте только схемы http и https (белый список). Всё остальное заменяется на безопасный #. Экранирования недостаточно: javascript:alert(1) не содержит спецсимволов."),
    dict(id="js_string", title="Вывод внутри JS-строки", desc="Ввод попадает в строковый литерал внутри <script>.",
         ref="PortSwigger: Reflected XSS into a JavaScript string with angle brackets HTML encoded",
         payloads=['";alert(1);//', "</script><img src=x onerror=alert(1)>"], fields=[("name", "Имя", "Ivan")], method="GET",
         fix="Для JS-контекста HTML-экранирования мало. Фильтр tojson корректно сериализует значение как JS-литерал и экранирует < > & '."),
    dict(id="blacklist", title="Чёрный список вместо экранирования", desc="Сервер вырезает <script>, но остальные векторы проходят.",
         ref="PortSwigger: Reflected XSS into HTML context with most tags and attributes blocked",
         payloads=["<img src=x onerror=alert(1)>", "<ScRiPt>alert(1)</ScRiPt>"], fields=[("q", "Поиск", "test")], method="GET",
         fix="Чёрные списки обходятся (другие теги, события, регистр). Правильный подход: не фильтровать, а экранировать вывод по контексту."),
]

PATTERNS = [
    ("Автоэкранирование шаблонизатора", "Jinja2 заменяет < > & \" ' на сущности для {{ var }}. Опасность появляется, только когда вы пишете |safe или собираете HTML строками."),
    ("Экранирование по контексту", "Для тела HTML, атрибута, URL и JS нужны разные способы защиты: escape, escape + кавычки, проверка схемы, tojson."),
    ("Белый список схем URL", "Проверяем urlparse(url).scheme in (\"http\", \"https\"). Это надёжнее попыток искать «javascript:» в строке."),
    ("Content-Security-Policy", "Заголовок запрещает inline-скрипты и сторонние источники. Это защита второго уровня, она не заменяет экранирование."),
    ("|tojson", "Фильтр Jinja превращает значение в JSON-литерал, безопасный внутри <script>. Не склеивайте JS из строк вручную."),
]
TIPS = [
    "Считайте любой пользовательский ввод недоверенным, даже из заголовков и cookie.",
    "Экранируйте при выводе, а не при сохранении: контекст вывода известен только в момент вывода.",
    "Не используйте |safe и innerHTML для данных пользователя. Нужен HTML: пропустите его через санитайзер (DOMPurify, bleach).",
    "Включите CSP без 'unsafe-inline' и cookie с флагом HttpOnly: даже сработавший XSS украдёт меньше.",
    "Тестируйте каждый контекст отдельно: тело, атрибут, URL, JS-строка, CSS.",
]
SNIPPETS = [
    ("PHP", "echo htmlspecialchars($q, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');"),
    ("Node.js (Express + EJS)", "<%= q %>   // экранирует\n<%- q %>   // НЕ экранирует, избегайте"),
    ("JavaScript (DOM)", "el.textContent = userInput;        // безопасно\nel.innerHTML = DOMPurify.sanitize(html);  // если нужен HTML"),
]
