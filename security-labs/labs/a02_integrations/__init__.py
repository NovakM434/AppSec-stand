INFO = dict(title="XXE и CORS (интеграции)", intro="OWASP A02:2025: небезопасные настройки парсеров и междоменного доступа.")

EXAMPLES = [
    dict(id="xxe_file", title="XXE: чтение файлов", desc="XML-парсер разрешает внешние сущности и читает файлы сервера (в лабе: виртуальные файлы).",
         ref="PortSwigger: Exploiting XXE using external entities to retrieve files",
         payloads=['<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///secret/passwd.txt">]><order><item>&x;</item></order>'],
         fields=[("xml", "XML", "<order><item>book</item></order>")], method="POST",
         fix="Запретите DTD и внешние сущности в парсере. В реальных библиотеках используйте безопасные настройки или defusedxml."),
    dict(id="xxe_ssrf", title="XXE: запросы во внутреннюю сеть (SSRF)", desc="Внешняя сущность с http-адресом заставляет сервер обратиться к внутреннему сервису.",
         ref="PortSwigger: Exploiting XXE to perform SSRF attacks",
         payloads=['<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "http://internal-admin/secret">]><order><item>&x;</item></order>'],
         fields=[("xml", "XML", "<order><item>book</item></order>")], method="POST",
         fix="То же исправление: DTD отключены. Дополнительно ограничьте исходящие запросы сервера (allowlist адресов, сетевые политики)."),
    dict(id="cors_reflect", title="CORS: отражение любого Origin", desc="Сервер возвращает Origin из запроса в Access-Control-Allow-Origin и разрешает credentials.",
         ref="PortSwigger: CORS vulnerability with basic origin reflection",
         payloads=["Origin: https://evil.example"], fields=[("origin", "Origin запроса", "https://evil.example")], method="GET",
         fix="Не отражайте произвольный Origin. Разрешайте только явный список доверенных источников."),
    dict(id="cors_null", title="CORS: доверие к Origin: null", desc="В белый список добавлен null, который могут получить песочница iframe и локальные файлы.",
         ref="PortSwigger: CORS vulnerability with trusted null origin",
         payloads=["Origin: null"], fields=[("origin", "Origin запроса", "null")], method="GET",
         fix="Никогда не добавляйте null в список доверенных источников. Только конкретные https-origin ваших сервисов."),
]

PATTERNS = [
    ("Отключение DTD", "Самый надёжный способ защиты от XXE: парсер не принимает DOCTYPE и внешние сущности."),
    ("defusedxml", "Python-библиотека с безопасными настройками для разбора XML. Используйте её вместо стандартных парсеров для недоверенных данных."),
    ("Белый список Origin", "CORS-ответ формируется только для заранее перечисленных источников. Остальным заголовки CORS не отдаются."),
    ("Credentials и CORS", "Access-Control-Allow-Credentials: true вместе с широким Allow-Origin позволяет чужому сайту читать данные пользователя."),
    ("Ограничение исходящих запросов", "Сервер не должен свободно обращаться во внутреннюю сеть. Закрывайте это на уровне сети и приложения."),
]
TIPS = [
    "Если нужен XML, подумайте о JSON: он не поддерживает сущности.",
    "Отключайте всё лишнее в парсерах: DTD, внешние сущности, XInclude.",
    "CORS это не защита: он ослабляет политику одного origin. Включайте только там, где он нужен.",
    "Для API с cookie используйте SameSite и CSRF-токены в дополнение к CORS.",
    "Блокируйте доступ приложения к метаданным облака и внутренним адресам (SSRF-защита).",
]
SNIPPETS = [
    ("Python (defusedxml)", "from defusedxml.ElementTree import fromstring\nroot = fromstring(xml_text)   # DTD и внешние сущности запрещены"),
    ("Express (cors)", "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));"),
]
