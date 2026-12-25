INFO = dict(title="DOM XSS", intro="Уязвимость целиком в браузерном JavaScript: источник (hash, query, postMessage) попадает в опасный приёмник (sink).")

EXAMPLES = [
    dict(id="hash_innerhtml", title="location.hash → innerHTML", desc="Фрагмент URL (после #) записывается в DOM как HTML. Добавьте payload после # в адресной строке.",
         ref="PortSwigger: DOM XSS in innerHTML sink using source location.search/hash",
         payloads=["/xss_dom/hash_innerhtml#<img src=x onerror=alert(1)>"], fields=[], method="GET",
         fix="Не передавайте недоверенные данные в innerHTML. textContent вставляет их как текст, а не как разметку."),
    dict(id="document_write", title="location.search → document.write", desc="Параметр name читается из URL и пишется через document.write.",
         ref="PortSwigger: DOM XSS in document.write sink using source location.search",
         payloads=["<img src=x onerror=alert(1)>"], fields=[("name", "Имя", "Ivan")], method="GET",
         fix="Не используйте document.write. Создавайте элементы через createElement и задавайте текст через textContent."),
    dict(id="eval_hash", title="location.hash → eval", desc="Настройка темы из хэша выполняется через eval.",
         ref="PortSwigger: DOM XSS via eval / client-side code injection",
         payloads=["/xss_dom/eval_hash#alert(1)"], fields=[], method="GET",
         fix="Никогда не используйте eval для данных из URL. Проверяйте значение по белому списку допустимых вариантов."),
    dict(id="open_redirect", title="Редирект на javascript: URL", desc="Параметр next используется как адрес перехода.",
         ref="PortSwigger: DOM-based open redirection / javascript: URL",
         payloads=["javascript:alert(1)"], fields=[("next", "next", "/")], method="GET",
         fix="Разбирайте URL через new URL() и разрешайте только тот же origin и схемы http/https."),
    dict(id="postmessage", title="postMessage без проверки origin", desc="Страница принимает сообщения от любого окна и вставляет их как HTML.",
         ref="PortSwigger: DOM XSS using web messages",
         payloads=["<img src=x onerror=alert(1)>"], fields=[], method="GET",
         fix="В обработчике message всегда проверяйте event.origin и не вставляйте данные через innerHTML."),
]

PATTERNS = [
    ("Source и sink", "Source: откуда приходят данные (location.hash, search, postMessage). Sink: куда они попадают (innerHTML, document.write, eval, location). Уязвимость там, где source доходит до sink без обработки."),
    ("textContent вместо innerHTML", "textContent всегда вставляет строку как текст. innerHTML разбирает её как HTML."),
    ("Белый список значений", "Вместо eval или прямой подстановки сравниваем с допустимыми значениями: [\"light\", \"dark\"].includes(x)."),
    ("new URL() и проверка origin", "Разбор URL стандартным парсером и сравнение origin надёжнее регулярных выражений."),
    ("Проверка event.origin", "Для postMessage принимаем сообщения только от доверенного origin."),
]
TIPS = [
    "DOM XSS не виден в ответе сервера: смотрите исходный код страницы и JS, а не только HTML ответа.",
    "Ищите в коде опасные sink: innerHTML, outerHTML, document.write, eval, setTimeout(строка), location, src/href.",
    "Не пишите cookie и токены в место, доступное из JS (используйте HttpOnly).",
    "Включите Trusted Types и строгую CSP, если поддерживаете современные браузеры.",
    "Используйте фреймворки с автоэкранированием (React, Vue) и избегайте их аналогов innerHTML (dangerouslySetInnerHTML, v-html).",
]
SNIPPETS = [
    ("React", "<p>{userInput}</p>              // безопасно\n<p dangerouslySetInnerHTML={{__html: userInput}} />  // опасно"),
    ("Trusted Types (CSP)", "Content-Security-Policy: require-trusted-types-for 'script'"),
]
