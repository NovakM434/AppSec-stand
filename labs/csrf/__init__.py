"""CSRF: подделка межсайтового запроса."""
from labs.csrf.common import issue_token

INFO = dict(title="CSRF (подделка межсайтового запроса)", intro="OWASP A01:2025. Вы вошли как <b>alice</b> (id=2). Браузер сам прикладывает сессионную cookie к запросам с любого сайта, поэтому чужая страница может отправить действие от вашего имени. Получатели переводов: 1 (admin), 3 (bob). Записи: 1 и 2 (alice), 3 (bob).")

_token = lambda safe: issue_token() if safe else ""

EXAMPLES = [
    dict(id="update_email", title="Смена email", desc="Запрос смены email выполняется по одной сессионной cookie, без токена и проверки источника. Чужая страница отправит его от имени пользователя.",
         ref="PortSwigger: CSRF vulnerability with no defenses",
         payloads=["email=attacker@evil.test&csrf_token="],
         fields=[("email", "Новый email", "attacker@evil.test"), ("csrf_token", "CSRF-токен", _token)], method="POST",
         fix="Добавьте непредсказуемый токен, привязанный к сессии, и проверяйте его на каждом изменяющем запросе. Дополнительно сверяйте Origin/Referer и ставьте cookie SameSite=Lax или Strict."),
    dict(id="transfer", title="Перевод денег", desc="Получатель и сумма берутся из формы, а откуда пришёл запрос, сервер не проверяет. Скрытая форма на чужом сайте переведёт деньги жертвы.",
         ref="PortSwigger: CSRF vulnerability with no defenses",
         payloads=["to=3&amount=100&csrf_token="],
         fields=[("to", "Получатель (id)", "3"), ("amount", "Сумма", "100"), ("csrf_token", "CSRF-токен", _token)], method="POST",
         fix="Для денежных операций используйте токен и повторное подтверждение (пароль или одноразовый код). Токен нельзя передавать в URL."),
    dict(id="delete_item", title="Удаление записи по GET", desc="Удаление срабатывает на обычный GET, поэтому хватит тега img или ссылки. Безопасная версия принимает только POST и требует токен.",
         ref="PortSwigger: CSRF where token validation depends on request method",
         payloads=["id=1&csrf_token="],
         fields=[("id", "ID записи", "1"), ("csrf_token", "CSRF-токен", _token)], method="POST",
         fix="Изменение состояния только через POST/PUT/DELETE. Токен проверяйте для любого метода, а не только для POST, иначе защиту обойдут сменой метода."),
]

PATTERNS = [
    ("Anti-CSRF токен", "Сервер выдаёт случайный токен, привязанный к сессии, и требует его в каждом изменяющем запросе. Чужой сайт токен узнать не может."),
    ("Проверка Origin/Referer", "Сверяем заголовок Origin (или Referer) с собственным хостом. Это вторая линия защиты, основная остаётся за токеном."),
    ("SameSite cookie", "SameSite=Lax или Strict не отправляет cookie с межсайтовых запросов. Мера не заменяет токен: есть обходы и старые браузеры."),
    ("Только небезопасные методы", "GET не должен менять состояние. Изменения идут через POST/PUT/DELETE с проверкой токена."),
    ("Сравнение токена за постоянное время", "Используем hmac.compare_digest, чтобы не раскрывать токен по времени ответа."),
]
TIPS = [
    "Правило: каждый изменяющий запрос должен содержать то, чего не может знать чужой сайт (токен).",
    "Проверяйте токен для всех методов и не пропускайте запрос, если токена нет.",
    "Токен привязывайте к сессии пользователя, а не к общей таблице.",
    "Тестируйте: сделайте HTML-страницу с формой на другом хосте и отправьте её, пока вы залогинены.",
    "Для JSON API проверяйте Content-Type и пользуйтесь заголовком X-CSRF-Token или SameSite.",
]
SNIPPETS = [
    ("Flask-WTF", "from flask_wtf.csrf import CSRFProtect\nCSRFProtect(app)"),
    ("Django", "{% csrf_token %}  # в форме; middleware CsrfViewMiddleware включён по умолчанию"),
    ("Express.js", "app.use(csurf({ cookie: true }));\napp.get('/form', (req, res) => res.render('form', { csrfToken: req.csrfToken() }));"),
    ("Cookie", "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax"),
]
