from labs.a04.common import jwt_default

INFO = dict(title="Криптографические ошибки", intro="OWASP A04:2025: слабые хэши, JWT, предсказуемые токены, самодельное шифрование.")

EXAMPLES = [
    dict(id="weak_hash", title="Слабое хранение паролей (MD5)", desc="Пароли хранятся как MD5 без соли и ломаются по словарю.",
         ref="OWASP A04:2025: CWE-327 / CWE-916", payloads=["qwerty,letmein,password123"],
         fields=[("wordlist", "Словарь через запятую", "123456,password,qwerty,letmein,password123")], method="GET",
         fix="Храните пароли через медленный хэш с солью (PBKDF2, bcrypt, argon2). Соль делает бесполезными готовые таблицы."),
    dict(id="jwt", title="JWT: слабый ключ и alg=none", desc="Сервер подписывает токены словом «secret» и принимает alg=none.",
         ref="PortSwigger: JWT authentication bypass via weak signing key / flawed signature verification",
         payloads=['{"alg":"none","typ":"JWT"} + {"sub":"alice","role":"admin"} + пустая подпись',
                   "python3 -c \"import jwt;print(jwt.encode({'sub':'alice','role':'admin'},'secret','HS256'))\""],
         fields=[("token", "JWT", jwt_default)], method="GET",
         fix="Жёстко фиксируйте алгоритм (HS256), не принимайте alg=none и используйте длинный случайный секрет."),
    dict(id="reset_token", title="Предсказуемый токен сброса", desc="Токен = MD5 от имени пользователя, его можно вычислить.",
         ref="OWASP A04:2025: CWE-331 Insufficient Entropy",
         payloads=["python3 -c \"import hashlib;print(hashlib.md5(b'admin').hexdigest())\""],
         fields=[("username", "Пользователь", "admin"), ("token", "Токен (пусто = запросить)", ""), ("new_password", "Новый пароль", "")], method="GET",
         fix="Генерируйте токены криптостойким генератором (secrets.token_urlsafe), храните на сервере и сравнивайте через compare_digest."),
    dict(id="weak_crypto", title="Самодельное шифрование (XOR)", desc="Номер карты «зашифрован» XOR одним байтом. Ключ подбирается за 256 попыток.",
         ref="OWASP A04:2025: CWE-327 Broken or Risky Crypto Algorithm", payloads=["key=5a", "key=00 ... ff (перебор)"],
         fields=[("key", "Ключ (hex-байт)", "00")], method="GET",
         fix="Не изобретайте шифрование. Номер карты лучше вовсе не хранить: используйте токенизацию и храните последние 4 цифры."),
    dict(id="cookie", title="Cookie без флагов и пароль в URL", desc="Вход возможен через GET (пароль попадает в URL и логи), cookie без HttpOnly/Secure/SameSite.",
         ref="OWASP A04:2025: передача данных в открытом виде (CWE-319)", payloads=["/a04/cookie?username=alice&password=alicepw"],
         fields=[("username", "Логин", "alice"), ("password", "Пароль", "alicepw")], method="POST",
         fix="Принимайте логин только через POST и ставьте cookie с флагами HttpOnly, Secure и SameSite."),
]

PATTERNS = [
    ("Соль + медленный хэш", "Уникальная соль на пользователя и функция с настраиваемой стоимостью (PBKDF2, bcrypt, argon2) делают перебор дорогим."),
    ("secrets вместо random", "Модуль secrets использует криптостойкий источник случайности. random предсказуем и для токенов не подходит."),
    ("compare_digest", "Сравнение секретов за постоянное время защищает от атак по времени ответа."),
    ("Фиксированный алгоритм подписи", "Алгоритм JWT задаёт сервер, а не заголовок токена. Иначе возможны alg=none и подмена алгоритма."),
    ("Флаги cookie", "HttpOnly скрывает cookie от JS, Secure отправляет только по HTTPS, SameSite ограничивает кросс-сайтовые запросы."),
]
TIPS = [
    "Используйте готовые проверенные библиотеки и протоколы. Не придумывайте собственную криптографию.",
    "Шифруйте данные при передаче (TLS) и храните только то, что действительно нужно.",
    "Храните ключи отдельно от данных и умейте их ротировать.",
    "Не кладите секреты в код и репозиторий. Используйте менеджер секретов.",
    "Для паролей подходят argon2id или bcrypt с актуальными параметрами стоимости.",
]
SNIPPETS = [
    ("Python (argon2)", "from argon2 import PasswordHasher\nph = PasswordHasher()\nhash = ph.hash(password)\nph.verify(hash, password)"),
    ("Node.js (bcrypt)", "const hash = await bcrypt.hash(password, 12);\nconst ok = await bcrypt.compare(password, hash);"),
]
