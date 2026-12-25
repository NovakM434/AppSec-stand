INFO = dict(title="Path traversal (обход каталога)", intro="OWASP A01:2025. Сервер отдаёт файлы из каталога docs/. Цель: прочитать файлы из secret/.")

EXAMPLES = [
    dict(id="simple", title="Простой ../", desc="Имя файла подставляется в путь без проверки выхода из каталога.",
         ref="PortSwigger: File path traversal, simple case", payloads=["../secret/passwd.txt"], fields=[("name", "Файл", "readme.txt")], method="GET",
         fix="Нормализуйте путь и проверьте, что результат остаётся внутри базового каталога (safe_join). Проверка только на ../ в строке ненадёжна."),
    dict(id="strip_bypass", title="Нерекурсивная очистка ../", desc="Сервер один раз удаляет ../ из имени, и вложенный вариант обходит фильтр.",
         ref="PortSwigger: File path traversal, traversal sequences stripped non-recursively", payloads=["....//secret/passwd.txt"], fields=[("name", "Файл", "readme.txt")], method="GET",
         fix="Не чистите ввод заменой. Нормализуйте и проверяйте итоговый путь: ....// после очистки превращается в ../, а проверка границы каталога его поймает."),
    dict(id="absolute", title="Абсолютный путь", desc="Если имя начинается с /, оно используется как путь от корня.",
         ref="PortSwigger: File path traversal, traversal sequences blocked with absolute path bypass", payloads=["/secret/passwd.txt"], fields=[("name", "Файл", "readme.txt")], method="GET",
         fix="Абсолютные пути отклоняйте, а итоговый путь собирайте относительно базового каталога и проверяйте границу."),
    dict(id="encoded", title="URL-кодирование ../", desc="Фильтр ищет ../ до декодирования, а путь используется после декодирования.",
         ref="PortSwigger: File path traversal, traversal sequences stripped with superfluous URL-decode", payloads=["..%2fsecret%2fpasswd.txt", "%2e%2e%2fsecret%2fpasswd.txt"], fields=[("name", "Файл", "readme.txt")], method="GET",
         fix="Декодируйте ввод ДО проверок и проверяйте итоговый путь. Порядок «проверка, потом декодирование» всегда уязвим."),
]

PATTERNS = [
    ("safe_join()", "Функция собирает путь из базового каталога и имени, нормализует результат и проверяет, что он начинается с базового каталога."),
    ("Нормализация пути", "posixpath.normpath / os.path.realpath раскрывают .. и символические ссылки. Проверку делаем после нормализации."),
    ("Проверка после декодирования", "Сначала приводим ввод к итоговому виду (URL-декодирование), потом проверяем. Иначе фильтр видит одно, а файловая система другое."),
    ("Белый список файлов", "Лучший вариант: клиент передаёт идентификатор (id), а сервер сам сопоставляет его с файлом."),
    ("Права процесса", "Сервис не должен читать то, что ему не нужно: ограничьте права ОС и используйте chroot или контейнер."),
]
TIPS = [
    "Лучший способ избежать traversal: не использовать ввод пользователя в путях к файлам вообще (используйте id).",
    "Не пытайтесь «вычистить» ../ заменой: обходов слишком много (....//, кодирование, ..\\).",
    "Проверяйте итоговый путь после нормализации, а не исходную строку.",
    "Учитывайте разные ОС: на Windows разделитель \\ и диски (C:\\).",
    "Храните загружаемые файлы вне веб-корня и отдавайте их через контроллер с авторизацией.",
]
SNIPPETS = [
    ("Python", "from pathlib import Path\nbase = Path('/srv/docs').resolve()\npath = (base / name).resolve()\nif not path.is_relative_to(base):\n    abort(403)"),
    ("Node.js", "const base = path.resolve('/srv/docs');\nconst p = path.resolve(base, name);\nif (!p.startsWith(base + path.sep)) return res.sendStatus(403);"),
]
