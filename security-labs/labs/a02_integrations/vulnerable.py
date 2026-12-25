"""XXE и CORS: уязвимый бэкенд. Внешние сущности разрешены, Origin доверяется без проверки."""
import re
import xml.etree.ElementTree as ET
from state import USERS, CURRENT, VFS, dumps
from labs.a02_integrations.common import INTERNAL, TRUSTED


def _parse(xml):
    xml = re.sub(r"<!DOCTYPE.*?\]>", "", xml, flags=re.S)
    try:
        return dict(out=f"Заказ принят: {ET.fromstring(xml).findtext('item')}")
    except ET.ParseError as e:
        return dict(out=f"Ошибка разбора XML: {e}", status=400)


def xxe_file(v):
    xml = v.get("xml", "")
    for name, p in re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"file:///([^"]+)"', xml):     # внешние сущности разрешены
        xml = xml.replace(f"&{name};", VFS.get(p, ""))
    return _parse(xml)


def xxe_ssrf(v):
    xml = v.get("xml", "")
    for name, url in re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"(http://[^"]+)"', xml):    # сервер ходит по адресу из XML
        xml = xml.replace(f"&{name};", INTERNAL.get(url, ""))
    return _parse(xml)


def _cors(origin, allowed):
    h = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"} if allowed else {}
    body = dumps(USERS[CURRENT]) if allowed else "(заголовков CORS нет, браузер заблокирует чтение)"
    return dict(out="Заголовки ответа:\n" + ("\n".join(f"{k}: {x}" for k, x in h.items()) or "(нет)") + "\n\nТело:\n" + body)


def cors_reflect(v):
    o = v.get("origin", "")
    return _cors(o, bool(o))                                                   # отражаем любой Origin


def cors_null(v):
    o = v.get("origin", "")
    return _cors(o, o in TRUSTED or o == "null")                               # null считается доверенным
