"""XXE и CORS: безопасный бэкенд. DTD запрещены, Origin только из белого списка."""
import xml.etree.ElementTree as ET
from state import USERS, CURRENT, dumps
from labs.a02_integrations.common import TRUSTED


def _safe_parse(xml):
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:                                # DTD и внешние сущности запрещены
        return dict(out="400: DTD и внешние сущности запрещены.", status=400)
    try:
        return dict(out=f"Заказ принят: {ET.fromstring(xml).findtext('item')}")
    except ET.ParseError as e:
        return dict(out=f"Ошибка разбора XML: {e}", status=400)


def xxe_file(v):
    return _safe_parse(v.get("xml", ""))


def xxe_ssrf(v):
    return _safe_parse(v.get("xml", ""))


def _cors(origin):
    allowed = origin in TRUSTED                                                # только явный белый список
    h = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"} if allowed else {}
    body = dumps(USERS[CURRENT]) if allowed else "(заголовков CORS нет, браузер заблокирует чтение)"
    return dict(out="Заголовки ответа:\n" + ("\n".join(f"{k}: {x}" for k, x in h.items()) or "(нет)") + "\n\nТело:\n" + body)


def cors_reflect(v):
    return _cors(v.get("origin", ""))


def cors_null(v):
    return _cors(v.get("origin", ""))
