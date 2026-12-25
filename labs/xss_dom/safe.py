"""DOM XSS: серверная часть та же, исправление находится в JavaScript внутри шаблона (смотрите diff шаблона)."""


def hash_innerhtml(v):
    return {}


def document_write(v):
    return {}


def eval_hash(v):
    return {}


def open_redirect(v):
    return {}


def postmessage(v):
    return {}
