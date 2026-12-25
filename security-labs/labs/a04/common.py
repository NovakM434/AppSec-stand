"""Общие данные и JWT-хелперы."""
import os, json, hmac, hashlib, base64, secrets

PW = {"admin": "password123", "alice": "qwerty", "bob": "letmein"}
SALTS = {u: os.urandom(8) for u in PW}
PBK_ITER = 100_000
SAFE_SECRET = secrets.token_hex(32)
WEAK_SECRET = "secret"
CARD, XOR_KEY = "4111111111111111", 0x5A
LOGINS = {"alice": "alicepw", "bob": "bobpw"}


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hs256(data, secret):
    return b64e(hmac.new(secret.encode(), data.encode(), hashlib.sha256).digest())


def jwt_make(payload, secret):
    h = b64e(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64e(json.dumps(payload).encode())
    return f"{h}.{p}.{hs256(h + '.' + p, secret)}"


def jwt_default(safe):
    return jwt_make({"sub": "alice", "role": "user"}, SAFE_SECRET if safe else WEAK_SECRET)
