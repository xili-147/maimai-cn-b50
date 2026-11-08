"""42081 国服业务 API：路由、AES(zlib)、会话 Cookie 与连接池。"""

import hashlib
import json
import os
import re
import threading
import time
import zlib

from .crypto import aes_dec, aes_enc
from .raw_tls_game import GameTLS

HOST = os.environ.get("MAIMAI_GAME_HOST", "maimai-gm.wahlap.com")
IP = os.environ.get("MAIMAI_GAME_IP", "114.117.135.114")
PORT = int(os.environ.get("MAIMAI_GAME_PORT", "42081"))
OBF = "8bF76dE9"
CLIENT_ID = os.environ.get("MAIMAI_CLIENT_ID", "A63E01C2805")
API_VER = "1.55"

_TLS_LOCAL = threading.local()


def _pool() -> dict:
    pool = getattr(_TLS_LOCAL, "pool", None)
    if pool is None:
        pool = {}
        _TLS_LOCAL.pool = pool
    return pool


def seg(api: str) -> str:
    return hashlib.md5((api + "MaimaiChn" + OBF).encode()).hexdigest()


def _get_tls() -> GameTLS:
    key = f"{HOST}:{PORT}"
    pool = _pool()
    tls = pool.get(key)
    if tls is None or getattr(tls, "closed", False):
        tls = GameTLS(HOST, IP, PORT)
        tls.handshake()
        pool[key] = tls
    return tls


def close_all() -> None:
    pool = getattr(_TLS_LOCAL, "pool", None)
    if not pool:
        return
    for tls in list(pool.values()):
        try:
            tls.close()
        except Exception:
            pass
    pool.clear()


def call_api(
    api: str,
    packet: dict,
    user_id: int = 0,
    cookie: str | None = None,
) -> tuple[dict, str | None]:
    key = f"{HOST}:{PORT}"
    try:
        tls = _get_tls()
        route = seg(api)
        raw_body = json.dumps(packet, separators=(",", ":")).encode()
        body = aes_enc(zlib.compress(raw_body, 9))
        headers = {
            "User-Agent": f"{route}#{user_id or CLIENT_ID}",
            "Content-Type": "application/json",
            "charset": "UTF-8",
            "Mai-Encoding": API_VER,
            "number": "0",
            "Content-Encoding": "deflate",
        }
        if cookie:
            headers["Cookie"] = cookie
        status, response, response_headers = tls.post_with_headers(
            f"/Maimai2Servlet/{route}", headers, body
        )
        if status != 200 or not response:
            raise RuntimeError(f"HTTP {status}, {len(response)} bytes")
        payload = zlib.decompress(aes_dec(response))
        new_cookie = None
        for name, value in response_headers:
            if name.lower() == "set-cookie":
                match = re.search(r"JSESSIONID=([^;,]+)", value, re.I)
                if match:
                    new_cookie = "JSESSIONID=" + match.group(1).strip()
        return json.loads(payload), new_cookie
    except Exception:
        _pool().pop(key, None)
        raise


def call_api_retry(
    api: str,
    packet: dict,
    user_id: int = 0,
    cookie: str | None = None,
    tries: int = 3,
) -> tuple[dict, str | None]:
    last_error = None
    for index in range(tries):
        try:
            return call_api(api, packet, user_id, cookie)
        except Exception as exc:
            last_error = exc
            if index < tries - 1:
                time.sleep([1, 3, 7][index])
    raise last_error
