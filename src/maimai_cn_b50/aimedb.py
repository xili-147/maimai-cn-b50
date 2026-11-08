"""aimedb：一次性二维码兑换 userId 与会话 token。"""

import hashlib
import json
from datetime import datetime, timedelta, timezone

import httpx

AIME_URL = "http://ai.sys-allnet.cn/wc_aime/api/get_data"
SIGN_SALT = "XcW5FW4cPArBXEk4vzKz3CIrMuA5EVVW"


def login_with_qr(qr_code: str, keychip: str, timeout: float = 25.0) -> dict:
    if not qr_code.startswith("SGWCMAID"):
        raise ValueError("二维码必须以 SGWCMAID 开头")
    if not keychip or "X" in keychip.upper():
        raise ValueError("请通过 --keychip 或 MAIMAI_KEYCHIP 提供完整 Keychip")
    timestamp = datetime.now(timezone(timedelta(hours=8))).strftime("%y%m%d%H%M%S")
    signature = hashlib.sha256(
        (keychip + timestamp + SIGN_SALT).encode()
    ).hexdigest().upper()
    body = json.dumps(
        {
            "chipID": keychip,
            "openGameID": "MAID",
            "key": signature,
            "qrCode": qr_code[20:],
            "timestamp": timestamp,
            "titlekey": "SDGB",
        },
        separators=(",", ":"),
    ).encode()
    response = httpx.post(
        AIME_URL,
        headers={"User-Agent": "WC_AIME_LIB", "Connection": "Keep-Alive"},
        content=body,
        timeout=timeout,
    )
    if not response.content.strip():
        raise RuntimeError(f"aimedb 返回空响应，HTTP {response.status_code}")
    try:
        return response.json()
    except Exception as exc:
        raise RuntimeError(
            f"aimedb 返回非 JSON 响应，HTTP {response.status_code}"
        ) from exc
