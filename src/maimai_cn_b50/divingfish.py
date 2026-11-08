"""DivingFish update_records / records HTTP 接口。"""

import time

import httpx

UPDATE_URL = "https://www.diving-fish.com/api/maimaidxprober/player/update_records"
RECORDS_URL = "https://www.diving-fish.com/api/maimaidxprober/player/records"


def push_records(records: list[dict], import_token: str, timeout: float = 90.0):
    last_exception = None
    last_5xx = None
    for index in range(3):
        try:
            response = httpx.post(
                UPDATE_URL,
                headers={"Import-Token": import_token},
                json=records,
                timeout=timeout,
            )
            if response.status_code < 500:
                return response
            last_5xx = response
        except Exception as exc:
            last_exception = exc
        if index < 2:
            time.sleep([2, 5][index])
    if last_5xx is not None:
        raise RuntimeError(
            f"HTTP {last_5xx.status_code} {last_5xx.text[:100]}"
        )
    raise RuntimeError(str(last_exception)[:120])


def fetch_username(import_token: str, timeout: float = 30.0) -> str | None:
    try:
        response = httpx.get(
            RECORDS_URL,
            headers={"Import-Token": import_token},
            timeout=timeout,
        )
        return (response.json() or {}).get("username")
    except Exception:
        return None
