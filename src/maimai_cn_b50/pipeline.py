"""二维码登录、逐曲成绩拉取、格式转换和水鱼推送。"""

import json
import os
import time
from pathlib import Path

from . import api
from .aimedb import login_with_qr
from .divingfish import fetch_username, push_records

DEFAULT_MUSIC_MAP = Path(__file__).resolve().parents[2] / "data" / "music_map.json"
FC_MAP = {0: "", 1: "fc", 2: "fcp", 3: "ap", 4: "app"}
FS_MAP = {0: "", 1: "fs", 2: "fsp", 3: "fsd", 4: "fsdp"}
RETRY_STAGES = {"aimedb", "login", "fetch"}


class StageError(Exception):
    def __init__(self, stage: str, message: str):
        super().__init__(message)
        self.stage = stage
        self.message = message


def load_titles(path: Path | str | None = None) -> dict[int, str]:
    music_path = Path(
        path or os.environ.get("B50_MUSIC_JSON") or DEFAULT_MUSIC_MAP
    )
    data = json.loads(music_path.read_text(encoding="utf-8-sig"))
    return {int(item["id"]): item["name"] for item in data}


def fetch_all_music(user_id: int, cookie: str | None) -> list[dict]:
    rows: list[dict] = []
    next_index = 0
    for _page in range(60):
        response, _cookie = api.call_api_retry(
            "GetUserMusicApi",
            {
                "userId": user_id,
                "nextIndex": next_index,
                "maxCount": 50,
            },
            user_id,
            cookie,
        )
        for item in response.get("userMusicList") or []:
            rows.extend(item.get("userMusicDetailList") or [])
        next_index = response.get("nextIndex") or 0
        if not next_index:
            break
    return rows


def convert_records(
    rows: list[dict],
    titles: dict[int, str],
) -> tuple[list[dict], dict[str, int], list[dict]]:
    records: list[dict] = []
    play_counts: dict[str, int] = {}
    skipped: list[dict] = []
    for row in rows:
        music_id = row.get("musicId") or 0
        level = row.get("level") or 0
        achievement = row.get("achievement") or 0
        if music_id <= 0 or music_id >= 100000 or level > 4:
            continue
        title = titles.get(music_id)
        play_count = row.get("playCount") or 0
        if title and play_count > 0:
            play_counts[f"{music_id}_{level}"] = play_count
        if achievement <= 0:
            continue
        if not title:
            skipped.append(
                {
                    "musicId": music_id,
                    "level": level,
                    "achievement": achievement,
                }
            )
            continue
        records.append(
            {
                "title": title,
                "level_index": level,
                "achievements": achievement / 10000.0,
                "fc": FC_MAP.get(row.get("comboStatus") or 0, ""),
                "fs": FS_MAP.get(row.get("syncStatus") or 0, ""),
                "dxScore": row.get("deluxscoreMax") or 0,
                "type": "DX" if music_id >= 10000 else "SD",
            }
        )
    return records, play_counts, skipped


def _run_once(
    qr_code: str,
    import_token: str,
    keychip: str,
    region_id: int,
    place_id: int,
    music_map: Path | str | None,
) -> dict:
    titles = load_titles(music_map)
    try:
        login = login_with_qr(qr_code, keychip)
    except Exception as exc:
        raise StageError("aimedb", str(exc)[:120]) from exc
    if login.get("errorID") != 0:
        raise StageError("qr", f"errorID={login.get('errorID')}")
    user_id = login["userID"]
    game_token = login["token"]

    try:
        preview, cookie = api.call_api_retry(
            "GetUserPreviewApi",
            {
                "userId": user_id,
                "segaIdAuthKey": "",
                "token": game_token,
                "clientId": api.CLIENT_ID,
            },
            user_id,
        )
    except Exception as exc:
        raise StageError("login", str(exc)[:120]) from exc

    if not bool(preview.get("isLogin")):
        now = int(time.time())
        try:
            login_response, login_cookie = api.call_api_retry(
                "UserLoginApi",
                {
                    "userId": user_id,
                    "accessCode": "",
                    "regionId": region_id,
                    "placeId": place_id,
                    "clientId": api.CLIENT_ID,
                    "dateTime": now - 600,
                    "loginDateTime": now,
                    "isContinue": False,
                    "genericFlag": 0,
                    "token": game_token,
                },
                user_id,
                cookie,
            )
        except Exception as exc:
            raise StageError("login", str(exc)[:120]) from exc
        cookie = login_cookie or cookie
        return_code = login_response.get("returnCode") or 1
        if return_code != 1:
            stage = "qr" if return_code == 100 else "login"
            raise StageError(stage, f"UserLogin returnCode={return_code}")

    try:
        rows = fetch_all_music(user_id, cookie)
    except Exception as exc:
        raise StageError("fetch", str(exc)[:120]) from exc

    records, play_counts, skipped = convert_records(rows, titles)
    if not records:
        raise StageError("parse", "没有可推送的有效成绩")

    try:
        response = push_records(records, import_token)
    except Exception as exc:
        raise StageError("push", str(exc)[:120]) from exc
    if response.status_code != 200:
        raise StageError(
            "push", f"HTTP {response.status_code} {response.text[:100]}"
        )

    result = {
        "ok": True,
        "http": response.status_code,
        "name": preview.get("userName") or "?",
        "rating": preview.get("playerRating") or 0,
        "pushed": len(records),
        "source_records": len(rows),
        "play_counts": play_counts,
        "skipped": skipped[:20],
    }
    try:
        body = response.json()
        result["response"] = str(body)[:150]
    except Exception:
        result["response"] = response.text[:150]
    username = fetch_username(import_token)
    if username:
        result["df_username"] = username
    return result


def run(
    qr_code: str,
    import_token: str,
    *,
    keychip: str | None = None,
    region_id: int | None = None,
    place_id: int | None = None,
    music_map: Path | str | None = None,
) -> dict:
    keychip = keychip or os.environ.get("MAIMAI_KEYCHIP", "")
    region_id = region_id or int(os.environ.get("MAIMAI_REGION_ID", "1"))
    place_id = place_id or int(os.environ.get("MAIMAI_PLACE_ID", "5229"))
    try:
        for attempt in range(2):
            try:
                return _run_once(
                    qr_code,
                    import_token,
                    keychip,
                    region_id,
                    place_id,
                    music_map,
                )
            except StageError as exc:
                if attempt == 0 and exc.stage in RETRY_STAGES:
                    time.sleep(8)
                    continue
                return {
                    "ok": False,
                    "stage": exc.stage,
                    "error": exc.message,
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "stage": "other",
                    "error": str(exc)[:150],
                }
    finally:
        api.close_all()
