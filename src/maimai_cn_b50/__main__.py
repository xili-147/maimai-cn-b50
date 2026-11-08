"""命令行入口：python -m maimai_cn_b50 QR IMPORT_TOKEN --keychip KEYCHIP。"""

import argparse
import json

from .pipeline import run


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("qr_code", help="SGWCMAID 机台登录二维码")
    parser.add_argument("import_token", help="DivingFish Import-Token")
    parser.add_argument(
        "--keychip",
        default=None,
        help="完整 Keychip；也可设置 MAIMAI_KEYCHIP",
    )
    parser.add_argument("--region-id", type=int, default=None)
    parser.add_argument("--place-id", type=int, default=None)
    parser.add_argument("--music-map", default=None)
    args = parser.parse_args()
    result = run(
        args.qr_code,
        args.import_token,
        keychip=args.keychip,
        region_id=args.region_id,
        place_id=args.place_id,
        music_map=args.music_map,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
