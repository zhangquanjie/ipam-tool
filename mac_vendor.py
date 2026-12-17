"""Offline IEEE assignment lookup. Source and license are kept in registry/."""
import gzip
import json
from functools import lru_cache
from pathlib import Path
import re


@lru_cache(maxsize=1)
def registry():
    path = Path(__file__).resolve().parent / "registry" / "oui.json.gz"
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def normalized_mac(value):
    token = re.sub(r"[:.\s-]", "", value or "").upper()
    return token if re.fullmatch("[0-9A-F]{12}", token) else ""


@lru_cache(maxsize=16384)
def vendor(value):
    if not value:
        return ""
    digits = normalized_mac(value)
    if not digits or digits == "000000000000":
        return "无效 MAC"
    if digits == "FFFFFFFFFFFF":
        return "广播地址"
    if int(digits[:2], 16) & 1:
        return "组播地址"
    if int(digits[:2], 16) & 2:
        return "本地管理地址"
    names = registry()
    for length in (9, 7, 6):
        name = names.get(digits[:length])
        if name:
            return name
    return "未识别"
