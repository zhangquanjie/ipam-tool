"""Application timestamps are UTC. User-entered application_time is a wall clock value."""
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones
from functools import lru_cache

from flask import g
from utils import setting


@lru_cache(maxsize=1)
def zones():
    preferred = ["UTC", "Asia/Dushanbe", "Asia/Shanghai", "Asia/Tashkent", "Asia/Almaty"]
    others = available_timezones() - set(preferred) - {"localtime", "Factory"}
    return preferred + sorted(others)


def zone():
    if not hasattr(g, "ipam_zone"):
        try:
            g.ipam_zone = ZoneInfo(setting("timezone", "UTC"))
        except (ValueError, ZoneInfoNotFoundError):
            g.ipam_zone = ZoneInfo("UTC")
    return g.ipam_zone


def local_time(value, fmt="%Y-%m-%d %H:%M:%S"):
    if not value:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(zone()).strftime(fmt)


def day_bounds(now):
    local = now.replace(tzinfo=timezone.utc).astimezone(zone())
    start = local.replace(hour=0, minute=0, second=0, microsecond=0)
    return tuple(t.astimezone(timezone.utc).replace(tzinfo=None)
                 for t in (start, start + timedelta(days=1)))
