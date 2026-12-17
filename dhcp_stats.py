"""Latest successful observation for each device/pool on each local day."""
from collections import Counter
from datetime import timezone

from extensions import db
from models import DhcpDaily, DhcpSource, DhcpBinding
from time_display import zone


def record_day(did, pools, counts, timestamp):
    day = timestamp.replace(tzinfo=timezone.utc).astimezone(zone()).date()
    existing = {r.pool: r for r in DhcpDaily.query.filter_by(device_id=did, day=day)}
    for name in pools:
        row = existing.pop(name, None)
        if row is None:
            row = DhcpDaily(day=day, device_id=did, pool=name)
            db.session.add(row)
        row.bindings = counts[name]
        row.observed_at = timestamp
    for old in existing.values():
        db.session.delete(old)


def seed_latest():
    """Use only the last known successful snapshot, never project it into past dates."""
    for source in DhcpSource.query.filter(DhcpSource.last_success.isnot(None)):
        if not DhcpDaily.query.filter_by(device_id=source.device_id).first():
            counts = Counter(p for (p,) in db.session.query(DhcpBinding.pool)
                             .filter_by(active=True, device_id=source.device_id))
            record_day(source.device_id, source.pools or {}, counts, source.last_success)
    db.session.commit()
