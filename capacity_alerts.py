from datetime import datetime
from threading import Lock

from extensions import db
from models import CapacityState, Subnet
from routes.capacity import subnet_capacities
from utils import setting, log

LABELS = dict(normal="正常", warning="关注", low="紧张", critical="严重")
_lock = Lock()


def thresholds():
    return tuple(map(int, setting("capacity_limits", "20,10,5").split(",")))


def evaluate():
    with _lock:
        subnets = Subnet.query.all()
        caps = subnet_capacities(subnets)
        states = {s.subnet_id:s for s in CapacityState.query.all()}
        for subnet in subnets:
            cap = caps[subnet.id]
            state = states.get(subnet.id)
            old = state.level if state else "normal"
            if old == cap.level:
                continue
            db.session.merge(CapacityState(subnet_id=subnet.id, level=cap.level, changed=datetime.utcnow()))
            log("地址容量恢复" if cap.level == "normal" else "地址容量预警",
                f"{subnet.scope_label} {subnet.name} {subnet.cidr} · {LABELS[old]} → {LABELS[cap.level]} · "
                f"剩余 {cap.free}/{cap.total} ({cap.percent:.2f}%)")


def scheduled_capacity(app):
    with app.app_context():
        evaluate()
