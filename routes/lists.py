from ipaddress import ip_interface
from urllib.parse import urlencode

from flask import request
from sqlalchemy.dialects.postgresql import INET
from extensions import db

SIZES = (10, 30, 50, 100, 200)


def size():
    n = request.args.get("size", type=int)
    return n if n in SIZES else 30


def link(**changes):
    args = request.args.to_dict()
    args.update(changes)
    return "?" + urlencode({k: v for k, v in args.items() if v is not None})


def ip_key(value):
    try:
        addr = ip_interface(value)
        return f"{addr.version}{int(addr.ip):039d}/{addr.network.prefixlen:03d}"
    except ValueError:
        return None


def paginate(query, model, default=None, key="page", fallback=None):
    fields = {}
    for name in ("ip", "host", "cidr", "gateway"):
        if hasattr(model, name):
            col = getattr(model, name)
            if db.engine.dialect.name == "postgresql":
                fields[name] = db.case((db.func.pg_input_is_valid(col, "inet"), db.cast(col, INET)))
            else:
                db.session.connection().connection.create_function("ip_key", 1, ip_key)
                fields[name] = db.func.ip_key(col)
    if hasattr(model, "mac"):
        mac = db.func.lower(db.func.trim(model.mac))
        for sep in (":", "-", "."):
            mac = db.func.replace(mac, sep, "")
        fields["mac"] = db.func.nullif(mac, "")
    for name in ("last_seen", "discovered_at", "expires"):
        if hasattr(model, name):
            fields[name] = getattr(model, name)
    selected = request.args.get("sort_by")
    field = fields.get(selected, fields.get(default))
    if field is None and fallback is not None:
        query = query.order_by(fallback.nulls_last())
    if field is not None:
        if request.args.get("order", "desc" if not selected and default in ("last_seen", "discovered_at") else "asc") == "desc":
            field = field.desc()
        query = query.order_by(field.nulls_last())
    query = query.order_by(model.id)
    page = min(10**10, max(1, request.args.get(key, 1, type=int)))
    result = query.paginate(page=page, per_page=size(), error_out=False)
    if page > 1 and not result.items:
        result = query.paginate(page=max(1, result.pages), per_page=size(), error_out=False)
    return result
