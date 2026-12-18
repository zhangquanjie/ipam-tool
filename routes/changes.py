import json
from datetime import date, datetime, time, timedelta, timezone

from flask import Blueprint, render_template, request, abort
from flask_login import login_required

from change_history import FIELDS
from extensions import db
from models import ChangeRecord as C
from time_display import zone
from utils import admin_required
from .lists import paginate

changes_bp = Blueprint("changes", __name__)


@changes_bp.get("/changes")
@login_required
@admin_required
def index():
    query = C.query
    for key in ("category", "operation", "operator"):
        if value := request.args.get(key, "").strip():
            query = query.filter(getattr(C, key) == value)
    if q := request.args.get("q", "").strip()[:128]:
        terms = {q, json.dumps(q, ensure_ascii=True)[1:-1]}
        query = query.filter(db.or_(C.target.icontains(q, autoescape=True),
            *(db.cast(C.changes, db.Text).icontains(t, autoescape=True) for t in terms)))
    for key in ("start","end"):
        if raw := request.args.get(key):
            try:
                day = date.fromisoformat(raw) + timedelta(days=int(key=="end"))
                bound = datetime.combine(day,time.min,zone()).astimezone(timezone.utc).replace(tzinfo=None)
            except (ValueError, OverflowError):
                abort(400)
            query = query.filter(C.created_at >= bound if key=="start" else C.created_at < bound)
    p = paginate(query.order_by(C.id.desc()), C)
    return render_template("changes.html", pagination=p, categories=[v[0] for v in FIELDS.values()])
