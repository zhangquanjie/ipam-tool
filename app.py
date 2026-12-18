from time_display import local_time, zone
import os
from flask import Flask
from sqlalchemy import inspect, text

# 1. 导入基础底座
from extensions import db, login_manager
from models import User, AppSetting
from utils import setting, set_setting, decrypt_secret

# 2. 导入我们的四块“业务板卡” (蓝图)
from routes.auth import auth_bp
from routes.system import system_bp
from routes.ips import ips_bp
from routes.auto import auto_bp

# 3. 导入后台定时任务引擎
from scanner import start_scheduler


def migrate_schema(app):
    """自动升级数据库表结构的脚本"""
    with app.app_context():
        inspector = inspect(db.engine)
        tables = inspector.get_table_names()
        from subnet_scope import migrate
        migrate(inspector)

        if "ip_address" in tables:
            cols = {c["name"] for c in inspector.get_columns("ip_address")}
            wanted = {
                "arp_mac": "VARCHAR(64) DEFAULT ''",
                "vlan": "VARCHAR(32) DEFAULT ''", "login_method": "VARCHAR(120) DEFAULT ''",
                "login_ports": "VARCHAR(120) DEFAULT ''", "login_username": "VARCHAR(120) DEFAULT ''",
                "login_password": "TEXT DEFAULT ''", "application_time": "TIMESTAMP NULL",
            }
            for name, ddl in wanted.items():
                if name not in cols:
                    db.session.execute(text(f"ALTER TABLE ip_address ADD COLUMN {name} {ddl}"))

        if "network_device" in tables:
            cols = {c["name"] for c in inspector.get_columns("network_device")}
            if "snmp_community" not in cols:
                db.session.execute(text("ALTER TABLE network_device ADD COLUMN snmp_community TEXT DEFAULT ''"))

        if "subnet" in tables:
            cols = {c["name"] for c in inspector.get_columns("subnet")}
            if "auto_created" not in cols:
                db.session.execute(text("ALTER TABLE subnet ADD COLUMN auto_created BOOLEAN NOT NULL DEFAULT FALSE"))
                # Older discovery-created subnets only recorded their origin in the description.
                db.session.execute(text("UPDATE subnet SET auto_created=TRUE WHERE description LIKE '由 % 自动发现'"))
            if "address_mode" not in cols:
                db.session.execute(text("ALTER TABLE subnet ADD COLUMN address_mode VARCHAR(16) DEFAULT 'pool'"))
                db.session.execute(text("UPDATE subnet SET address_mode='pool' WHERE address_mode IS NULL OR address_mode=''"))

        if "ip_address" in tables and "pool_generated" not in {c["name"] for c in inspector.get_columns("ip_address")}:
            db.session.execute(text("ALTER TABLE ip_address ADD COLUMN pool_generated BOOLEAN NOT NULL DEFAULT FALSE"))
            db.session.execute(text("""
                UPDATE ip_address SET pool_generated = TRUE
                WHERE subnet_id IN (SELECT id FROM subnet WHERE address_mode='pool')
                  AND status IN ('free', 'reserved')
            """))
        db.session.commit()


def bootstrap(app):
    """系统初始化启动校验"""
    with app.app_context():
        db.create_all()
        migrate_schema(app)
        from dhcp_stats import seed_latest
        seed_latest()

        # 初始化管理员账号
        admin = os.getenv("ADMIN_USERNAME", "admin")
        pwd = os.getenv("ADMIN_PASSWORD")
        if not User.query.first() and pwd:
            from security import password_ok, issue_activation
            if not password_ok(pwd):
                raise RuntimeError("初始化密码不符合安全要求")
            u = User(username=admin, role="admin")
            u.set_password(pwd)
            db.session.add(u)
            db.session.flush()
            issue_activation(u, os.environ["IPAM_ACTIVATION"])
            db.session.commit()

        # 初始化默认系统设置
        if not AppSetting.query.filter_by(key="system_name").first():
            set_setting("system_name", "IPAM 地址管理")
        if not AppSetting.query.filter_by(key="scan_interval_minutes").first():
            set_setting("scan_interval_minutes", "10")


def create_app():
    """工厂函数：组装 Flask 应用"""
    app = Flask(__name__)

    # 核心配置
    import secrets
    production = os.getenv("DATABASE_URL", "").startswith("postgres")
    for key in ("SECRET_KEY", "DATA_KEY"):
        value = os.getenv(key,"")
        if production and len(value)<32:
            raise RuntimeError(f"请配置独立的 {key}，长度至少 32 位")
        app.config[key] = value or secrets.token_urlsafe(48)
    if app.config["SECRET_KEY"] == app.config["DATA_KEY"]:
        raise RuntimeError("会话密钥和数据密钥必须独立")
    app.config.update(SESSION_COOKIE_SECURE=production, SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=256*1024*1024,
        TRUSTED_HOSTS=os.getenv("IPAM_HOSTS","").split(",") if os.getenv("IPAM_HOSTS") else None)
    app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///ipam.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    # 挂载基础组件
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    # 全局模板变量注入 (所有HTML页面都能用)
    from mac_vendor import vendor
    app.jinja_env.filters["vendor"] = vendor
    app.jinja_env.filters["local_time"] = local_time
    @app.context_processor
    def inject_settings():
        from models import CapacityState
        from capacity_alerts import thresholds
        return {"limits": thresholds(), "alert_count": CapacityState.query.filter(CapacityState.level != "normal").count(), "timezone_name": zone().key, "system_name": setting("system_name", "IPAM 地址管理")}

    # 注入前端所需的文本拼接函数
    def copy_ledger_text(x):
        return "\n".join([
            f"IP：{x.ip or ''}", f"MAC：{x.mac or ''}", f"设备类型：{x.device_type or ''}",
            f"设备名称：{x.device_name or ''}", f"所属VLAN：{x.vlan or ''}",
            f"登录方式：{x.login_method or ''}", f"登录端口：{x.login_ports or ''}",
            f"用户名：{x.login_username or ''}",
            f"设备位置：{x.location or ''}", f"负责人：{x.owner or ''}", f"用途：{x.purpose or ''}",
            f"申请时间：{x.application_time.strftime('%Y-%m-%d %H:%M') if x.application_time else ''}",
            f"状态：{ {'free':'未使用','used':'已使用','reserved':'保留','offline':'离线'}.get(x.status,x.status) }",
            f"备注：{x.note or ''}",
        ])

    def copy_discovery_text(x):
        return "\n".join([
            f"IP：{x.ip or ''}", f"MAC：{x.mac or ''}", f"VLAN：{x.vlan or ''}",
            f"接口：{x.interface or ''}", f"网关：{x.gateway or ''}", f"子网掩码：{x.netmask or ''}",
            f"网段：{x.cidr or ''}", f"来源设备：{x.device.name if x.device else ''}",
            f"来源管理IP：{x.device.host if x.device else ''}",
        ])

    app.jinja_env.globals.update(copy_ledger_text=copy_ledger_text, copy_discovery_text=copy_discovery_text)

    # 插上业务板卡 (注册蓝图)
    from routes.lists import link
    app.jinja_env.globals["link"] = link
    from routes.monitor import monitor_bp
    from routes.dhcp import dhcp_bp
    from routes.trends import trends_bp
    from routes.changes import changes_bp
    from routes.backups import backups_bp
    from change_history import identify_operator
    from security import install
    install(app)
    app.before_request(identify_operator)
    app.config["BACKUP_DIR"] = os.getenv("IPAM_BACKUP_DIR", os.path.join(app.root_path, "data", "backups"))
    app.register_blueprint(changes_bp)
    from routes.nas import nas_bp
    app.register_blueprint(nas_bp)
    app.register_blueprint(backups_bp)
    from routes.leases import leases_bp
    from routes.planning import planning_bp
    from routes.search import search_bp
    app.register_blueprint(search_bp)
    app.register_blueprint(planning_bp)
    app.register_blueprint(leases_bp)
    app.register_blueprint(trends_bp)
    app.register_blueprint(dhcp_bp)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(system_bp)
    app.register_blueprint(ips_bp)
    app.register_blueprint(auto_bp)

    return app


# ================= 启动入口 =================

# 1. 暴露全局 app 实例供 Gunicorn (Docker) 调用
app = create_app()

# 2. 安全执行系统初始化与定时任务启动（避免多线程并发冲突）
with app.app_context():
    try:
        bootstrap(app)
    except Exception as e:
        db.session.rollback()
        raise RuntimeError("数据库初始化失败") from e

    try:
        # 3. 启动后台定时扫描引擎
        start_scheduler(app)
    except Exception as e:
        print("Scheduler start error:", e)

# 4. 兼容直接使用 python app.py 启动的本地开发模式
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=False)
