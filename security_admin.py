"""Offline-only credential migration and account recovery. No Web scheduler."""
import os
import sys
import secrets
from flask import Flask
from sqlalchemy.engine import make_url
from extensions import db
from models import (User, IPAddress, NetworkDevice, NasTarget, LoginFactor, WebSession,
                    AccessRule, LoginEvent, AuditLog, AppSetting)
from security import issue_activation
from utils import _fernet


def migrate(old_key,new_key,activation):
    if not old_key or len(new_key)<32 or old_key==new_key or len(activation)<20:
        raise ValueError("Invalid migration keys")
    from flask import current_app
    current_app.config["DATA_KEY"]=old_key
    old=_fernet()
    current_app.config["DATA_KEY"]=new_key
    new=_fernet()
    if AppSetting.query.filter_by(key="security_version").first():
        raise ValueError("Migration already applied")
    count=0
    for model,fields in ((IPAddress,["login_password"]),
                         (NetworkDevice,["ssh_password","snmp_community","snmp_auth_key","snmp_priv_key"]),
                         (NasTarget,["credentials","archive_key"])):
        for row in model.query.filter(db.or_(*(getattr(model,k)!="" for k in fields))):
            for key in fields:
                raw=getattr(row,key)
                if not raw:
                    continue
                clear=old.decrypt(raw.encode())
                sealed=new.encrypt(clear)
                if new.decrypt(sealed)!=clear:
                    raise ValueError("Credential check failed")
                setattr(row,key,sealed.decode())
                count+=1
    admin=User.query.filter_by(role="admin").one()
    issue_activation(admin,activation)
    WebSession.query.delete()
    db.session.add(AppSetting(key="security_version",value="6.1"))
    db.session.add(AuditLog(username="system",action="安全升级",detail=f"会话失效，已重新加密 {count} 项凭据"))
    db.session.flush()
    print("Re-encrypted and verified:",count)


def main():
    app=Flask(__name__)
    url=make_url(os.environ["DATABASE_URL"])
    if os.getenv("IPAM_TRIAL")=="1":
        url=url.set(database="ipam_security_trial")
    app.config["SQLALCHEMY_DATABASE_URI"]=url
    db.init_app(app)
    with app.app_context():
        db.create_all()
        if sys.argv[1]=="migrate":
            migrate(os.environ["SECRET_KEY"],os.environ["NEW_DATA_KEY"],os.environ["ACTIVATION_CODE"])
            if os.getenv("NEW_DB_PASSWORD"):
                from psycopg import sql
                con=db.session.connection().connection.driver_connection
                con.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                    sql.Identifier(url.username),sql.Literal(os.environ["NEW_DB_PASSWORD"])))
            db.session.commit()
        elif sys.argv[1]=="recover":
            user=User.query.filter_by(username=sys.argv[2]).one()
            code=secrets.token_urlsafe(24)
            issue_activation(user,code)
            AccessRule.query.filter_by(kind="account",value=user.username).delete()
            LoginEvent.query.filter_by(username=user.username).update({"counted":False})
            db.session.add(AuditLog(username="system",action="控制台重置动态口令",detail=user.username))
            db.session.commit()
            print("One-time activation code:",code)
        else:
            raise SystemExit("Use migrate or recover USERNAME")


if __name__=="__main__":
    main()
