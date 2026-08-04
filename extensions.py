# extensions.py
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager

# 实例化数据库和登录管理器，但不绑定任何 App
db = SQLAlchemy()
login_manager = LoginManager()
