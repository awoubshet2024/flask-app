import os
from dotenv import load_dotenv
from flask import Flask
from datetime import timedelta
from flask_jwt_extended import JWTManager

from models import db
from routes import registration_route

load_dotenv()   # reads .env file locally; does nothing on Render (env vars set differently there)

app = Flask(__name__)

database_url = os.environ.get("DATABASE_URL", "sqlite:///app.db")
# Render's Postgres URLs start with "postgres://", but SQLAlchemy needs "postgresql://"
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql://", 1)

app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY")
app.secret_key = os.environ.get("FLASK_SECRET_KEY")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(minutes=15)
app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=30)

db.init_app(app)
jwt = JWTManager(app)
with app.app_context():
    db.create_all()

registration_route(app)

if __name__ == "__main__":
    
    app.run(debug=True)