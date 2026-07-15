from flask import Flask, jsonify,request
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from sqlalchemy.exc import IntegrityError
import re
from werkzeug.security import generate_password_hash, check_password_hash
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity,create_refresh_token
from datetime import timedelta


# Create the flask app object
app = Flask(__name__)

# Configure the database before creating  SQLAlchemy object
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///app.db"
app.config["JWT_SECRET_KEY"] = "change-this-to-something-random-and-secret"
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(minutes=15)
app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=30)
jwt = JWTManager(app)

# create the db object, linking it to your app
db = SQLAlchemy(app)

# Define your model
class User(db.Model):
    id = db.Column(db.Integer, primary_key = True)
    username = db.Column(db.String(80), unique = True, nullable = False)
    email = db.Column(db.String(120), unique = True, nullable = False)
    password_hash = db.Column(db.String(250), nullable = False)
    created_at = db.Column(db.DateTime, default = datetime.utcnow)

    def __repr__(self):
         return f"<User {self.username}>" 
    def set_password(self, password):
         self.password_hash = generate_password_hash(password) 
    def check_password(self,password):
         return check_password_hash(self.password_hash,password)        
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
def is_valid_email(email):
     return bool(EMAIL_PATTERN.match(email))    

@app.route("/users", methods=["POST"])
def create_user():
     data = request.get_json(silent=True) # silent= True return None instead raising on bad JSON
     
     
     if data is None:
          return jsonify({"error" : "Request body must be valid JSON"}), 400
     
     required_fields = ["username","email","password"]
     missing = [f for f in required_fields if f not in data]
     if missing:
          return jsonify({"error": f"Missing required field(s) {', '.join(missing)}"}), 400
     
     if not isinstance(data["username"],str):
          return jsonify({"error" :"username must be a string"}), 400
     if not isinstance(data["email"],str):
          return jsonify({"error" :"email must be a string"}), 400
     
     if not is_valid_email(data["email"]):
          return jsonify({"error": "Not a valid email"}), 400
     if len(data["password"]) < 8:
          return jsonify({"error" : "Password must be at least 8 characters"}), 400
     
     user = User(username=data["username"], email = data["email"])
     user.set_password(data["password"])
     db.session.add(user)

     try:
          db.session.commit()
     except IntegrityError:
          db.session.rollback() # undo the failed transaction
          return jsonify({"error": "username or email already exists"}), 409

     return jsonify({"id": user.id,"username": user.username,"email": user.email}), 201
     
@app.route("/users", methods=["GET"])   
def get_users():
     users = User.query.all()
     return jsonify([{"id": u.id,"username":u.username,"email": u.email} for u in users])
@app.route("/users/<int:user_id>",methods=["GET"])
def get_user(user_id):
     user = User.query.get(user_id)
     if user is None:
          return jsonify({"error" :f"User with user id {user_id} is not found"}),404
     return jsonify({"id": user.id,"username": user.username, "email": user.email})

@app.route("/users/<int:user_id>",methods=["DELETE"])
@jwt_required()
def delete_user(user_id):
     jwt_current_user_id = get_jwt_identity()
     if str(user_id) != jwt_current_user_id:
          return jsonify({"error": "You can delete only your own account"}), 403
     
     user = User.query.get(user_id)
     if not user:
          return jsonify({"error":"User not found"}),404
     
     db.session.delete(user)
     db.session.commit()
     return jsonify({"message":f"User with id {user_id} is deleted"})

@app.route("/users/<int:user_id>", methods=["PUT"])
@jwt_required()
def update_user(user_id):
     jwt_current_user_id = get_jwt_identity()
     if str(user_id) != jwt_current_user_id:
          return jsonify({"error" : "You can update only your own account"}), 403
     
     user = User.query.get(user_id)
     if not user:
          return jsonify({"error":"User not found"}), 404
     
     data = request.get_json(silent=True)
     
     
     if data is None:
          return jsonify({"error" : "Request body must be  valid JSON"}), 400

     if "username" not in data and "email" not in data:
          return jsonify({"error": "No fields provided to update"}), 400
     
     if "email" in data:
          if not isinstance(data["email"],str):
               return jsonify({"error": "Email should be a string"}), 400
          if not is_valid_email(data["email"]):
               return jsonify({"error": "Not a valid email"}), 400    
          user.email = data["email"]

     if "username" in data: 
          if not isinstance(data["username"],str):
               return jsonify({"error": "username should be a string"}), 400 
          if len(data["username"].strip()) == 0:
               return jsonify({"error": "User name should not be empty"}), 400
          user.username = data["username"] 
     db.session.commit()
   
     return jsonify({"message":f"User with id {user_id} is updated"})
# Your routes
@app.route("/",methods = ["GET"])
def home():
     return "Hello World!"

@app.route("/login", methods=["POST"])
def login():
     data = request.get_json(silent=True)

     if data is None:
          return jsonify({"error" : "Requested Body must be valid JSON"}), 400
     
     if "username" not in data or "password" not in data:
          return jsonify({"error" : "Username or password is required"}), 400
     
     user = User.query.filter_by(username=data["username"]).first()
     if user is None or not user.check_password(password=data["password"]):
          return jsonify({"error" : "Invalid username or password"}), 401
     
     access_token = create_access_token(identity=str(user.id))
     refresh_token = create_refresh_token(identity=str(user.id))
     return jsonify({"access_token": access_token,"refresh_token": refresh_token, "username": user.username})

@app.route("/profile", methods=["GET"])
@jwt_required()
def profile():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    return jsonify({"id": user.id, "username": user.username, "email": user.email})

@app.route("/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh():
    current_user_id = get_jwt_identity()
    new_access_token = create_access_token(identity=current_user_id)
    return jsonify({"access_token": new_access_token})








# The run guard at the bottom
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)    