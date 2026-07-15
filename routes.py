import re
from flask import jsonify, request, render_template, redirect, url_for, session
from sqlalchemy.exc import IntegrityError
from flask_jwt_extended import (
    create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity
)
from models import db, User


EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def is_valid_email(email):
    return bool(EMAIL_PATTERN.match(email))

def registration_route(app):

    @app.route("/", methods=["GET"])
    def home():
        return "Hello World!"

    @app.route("/users", methods=["POST"])
    def create_user():
        data = request.get_json(silent=True)
        if data is None:
            return jsonify({"error": "Request body must be valid JSON"}), 400

        required_fields = ["username", "email", "password"]
        missing = [f for f in required_fields if f not in data]
        if missing:
            return jsonify({"error": f"Missing required field(s) {', '.join(missing)}"}), 400

        if not isinstance(data["username"], str):
            return jsonify({"error": "username must be a string"}), 400
        if not isinstance(data["email"], str):
            return jsonify({"error": "email must be a string"}), 400
        if not is_valid_email(data["email"]):
            return jsonify({"error": "Not a valid email"}), 400
        if len(data["password"]) < 8:
            return jsonify({"error": "Password must be at least 8 characters"}), 400

        user = User(username=data["username"], email=data["email"])
        user.set_password(data["password"])
        db.session.add(user)

        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return jsonify({"error": "username or email already exists"}), 409

        return jsonify({"id": user.id, "username": user.username, "email": user.email}), 201

    @app.route("/users", methods=["GET"])
    def get_users():
        users = User.query.all()
        return jsonify([{"id": u.id, "username": u.username, "email": u.email} for u in users])

    @app.route("/users/<int:user_id>", methods=["GET"])
    def get_user(user_id):
        user = User.query.get(user_id)
        if user is None:
            return jsonify({"error": f"User with user id {user_id} is not found"}), 404
        return jsonify({"id": user.id, "username": user.username, "email": user.email})

    @app.route("/users/<int:user_id>", methods=["PUT"])
    @jwt_required()
    def update_user(user_id):
        current_user_id = get_jwt_identity()
        if str(user_id) != current_user_id:
            return jsonify({"error": "You can update only your own account"}), 403

        user = User.query.get(user_id)
        if not user:
            return jsonify({"error": "User not found"}), 404

        data = request.get_json(silent=True)
        if data is None:
            return jsonify({"error": "Request body must be valid JSON"}), 400

        if "username" not in data and "email" not in data:
            return jsonify({"error": "No fields provided to update"}), 400

        if "email" in data:
            if not isinstance(data["email"], str):
                return jsonify({"error": "Email should be a string"}), 400
            if not is_valid_email(data["email"]):
                return jsonify({"error": "Not a valid email"}), 400
            user.email = data["email"]

        if "username" in data:
            if not isinstance(data["username"], str):
                return jsonify({"error": "username should be a string"}), 400
            if len(data["username"].strip()) == 0:
                return jsonify({"error": "Username should not be empty"}), 400
            user.username = data["username"]

        db.session.commit()
        return jsonify({"id": user.id, "username": user.username, "email": user.email})

    @app.route("/users/<int:user_id>", methods=["DELETE"])
    @jwt_required()
    def delete_user(user_id):
        current_user_id = get_jwt_identity()
        if str(user_id) != current_user_id:
            return jsonify({"error": "You can delete only your own account"}), 403

        user = User.query.get(user_id)
        if not user:
            return jsonify({"error": "User not found"}), 404

        db.session.delete(user)
        db.session.commit()
        return jsonify({"message": f"User with id {user_id} is deleted"})

    @app.route("/login", methods=["POST"])
    def login():
        data = request.get_json(silent=True)
        if data is None:
            return jsonify({"error": "Request body must be valid JSON"}), 400

        if "username" not in data or "password" not in data:
            return jsonify({"error": "Username or password is required"}), 400

        user = User.query.filter_by(username=data["username"]).first()
        if user is None or not user.check_password(data["password"]):
            return jsonify({"error": "Invalid username or password"}), 401

        access_token = create_access_token(identity=str(user.id))
        refresh_token = create_refresh_token(identity=str(user.id))
        return jsonify({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "username": user.username
        })

    @app.route("/refresh", methods=["POST"])
    @jwt_required(refresh=True)
    def refresh():
        current_user_id = get_jwt_identity()
        new_access_token = create_access_token(identity=current_user_id)
        return jsonify({"access_token": new_access_token})

    @app.route("/profile", methods=["GET"])
    @jwt_required()
    def profile():
        user_id = get_jwt_identity()
        user = User.query.get(user_id)
        return jsonify({"id": user.id, "username": user.username, "email": user.email})
    
    @app.route("/register-page", methods=["GET", "POST"])
    def register_page():
        if request.method == "GET":
            return render_template("register.html")

        username = request.form.get("username")
        email = request.form.get("email")
        password = request.form.get("password")

        if not username or not email or not password:
            return render_template("register.html", error="All fields are required")

        if not is_valid_email(email):
            return render_template("register.html", error="Not a valid email")

        if len(password) < 8:
            return render_template("register.html", error="Password must be at least 8 characters")

        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)

        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return render_template("register.html", error="Username or email already exists")

        return redirect(url_for("login_page"))


    @app.route("/login-page", methods=["GET", "POST"])
    def login_page():
        if request.method == "GET":
            return render_template("login.html")

        username = request.form.get("username")
        password = request.form.get("password")

        user = User.query.filter_by(username=username).first()
        if user is None or not user.check_password(password):
            return render_template("login.html", error="Invalid username or password")

        session["user_id"] = user.id
        return redirect(url_for("profile_page"))


    @app.route("/profile-page", methods=["GET"])
    def profile_page():
        user_id = session.get("user_id")
        if user_id is None:
            return redirect(url_for("login_page"))

        user = User.query.get(user_id)
        return render_template("profile.html", user=user)


    @app.route("/logout", methods=["GET"])
    def logout():
        session.pop("user_id", None)
        return redirect(url_for("login_page"))