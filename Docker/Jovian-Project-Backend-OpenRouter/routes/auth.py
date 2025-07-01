from flask import Blueprint, request, jsonify, current_app
from models import db, User, Actor  # Add Actor import
from marshmallow import Schema, fields, ValidationError
import bcrypt
import uuid
import jwt
import datetime
from utils.config import Config


auth_bp = Blueprint('auth', __name__, url_prefix='/api')


class RegisterSchema(Schema):
    email = fields.Email(required=True)
    password = fields.Str(required=True, validate=lambda p: len(p) >= 8)

class LoginSchema(Schema):
    email = fields.Email(required=True)
    password = fields.Str(required=True)

@auth_bp.route('/Login', methods=['POST'])
def login():
    try:
        data = LoginSchema().load(request.json)
    except ValidationError as err:
        Config.logger.warning("Login validation failed: %s", err.messages)
        return jsonify({"error": err.messages}), 400

    email = data['email']
    password = data['password']
    user = User.query.filter_by(email=email).first()
    if user and bcrypt.checkpw(password.encode(), user.password.encode()):
        payload = {
            'sub': str(user.id),
            'email': user.email,
            'actorId': user.actor_id,
            'iss': current_app.config['JWT_ISSUER'],
            'aud': current_app.config['JWT_AUDIENCE'],
            'exp': datetime.datetime.now() + datetime.timedelta(hours=1)
        }
        token = jwt.encode(payload, current_app.config['JWT_SECRET'], algorithm='HS256')
        Config.logger.info("User logged in: %s", user.email)
        return jsonify({
            "message": "Login successful",
            "actorId": user.actor_id,
            "token": token
        }), 200
    Config.logger.warning("Invalid login attempt for email: %s", email)
    return jsonify({"message": "Invalid email or password"}), 401

@auth_bp.route('/Register', methods=['POST'])
def register():
    try:
        data = RegisterSchema().load(request.json)
    except ValidationError as err:
        Config.logger.warning("Registration validation failed: %s", err.messages)
        return jsonify({"error": err.messages}), 400

    email = data['email']
    password = data['password']
    if User.query.filter_by(email=email).first():
        Config.logger.info("Registration failed: Email already exists (%s)", email)
        return jsonify({"message": "Email already exists"}), 400

    actor_id = str(uuid.uuid4())
    now = datetime.datetime.now()
    # Create Actor entry
    actor = Actor(
        id=actor_id,
        name=email.split('@')[0],  # Use part before @ as name, or customize as needed
        email=email,
        added_on=now,
        updated_on=now,
        status='enable',
        type='individual',
        description='Auto-created on registration'
    )
    db.session.add(actor)

    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    user = User(id=str(uuid.uuid4()), email=email, password=hashed, actor_id=actor_id)
    db.session.add(user)
    db.session.commit()
    Config.logger.info("User registered: %s", user.email)
    return jsonify({"message": "Registration successful"}), 201