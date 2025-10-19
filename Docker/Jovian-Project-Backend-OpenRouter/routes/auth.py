from flask import Blueprint, request, jsonify, current_app
from mongomodels import Actor, ActorStatusEnum, ActorTypeEnum
from marshmallow import Schema, fields, ValidationError
import bcrypt
import uuid
import jwt
from datetime import datetime, timedelta, timezone
from utils.config import Config

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))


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
    actor = Actor.objects(email=email).first()
    # Password is stored in description as 'password:<hash>'
    if actor and actor.description and actor.description.startswith('password:'):
        stored_hash = actor.description.split('password:')[1]
        if bcrypt.checkpw(password.encode(), stored_hash.encode()):
            payload = {
                'sub': str(actor.id),
                'email': actor.email,
                'actorId': str(actor.id),
                'iss': current_app.config['JWT_ISSUER'],
                'aud': current_app.config['JWT_AUDIENCE'],
                'exp': datetime.now(IST) + timedelta(hours=1)
            }
            token = jwt.encode(payload, current_app.config['JWT_SECRET'], algorithm='HS256')
            Config.logger.info("Actor logged in: %s", actor.email)
            return jsonify({
                "message": "Login successful",
                "actorId": str(actor.id),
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
    if Actor.objects(email=email).first():
        Config.logger.info("Registration failed: Email already exists (%s)", email)
        return jsonify({"message": "Email already exists"}), 400

    actor_id = str(uuid.uuid4())
    now = datetime.now(IST)
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    actor = Actor(
        id=actor_id,
        name=email.split('@')[0],
        email=email,
        added_on=now,
        updated_on=now,
        status=ActorStatusEnum.ENABLE,
        type=ActorTypeEnum.INDIVIDUAL,
        description=f'password:{hashed}'
    )
    actor.save()
    Config.logger.info("Actor registered: %s", actor.email)
    return jsonify({"message": "Registration successful"}), 201