import functools

import jwt
from flask import current_app, g, jsonify, request


def jwt_required(fn):
    """Reject the request unless it carries a valid Bearer token.

    On success the token payload is available as ``g.jwt_payload`` and the
    caller's actor id as ``g.actor_id`` (taken from the token, never from the
    request body or URL).
    """

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        token = auth_header.split(" ", 1)[1]
        try:
            payload = jwt.decode(
                token,
                current_app.config["JWT_SECRET"],
                algorithms=["HS256"],
                audience=current_app.config["JWT_AUDIENCE"],
                issuer=current_app.config["JWT_ISSUER"],
            )
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401

        actor_id = payload.get("sub")
        if not actor_id:
            return jsonify({"error": "Invalid token"}), 401
        g.jwt_payload = payload
        g.actor_id = str(actor_id)
        return fn(*args, **kwargs)

    return wrapper


def current_actor_id() -> str:
    """Actor id of the authenticated caller. Only valid inside @jwt_required."""
    return g.actor_id
