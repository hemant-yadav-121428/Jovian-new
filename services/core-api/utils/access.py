"""Ownership checks: a user may only read or change their own scan data.

An ``Info`` (one engine's result: SAST, threat model, DAST or SCA) belongs to
the actor of the ``InfoScan`` that links to it.
"""
from flask import jsonify
from mongoengine.queryset.visitor import Q

from models import Info, InfoScan
from utils.auth import current_actor_id

_INFO_LINK_FIELDS = ("sast_info_id", "tm_info_id", "dast_info_id", "sca_info_id")


def actor_owns_info(actor_id: str, info_id: str) -> bool:
    if not actor_id or not info_id:
        return False
    links = Q()
    for field in _INFO_LINK_FIELDS:
        links |= Q(**{field: str(info_id)})
    return InfoScan.objects(Q(actor_id=actor_id) & links).only("id").first() is not None


def actor_owns_artifact(actor_id: str, artifact_id: str) -> bool:
    info = Info.objects(artifact_id=str(artifact_id)).only("id").first()
    return bool(info) and actor_owns_info(actor_id, info.id)


def forbid_unless_owner(info_id: str):
    """Return a 404 response if the caller does not own ``info_id``, else None.

    404 rather than 403 so callers cannot probe which ids exist.
    """
    if actor_owns_info(current_actor_id(), info_id):
        return None
    return jsonify({"error": "Not found"}), 404


def forbid_unless_self(actor_id: str):
    """Return a 403 response unless ``actor_id`` is the caller, else None."""
    if str(actor_id) == current_actor_id():
        return None
    return jsonify({"error": "Forbidden"}), 403
