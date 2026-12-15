"""Organization members and invite links."""
import uuid
from datetime import UTC, datetime, timedelta

from conftest import new_client, org_id_of, register
from sqlalchemy import select

from jovian.models import Membership, OrgInvite
from jovian.models.enums import Role


def _invite(client, org, email, role="member"):
    r = client.post(f"/api/v1/organizations/{org}/invites", json={"email": email, "role": role})
    assert r.status_code == 201, r.text
    return r.json()


def test_invite_accept_flow(db):
    owner, _ = register("owner@example.com")
    org = org_id_of(owner)
    inv = _invite(owner, org, "New.Person@example.com", "member")
    assert inv["email"] == "new.person@example.com" and inv["token"].startswith("inv_")
    row = db.get(OrgInvite, uuid.UUID(inv["id"]))
    assert row.token_hash != inv["token"] and len(row.token_hash) == 64  # only the hash is stored

    newbie, _ = register("new.person@example.com")
    r = newbie.post("/api/v1/invites/accept", json={"token": inv["token"]})
    assert r.status_code == 200 and r.json()["role"] == "member"
    members = owner.get(f"/api/v1/organizations/{org}/members").json()
    roles = {m["email"]: m["role"] for m in members}
    assert roles == {"owner@example.com": "owner", "new.person@example.com": "member"}
    assert owner.get(f"/api/v1/organizations/{org}/invites").json() == []  # accepted -> no longer pending
    assert newbie.post("/api/v1/invites/accept", json={"token": inv["token"]}).status_code == 404  # single use


def test_invite_needs_matching_email_and_valid_link(db):
    owner, _ = register()
    org = org_id_of(owner)
    inv = _invite(owner, org, "intended@example.com")
    intruder, _ = register("intruder@example.com")
    r = intruder.post("/api/v1/invites/accept", json={"token": inv["token"]})
    assert r.status_code == 403 and "intended@example.com" in r.text

    revoked = _invite(owner, org, "revoked@example.com")
    assert owner.delete(f"/api/v1/invites/{revoked['id']}").status_code == 204
    late, _ = register("revoked@example.com")
    assert late.post("/api/v1/invites/accept", json={"token": revoked["token"]}).status_code == 404

    expired = _invite(owner, org, "late@example.com")
    db.get(OrgInvite, uuid.UUID(expired["id"])).expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    tardy, _ = register("late@example.com")
    assert tardy.post("/api/v1/invites/accept", json={"token": expired["token"]}).status_code == 404
    assert tardy.post("/api/v1/invites/accept", json={"token": "inv_" + "x" * 40}).status_code == 404


def test_roles_and_owner_rules(db):
    owner, obody = register()
    org = org_id_of(owner)
    admin, abody = register()
    db.add(Membership(user_id=uuid.UUID(abody["user"]["id"]), organization_id=uuid.UUID(org), role=Role.ADMIN))
    db.commit()

    # Admins can invite members but not owners; owners can.
    assert admin.post(f"/api/v1/organizations/{org}/invites",
                      json={"email": "x@example.com", "role": "owner"}).status_code == 403
    _invite(admin, org, "y@example.com", "viewer")
    _invite(owner, org, "z@example.com", "owner")

    owner_id = obody["user"]["id"]
    # The last owner can't be demoted or removed, even by themselves.
    assert owner.patch(f"/api/v1/organizations/{org}/members/{owner_id}", json={"role": "admin"}).status_code == 409
    assert owner.delete(f"/api/v1/organizations/{org}/members/{owner_id}").status_code == 409
    # Admins can't touch owners.
    assert admin.patch(f"/api/v1/organizations/{org}/members/{owner_id}", json={"role": "viewer"}).status_code == 403
    assert admin.delete(f"/api/v1/organizations/{org}/members/{owner_id}").status_code == 403

    # Owner promotes the admin to owner; now the original owner may step down.
    admin_id = abody["user"]["id"]
    r = owner.patch(f"/api/v1/organizations/{org}/members/{admin_id}", json={"role": "owner"})
    assert r.status_code == 200 and r.json()["role"] == "owner"
    assert owner.patch(f"/api/v1/organizations/{org}/members/{owner_id}", json={"role": "member"}).status_code == 200
    roles = {m["user_id"]: m["role"] for m in admin.get(f"/api/v1/organizations/{org}/members").json()}
    assert roles == {admin_id: "owner", owner_id: "member"}


def test_members_can_leave_and_permissions(db):
    owner, _ = register()
    org = org_id_of(owner)
    viewer, vbody = register()
    db.add(Membership(user_id=uuid.UUID(vbody["user"]["id"]), organization_id=uuid.UUID(org), role=Role.VIEWER))
    db.commit()

    assert viewer.get(f"/api/v1/organizations/{org}/members").status_code == 200
    assert viewer.get(f"/api/v1/organizations/{org}/invites").status_code == 403
    assert viewer.post(f"/api/v1/organizations/{org}/invites", json={"email": "a@example.com"}).status_code == 403
    outsider, _ = register()
    assert outsider.get(f"/api/v1/organizations/{org}/members").status_code == 404
    assert new_client().get(f"/api/v1/organizations/{org}/members").status_code == 401

    member_email = vbody["user"]["email"]
    assert owner.post(f"/api/v1/organizations/{org}/invites",
                      json={"email": member_email}).status_code == 409  # already a member

    assert viewer.delete(f"/api/v1/organizations/{org}/members/{vbody['user']['id']}").status_code == 204  # leave
    assert db.scalar(select(Membership).where(Membership.user_id == uuid.UUID(vbody["user"]["id"]),
                                              Membership.organization_id == uuid.UUID(org))) is None
