import uuid

from conftest import make_project, org_id_of, register, run_demo_scan

from jovian.models import Membership, User
from jovian.models.enums import Role


def _add_member(db, client_email: str, org_id: str, role: Role) -> None:
    user = db.query(User).filter_by(email=client_email).one()
    db.add(Membership(user_id=user.id, organization_id=uuid.UUID(org_id), role=role))
    db.commit()


def test_other_users_cannot_see_or_touch_a_project():
    alice, _ = register()
    bob, _ = register()
    project = make_project(alice)
    scan = run_demo_scan(alice, project["id"])
    finding = alice.get(f"/api/v1/projects/{project['id']}/findings").json()["items"][0]

    assert bob.get("/api/v1/projects").json()["total"] == 0
    assert bob.get(f"/api/v1/projects/{project['id']}").status_code == 404
    assert bob.patch(f"/api/v1/projects/{project['id']}", json={"name": "x"}).status_code == 404
    assert bob.delete(f"/api/v1/projects/{project['id']}").status_code == 404
    assert bob.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "demo"}).status_code == 404
    assert bob.get(f"/api/v1/projects/{project['id']}/scans").status_code == 404
    assert bob.get(f"/api/v1/scans/{scan['id']}").status_code == 404
    assert bob.post(f"/api/v1/scans/{scan['id']}/cancel").status_code == 404
    assert bob.get(f"/api/v1/scans/{scan['id']}/events").status_code == 404
    assert bob.get(f"/api/v1/projects/{project['id']}/findings").status_code == 404
    assert bob.get(f"/api/v1/findings/{finding['id']}").status_code == 404
    assert bob.patch(f"/api/v1/findings/{finding['id']}", json={"status": "triaged"}).status_code == 404


def test_cannot_create_project_in_someone_elses_org():
    alice, _ = register()
    bob, _ = register()
    r = bob.post("/api/v1/projects", json={"organization_id": org_id_of(alice), "name": "sneaky"})
    assert r.status_code == 404


def test_viewer_can_read_but_not_change(db):
    alice, _ = register()
    viewer, body = register()
    project = make_project(alice)
    run_demo_scan(alice, project["id"])
    _add_member(db, body["user"]["email"], org_id_of(alice), Role.VIEWER)
    finding = viewer.get(f"/api/v1/projects/{project['id']}/findings").json()["items"][0]

    assert viewer.get(f"/api/v1/projects/{project['id']}").status_code == 200
    assert viewer.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "demo"}).status_code == 403
    assert viewer.patch(f"/api/v1/findings/{finding['id']}", json={"status": "triaged"}).status_code == 403
    assert viewer.patch(f"/api/v1/projects/{project['id']}", json={"name": "renamed"}).status_code == 403


def test_member_can_scan_but_only_admin_deletes(db):
    alice, _ = register()
    member, body = register()
    project = make_project(alice)
    _add_member(db, body["user"]["email"], org_id_of(alice), Role.MEMBER)

    assert run_demo_scan(member, project["id"])["status"] == "succeeded"
    assert member.delete(f"/api/v1/projects/{project['id']}").status_code == 403
    assert alice.delete(f"/api/v1/projects/{project['id']}").status_code == 204
    assert alice.get(f"/api/v1/projects/{project['id']}").status_code == 404


def test_assignee_must_belong_to_the_org():
    alice, _ = register()
    _, outsider = register()
    project = make_project(alice)
    run_demo_scan(alice, project["id"])
    finding = alice.get(f"/api/v1/projects/{project['id']}/findings").json()["items"][0]
    r = alice.patch(f"/api/v1/findings/{finding['id']}", json={"assignee_id": outsider["user"]["id"]})
    assert r.status_code == 422
    me = alice.get("/api/v1/auth/me").json()["user"]["id"]
    assert alice.patch(f"/api/v1/findings/{finding['id']}", json={"assignee_id": me}).status_code == 200


def test_duplicate_project_name_conflicts():
    alice, _ = register()
    make_project(alice, "Same")
    r = alice.post("/api/v1/projects", json={"organization_id": org_id_of(alice), "name": "Same"})
    assert r.status_code == 409
