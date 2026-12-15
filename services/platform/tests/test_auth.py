from conftest import new_client, register
from sqlalchemy import select

from jovian.models import AuditEvent, AuthSession
from jovian.security import ACCESS_COOKIE, REFRESH_COOKIE


def test_register_signs_in_and_creates_owned_workspace():
    client, body = register("Alice@Example.com")
    assert body["user"]["email"] == "alice@example.com"
    assert client.cookies.get(ACCESS_COOKIE) and client.cookies.get(REFRESH_COOKIE)
    me = client.get("/api/v1/auth/me").json()
    assert me["user"]["email"] == "alice@example.com"
    assert [m["role"] for m in me["memberships"]] == ["owner"]
    assert "password" not in str(me).lower()


def test_duplicate_email_is_rejected_case_insensitively():
    register("bob@example.com")
    r = new_client().post("/api/v1/auth/register", json={"email": "BOB@example.com", "password": "another-long-pass"})
    assert r.status_code == 409


def test_short_password_rejected():
    r = new_client().post("/api/v1/auth/register", json={"email": "c@example.com", "password": "short"})
    assert r.status_code == 422


def test_login_failure_does_not_reveal_whether_email_exists(db):
    register("dave@example.com")
    c = new_client()
    wrong_pw = c.post("/api/v1/auth/login", json={"email": "dave@example.com", "password": "wrong-password"})
    no_user = c.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": "wrong-password"})
    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json() == no_user.json()
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "user.login_failed")) is not None


def test_login_then_bearer_header_works():
    register("erin@example.com", password="erin-password-123")
    c = new_client()
    r = c.post("/api/v1/auth/login", json={"email": "erin@example.com", "password": "erin-password-123"})
    assert r.status_code == 200
    token = c.cookies.get(ACCESS_COOKIE)
    bare = new_client()
    assert bare.get("/api/v1/auth/me").status_code == 401
    assert bare.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_tampered_or_garbage_tokens_rejected():
    client, _ = register()
    token = client.cookies.get(ACCESS_COOKIE)
    head, payload, sig = token.split(".")
    tampered = f"{head}.{payload}.{sig[:-2]}AA"
    for bad in (tampered, "not-a-token", ""):
        r = new_client().get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bad}"})
        assert r.status_code == 401


def test_refresh_rotates_and_reuse_revokes_all_sessions(db):
    client, _ = register()
    old_refresh = client.cookies.get(REFRESH_COOKIE)
    r = client.post("/api/v1/auth/refresh")
    assert r.status_code == 200
    new_refresh = client.cookies.get(REFRESH_COOKIE)
    assert new_refresh and new_refresh != old_refresh

    # Attacker replays the old (rotated-out) refresh token.
    attacker = new_client()
    attacker.cookies.set(REFRESH_COOKIE, old_refresh, path="/api/v1/auth")
    assert attacker.post("/api/v1/auth/refresh").status_code == 401
    # Reuse detection revoked every session, so the legitimate new token is dead too.
    assert client.post("/api/v1/auth/refresh").status_code == 401
    assert all(s.revoked_at is not None for s in db.scalars(select(AuthSession)))


def test_logout_revokes_refresh():
    client, _ = register()
    refresh = client.cookies.get(REFRESH_COOKIE)
    assert client.post("/api/v1/auth/logout").status_code == 204
    replay = new_client()
    replay.cookies.set(REFRESH_COOKIE, refresh, path="/api/v1/auth")
    assert replay.post("/api/v1/auth/refresh").status_code == 401


def test_unauthenticated_requests_rejected():
    c = new_client()
    for method, path in [
        ("GET", "/api/v1/auth/me"),
        ("GET", "/api/v1/projects"),
        ("GET", "/api/v1/organizations"),
        ("GET", "/api/v1/engines"),
    ]:
        assert c.request(method, path).status_code == 401, path
    assert c.get("/api/v1/health").status_code == 200
