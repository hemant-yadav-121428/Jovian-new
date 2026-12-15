from conftest import new_client, register

from jovian.config import get_settings


def _login(client, email, password):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def test_repeated_failures_are_throttled(monkeypatch):
    monkeypatch.setattr(get_settings(), "login_max_failures_per_email", 3)
    register("victim@example.com", password="the-real-password")
    attacker = new_client()
    for _ in range(3):
        assert _login(attacker, "victim@example.com", "guess-guess").status_code == 401
    r = _login(attacker, "victim@example.com", "guess-guess")
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) > 0
    # Even the right password is refused while throttled.
    assert _login(new_client(), "victim@example.com", "the-real-password").status_code == 429


def test_success_resets_the_email_counter(monkeypatch):
    monkeypatch.setattr(get_settings(), "login_max_failures_per_email", 3)
    register("carol@example.com", password="carol-password-1")
    c = new_client()
    for _ in range(2):
        _login(c, "carol@example.com", "wrong-password")
    assert _login(c, "carol@example.com", "carol-password-1").status_code == 200
    for _ in range(2):
        assert _login(c, "carol@example.com", "wrong-password").status_code == 401  # counter restarted


def test_ip_limit_covers_many_emails(monkeypatch):
    monkeypatch.setattr(get_settings(), "login_max_failures_per_ip", 4)
    c = new_client()
    for i in range(4):
        _login(c, f"nobody{i}@example.com", "whatever-pass")
    assert _login(c, "someone-new@example.com", "whatever-pass").status_code == 429


def test_unknown_emails_count_too(monkeypatch):
    monkeypatch.setattr(get_settings(), "login_max_failures_per_email", 2)
    c = new_client()
    _login(c, "ghost@example.com", "x" * 10)
    _login(c, "ghost@example.com", "x" * 10)
    assert _login(c, "ghost@example.com", "x" * 10).status_code == 429
