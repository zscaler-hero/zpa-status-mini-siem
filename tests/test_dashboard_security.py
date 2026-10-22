"""Tests for the dashboard security hardening (penetration test findings).

Covers: security headers on every response (the scanner probes `GET /` and
follows the redirect to /login), session cookie flags, and autocomplete
disabled on the login form.
"""

import pytest

import web_dashboard


@pytest.fixture
def client():
    app = web_dashboard.create_app()
    app.config["TESTING"] = True
    return app.test_client()


REQUIRED_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def _assert_security_headers(response):
    for name, value in REQUIRED_HEADERS.items():
        assert response.headers.get(name) == value, name
    assert response.headers.get("Cache-Control") == "no-store"


def test_headers_on_root_redirect(client):
    response = client.get("/", base_url="https://localhost")
    assert response.status_code == 302
    _assert_security_headers(response)


def test_headers_on_login_page(client):
    response = client.get("/", base_url="https://localhost", follow_redirects=True)
    assert response.status_code == 200
    _assert_security_headers(response)


def test_headers_on_not_found(client):
    response = client.get("/does-not-exist", base_url="https://localhost")
    assert response.status_code == 404
    _assert_security_headers(response)


def test_session_cookie_flags(client):
    app = client.application
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_login_form_autocomplete_off(client):
    html = client.get("/login", base_url="https://localhost").get_data(as_text=True)
    assert '<form method="POST" action="/login" autocomplete="off">' in html
    assert 'id="username" name="username" required autofocus autocomplete="off"' in html
    assert 'id="password" name="password" required autocomplete="off"' in html
