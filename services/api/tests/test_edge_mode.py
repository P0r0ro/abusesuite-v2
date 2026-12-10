import pytest

from app.config import Settings


def test_https_mode_keeps_secure_cookie():
    assert Settings(edge_mode="https").cookie_secure is True


def test_http_mode_drops_secure_cookie():
    s = Settings(edge_mode="HTTP", cookie_secure=True)
    assert s.edge_mode == "http" and s.cookie_secure is False


def test_unknown_mode_rejected():
    with pytest.raises(ValueError):
        Settings(edge_mode="tls")
