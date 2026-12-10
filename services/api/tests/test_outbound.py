import pytest

from app.services.outbound import OutboundBlocked, validate_url


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:8000/api",
    "http://redis:6379/",
    "http://postgres/",
    "http://172.18.0.5/",
    "file:///etc/passwd",
    "gopher://10.0.0.1/",
    "http://[::1]/",
])
async def test_blocked(url):
    with pytest.raises(OutboundBlocked):
        await validate_url(url)


@pytest.mark.parametrize("url", ["https://10.20.30.40/crm/api", "http://192.168.1.10/hook", "https://8.8.8.8/"])
async def test_allowed(url):
    await validate_url(url)
