import re

import pytest
from django.core import mail
from rest_framework.test import APIClient

from core.redis_client import r
from denpass_client.client import DenPassClient, DjangoTransport

from ..conftest import FAST_KDF

PW = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _clean_redis():
    r().flushdb()
    yield
    r().flushdb()


@pytest.fixture(autouse=True)
def _db(db):
    pass


def make_client(name="Test device", ip="10.0.0.1") -> DenPassClient:
    return DenPassClient(DjangoTransport(APIClient(HTTP_HOST="localhost", REMOTE_ADDR=ip)), device_name=name,
                         kdf_overrides=FAST_KDF)


def last_token(path: str) -> str:
    for m in reversed(mail.outbox):
        hit = re.search(re.escape(path) + r"\?token=([A-Za-z0-9_\-]+)", m.body)
        if hit:
            return hit.group(1)
    raise AssertionError(f"no email with {path}")


def signup(email: str, password: str = PW, *, verify=True, login=True, ip="10.0.0.1") -> DenPassClient:
    c = make_client(ip=ip)
    c.recovery_key = c.register(email, password, name=email.split("@")[0])
    if verify:
        c.call("POST", "/api/auth/verify-email", {"token": last_token("/verify-email")}, auth=False)
    if login:
        assert c.login(email, password) == "ok"
        c.sync()
    return c


@pytest.fixture
def alice():
    return signup("alice@example.com")


@pytest.fixture
def bob():
    return signup("bob@example.com", "bob's very own password")
