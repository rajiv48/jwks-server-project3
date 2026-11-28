
"""Shared fixtures for isolated automated testing."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from jwks_server.app import create_app
from jwks_server.keys import KeyStore


class FakeClock:
    """A controllable clock for testing key expiration."""

    def __init__(self) -> None:
        self.current = datetime.now(UTC).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path, monkeypatch):
    """Isolate the database and encryption key for every test."""

    monkeypatch.chdir(tmp_path)

    # Use a dedicated test-only AES-256 key.
    monkeypatch.setenv("NOT_MY_KEY", "ab" * 32)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def store(clock: FakeClock, tmp_path) -> KeyStore:
    return KeyStore(
        lifetime=timedelta(hours=1),
        clock=clock,
        db_path=tmp_path / "test.db",
    )


@pytest.fixture
def client(store: KeyStore) -> TestClient:
    with TestClient(create_app(store)) as test_client:
        yield test_client
