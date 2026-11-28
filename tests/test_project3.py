"""Automated tests for Project 3 functionality."""

import time
import uuid
from contextlib import closing
from types import SimpleNamespace

import pytest
from argon2 import PasswordHasher

from jwks_server.database import get_connection
from jwks_server.encryption import (
    decrypt_private_key,
    encrypt_private_key,
    get_encryption_key,
)
from jwks_server.keys import KeyStore
from jwks_server.rate_limiter import RateLimiter


# AES encryption tests

def test_aes_encryption_and_decryption():
    original = b"Sample private key"

    encrypted, nonce = encrypt_private_key(original)

    assert encrypted != original
    assert len(nonce) == 12
    assert decrypt_private_key(encrypted, nonce) == original


def test_encryption_uses_unique_nonces():
    original = b"Sample private key"

    first, nonce1 = encrypt_private_key(original)
    second, nonce2 = encrypt_private_key(original)

    assert nonce1 != nonce2
    assert first != second


def test_missing_encryption_key(monkeypatch):
    monkeypatch.delenv("NOT_MY_KEY", raising=False)

    with pytest.raises(RuntimeError):
        get_encryption_key()


def test_invalid_encryption_key_length(monkeypatch):
    monkeypatch.setenv("NOT_MY_KEY", "ab")

    with pytest.raises(ValueError):
        get_encryption_key()


# Database and key persistence tests

def test_encrypted_key_persistence(store, clock):
    original = store.active_key()

    restarted = KeyStore(
        clock=clock,
        db_path=store._db_path,
    )

    restored = restarted.active_key()

    assert restored.kid == original.kid
    assert restored.to_jwk() == original.to_jwk()


def test_private_keys_are_encrypted_in_database(store):
    with closing(get_connection(store._db_path)) as connection:
        rows = connection.execute(
            "SELECT kid, key, exp FROM keys"
        ).fetchall()

    assert len(rows) == 2

    for row in rows:
        encrypted_blob = row["key"]

        assert isinstance(row["kid"], int)
        assert isinstance(row["exp"], int)
        assert isinstance(encrypted_blob, bytes)

        assert b"PRIVATE KEY" not in encrypted_blob

        nonce = encrypted_blob[:12]
        ciphertext = encrypted_blob[12:]

        assert len(nonce) == 12

        decrypted = decrypt_private_key(
            ciphertext,
            nonce,
        )

        assert b"BEGIN PRIVATE KEY" in decrypted


def test_database_tables_exist(store):
    with closing(get_connection(store._db_path)) as connection:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()

    tables = {row["name"] for row in rows}

    assert {"keys", "users", "auth_logs"} <= tables


def test_keys_table_schema(store):
    """Verify the expected SQLite key storage schema."""

    with closing(get_connection(store._db_path)) as connection:
        rows = connection.execute(
            "PRAGMA table_info(keys)"
        ).fetchall()

    columns = {
        row["name"]: row["type"]
        for row in rows
    }

    assert columns == {
        "kid": "INTEGER",
        "key": "BLOB",
        "exp": "INTEGER",
    }


def test_key_cache_reuses_loaded_keys(store, monkeypatch):
    """Verify that key retrieval does not repeatedly load SQLite."""

    original = store.active_key()

    def unexpected_database_load():
        pytest.fail("Cached keys should not be reloaded")

    monkeypatch.setattr(
        store,
        "_load_keys",
        unexpected_database_load,
    )

    for _ in range(10):
        cached = store.active_key()

        assert cached.kid == original.kid
        assert cached.private_key is original.private_key

    assert store.unexpired_keys()
    assert store.expired_key() is not None


# User registration tests

def test_user_registration(client, store):
    response = client.post(
        "/register",
        json={
            "username": "testuser",
            "email": "test@example.com",
        },
    )

    assert response.status_code == 201

    password = response.json()["password"]

    assert uuid.UUID(password).version == 4

    with closing(get_connection(store._db_path)) as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE username = ?",
            ("testuser",),
        ).fetchone()

    assert user is not None
    assert user["email"] == "test@example.com"
    assert user["password_hash"] != password
    assert user["password_hash"].startswith("$argon2id$")

    assert PasswordHasher().verify(
        user["password_hash"],
        password,
    )

    assert user["date_registered"] is not None


def test_duplicate_username(client):
    first = client.post(
        "/register",
        json={
            "username": "testuser",
            "email": "first@example.com",
        },
    )

    second = client.post(
        "/register",
        json={
            "username": "testuser",
            "email": "second@example.com",
        },
    )

    assert first.status_code == 201
    assert second.status_code == 409


def test_duplicate_email(client):
    first = client.post(
        "/register",
        json={
            "username": "firstuser",
            "email": "test@example.com",
        },
    )

    second = client.post(
        "/register",
        json={
            "username": "seconduser",
            "email": "test@example.com",
        },
    )

    assert first.status_code == 201
    assert second.status_code == 409


@pytest.mark.parametrize(
    "username,email",
    [
        ("", "test@example.com"),
        ("testuser", ""),
        ("   ", "test@example.com"),
    ],
)
def test_invalid_registration(client, username, email):
    response = client.post(
        "/register",
        json={
            "username": username,
            "email": email,
        },
    )

    assert response.status_code == 400


# Authentication logging tests

def test_authentication_logging(client, store):
    registration = client.post(
        "/register",
        json={
            "username": "testuser",
            "email": "test@example.com",
        },
    )

    assert registration.status_code == 201

    response = client.post(
        "/auth",
        json={"username": "testuser"},
    )

    assert response.status_code == 200

    with closing(get_connection(store._db_path)) as connection:
        user = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("testuser",),
        ).fetchone()

        log = connection.execute(
            "SELECT * FROM auth_logs"
        ).fetchone()

    assert log["user_id"] == user["id"]
    assert log["request_ip"]
    assert log["request_timestamp"] is not None


def test_authentication_without_username(client, store):
    response = client.post("/auth")

    assert response.status_code == 200

    with closing(get_connection(store._db_path)) as connection:
        log = connection.execute(
            "SELECT * FROM auth_logs"
        ).fetchone()

    assert log["user_id"] is None


def test_authentication_with_invalid_username_type(client):
    response = client.post(
        "/auth",
        json={"username": 123},
    )

    assert response.status_code == 200


def test_authentication_with_non_object_body(client):
    response = client.post(
        "/auth",
        json=["testuser"],
    )

    assert response.status_code == 200


# Rate limiting tests

def test_rate_limiter(monkeypatch):
    monkeypatch.setattr(
        "jwks_server.rate_limiter.time",
        SimpleNamespace(monotonic=lambda: 100.0),
    )

    limiter = RateLimiter()

    for _ in range(10):
        assert limiter.allow_request("127.0.0.1")

    assert not limiter.allow_request("127.0.0.1")


def test_rate_limiter_separate_ips(monkeypatch):
    monkeypatch.setattr(
        "jwks_server.rate_limiter.time",
        SimpleNamespace(monotonic=lambda: 100.0),
    )

    limiter = RateLimiter()

    for _ in range(10):
        assert limiter.allow_request("127.0.0.1")

    assert not limiter.allow_request("127.0.0.1")
    assert limiter.allow_request("192.0.2.1")


def test_rate_limiter_recovers(monkeypatch):
    current_time = [100.0]

    monkeypatch.setattr(
        "jwks_server.rate_limiter.time",
        SimpleNamespace(monotonic=lambda: current_time[0]),
    )

    limiter = RateLimiter()

    for _ in range(10):
        assert limiter.allow_request("127.0.0.1")

    assert not limiter.allow_request("127.0.0.1")

    current_time[0] += 1.1

    assert limiter.allow_request("127.0.0.1")


def test_auth_rate_limit_rejection(client, store, monkeypatch):
    monkeypatch.setattr(
        "jwks_server.rate_limiter.time",
        SimpleNamespace(monotonic=lambda: 100.0),
    )

    for _ in range(10):
        response = client.post("/auth")
        assert response.status_code == 200

    response = client.post("/auth")

    assert response.status_code == 429
    assert response.headers["Retry-After"] == "1"

    with closing(get_connection(store._db_path)) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM auth_logs"
        ).fetchone()[0]

    assert count == 10


def test_auth_rate_limit_real_time(client):
    """Verify rate limiting with real sequential HTTP requests."""

    start = time.monotonic()

    responses = []

    for _ in range(11):
        response = client.post("/auth")
        responses.append(response.status_code)

    elapsed = time.monotonic() - start

    print(f"\nAuthentication request time: {elapsed:.4f}s")
    print(f"HTTP responses: {responses}")

    assert elapsed < 1.0
    assert responses.count(200) == 10
    assert responses.count(429) == 1