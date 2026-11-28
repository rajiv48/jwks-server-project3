# Secure JWKS Server – Project 3

**Author:** Rajiv Khanal  
**Course:** CSCE 3550 – Cybersecurity  
**University:** University of North Texas

## Overview

A secure JSON Web Key Set (JWKS) server implemented using Python and FastAPI. This project extends previous JWKS server implementations by introducing encrypted private key storage, user registration, authentication logging, and rate limiting.

## Features

- RSA 2048-bit key generation and JWT signing.
- Persistent SQLite database storage.
- AES-256-GCM encryption of RSA private keys.
- Environment-based encryption key management.
- UUIDv4 password generation.
- Argon2id password hashing.
- Authentication request logging.
- Rate limiting of 10 authentication requests per second per IP address.
- In-memory RSA key caching.
- Automatic key rotation.
- Automated testing with 99.66% code coverage.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| FastAPI | REST API |
| Uvicorn | ASGI web server |
| SQLite | Persistent database |
| Cryptography | RSA and AES encryption |
| PyJWT | JWT generation |
| Argon2 | Password hashing |
| Pytest | Automated testing |

## Project Structure

```
jwks-server-project3/
├── jwks_server/
│   ├── __init__.py
│   ├── __main__.py
│   ├── app.py
│   ├── auth_logs.py
│   ├── database.py
│   ├── encryption.py
│   ├── keys.py
│   ├── rate_limiter.py
│   └── users.py
├── tests/
├── requirements.txt
├── pyproject.toml
├── .gitignore
└── README.md
```

## Installation

Clone the repository:

```bash
git clone https://github.com/rajiv48/jwks-server-project3.git
cd jwks-server-project3
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Encryption Configuration

For a fresh installation, generate a 256-bit encryption key:

```bash
export NOT_MY_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
```

The encryption key must be stored securely and reused across server restarts. Generating a different key for an existing database will prevent previously encrypted RSA keys from being decrypted.

Encryption secrets and local database files are excluded from version control.

## Running the Server

```bash
python -m jwks_server
```

The server runs on:

```
http://localhost:8080
```

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/.well-known/jwks.json` | Retrieve unexpired public RSA keys |
| POST | `/auth` | Generate a signed JWT |
| POST | `/auth?expired=true` | Generate an expired JWT |
| POST | `/register` | Register a new user |

### Retrieve Public Keys

```bash
curl http://localhost:8080/.well-known/jwks.json
```

### Register a User

```bash
curl -X POST http://localhost:8080/register \
-H "Content-Type: application/json" \
-d '{"username":"testuser","email":"test@example.com"}'
```

### Authentication

```bash
curl -X POST http://localhost:8080/auth \
-H "Content-Type: application/json" \
-d '{"username":"testuser"}'
```

The authentication endpoint implements mock authentication as required by the project. It is not a production credential-verification system.

## Database Design

### Keys Table

| Column | Type |
|---|---|
| kid | INTEGER PRIMARY KEY |
| key | BLOB |
| exp | INTEGER |

The key column stores the AES-GCM nonce and encrypted RSA private key together.

### Users Table

| Column | Type |
|---|---|
| id | INTEGER PRIMARY KEY |
| username | TEXT UNIQUE |
| password_hash | TEXT |
| email | TEXT UNIQUE |
| date_registered | TIMESTAMP |
| last_login | TIMESTAMP |

### Authentication Logs Table

| Column | Type |
|---|---|
| id | INTEGER PRIMARY KEY |
| request_ip | TEXT |
| request_timestamp | TIMESTAMP |
| user_id | INTEGER FOREIGN KEY |

## Security Implementation

- Private RSA keys are encrypted before being written to SQLite.
- AES-GCM uses a randomly generated nonce for each encryption operation.
- Passwords are generated using UUIDv4 and hashed using Argon2id.
- Parameterized SQL queries protect against SQL injection.
- Only public key information is exposed through the JWKS endpoint.
- Successful authentication requests are logged.
- Excessive authentication requests receive HTTP 429 responses.
- Thread-safe key caching reduces redundant database queries and decryption operations.

The in-memory cache and rate limiter are designed for a single server process.

## Automated Testing

Install testing dependencies if necessary:

```bash
pip install pytest pytest-cov httpx
```

Run the test suite:

```bash
python -m pytest -v
```

### Test Results

| Metric | Result |
|---|---|
| Total tests | 47 |
| Passed | 47 |
| Failed | 0 |
| Required coverage | 80% |
| Achieved coverage | 99.66% |
| Execution time | 4.02 seconds |

Tests cover encryption, database persistence, JWT generation, key rotation, user registration, password hashing, authentication logging, key caching, and rate limiting.

## Academic Purpose

Developed for CSCE 3550 at the University of North Texas to demonstrate secure key management, cryptographic storage, database security, and REST API development.


## Project Results

### Gradebot Results

![Gradebot Results](Khanal-Rajiv-Project3-Gradebot.png)

### Automated Test Coverage

![Test Coverage](Project3-Test-Coverage.png)
