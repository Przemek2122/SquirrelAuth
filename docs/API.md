# Auth Server API

> Draft, AI generated from the project plan. Endpoints marked **Planned** do not exist yet; this file is updated
> as each one is implemented and checked against the code.

Base path: `/api`. All requests and responses use JSON. All endpoints require HTTPS outside local development.

## Conventions

**Authentication.** Protected endpoints take an opaque token:

```
Authorization: Bearer <token>
```

Tokens are random strings issued by `POST /api/auth/login`. The server stores only their hash (in Redis), so a
token cannot be recovered from the server's data.

**Errors.** Every error uses `application/problem+json` (RFC 9457):

```json
{
  "type": "about:blank",
  "title": "Bad Request",
  "status": 400,
  "detail": "The password must be 8 to 256 characters."
}
```

**Rate limits.** A client over a limit gets `429 Too Many Requests` with a `Retry-After` header (seconds).
Limits are counted per client IP (IPv6 per /64 network).

**Account enumeration.** No endpoint reveals whether an email has an account, except to the owner of that mailbox
(through a link sent by email).

## Endpoints

| Method | Path | Auth | Purpose | Stage | Status |
|---|---|---|---|---|---|
| POST | `/api/auth/register` | None | Create an account | 1 (plain), 4 (email link) | Planned |
| POST | `/api/auth/set-password` | Link token | Finish email-link sign-up | 4 | Planned |
| POST | `/api/auth/login` | None | Get a token | 1 | Planned |
| GET | `/api/auth/me` | Bearer | Current user | 1 | Planned |
| POST | `/api/auth/logout` | Bearer | Revoke the current token | 3 | Planned |
| POST | `/api/auth/logout-all` | Bearer | Revoke all tokens of the user | 3 | Planned |
| POST | `/api/auth/password-reset` | None | Send a reset link | 3 | Planned |
| POST | `/api/auth/password-reset/confirm` | Link token | Set a new password | 3 | Planned |
| GET | `/api/auth/oauth/{provider}/start` | None | Start Google or Microsoft login | 5 | Planned |
| GET | `/api/auth/oauth/{provider}/callback` | None | Provider redirect target | 5 | Planned |
| POST | `/api/introspect` | Service credentials | Check a token for another service | 6 | Planned |
| GET | `/api/actuator/health` | None | Health check | 0 | Planned |

### POST /api/auth/register

Stage 1 version (plain sign-up, no email verification).

Request:

```json
{ "email": "user@example.com", "password": "correct horse battery staple" }
```

| Status | Meaning |
|---|---|
| 201 | Account created |
| 400 | Invalid email, or password outside 8–256 characters |
| 409 | Email already has an account (removed in stage 4, see below) |
| 429 | Too many sign-ups from this client |

Stage 4 replaces this with email-link sign-up: the request carries only `email`, the answer is always `202` with
no body, and the mailbox owner receives either a sign-up link or an "already registered" notice.

### POST /api/auth/set-password

Stage 4. Finishes email-link sign-up.

```json
{ "token": "<token from the emailed link>", "password": "..." }
```

| Status | Meaning |
|---|---|
| 201 | Account created |
| 400 | Invalid password, or the link is invalid, used or expired |
| 409 | The address already has an account |
| 429 | Too many attempts from this client |

### POST /api/auth/login

```json
{ "email": "user@example.com", "password": "..." }
```

Response `200`:

```json
{ "token": "<opaque token>", "expiresAt": "2026-12-15T10:00:00Z" }
```

| Status | Meaning |
|---|---|
| 200 | Logged in |
| 401 | Wrong email or password (same answer for both) |
| 429 | Too many failed logins from this client |

### GET /api/auth/me

Response `200`:

```json
{ "id": "3f2a9c1e-5b7d-4e8a-9c21-7d4e5f6a8b90", "email": "user@example.com" }
```

`401` when the token is missing, invalid, expired or revoked.

### POST /api/auth/logout, POST /api/auth/logout-all

No body. `204` on success; the token (or every token of the user) stops working immediately. `401` without a valid
token.

### POST /api/auth/password-reset

```json
{ "email": "user@example.com" }
```

Always `202` with no body. The mailbox owner gets a reset link if the account exists.

### POST /api/auth/password-reset/confirm

```json
{ "token": "<token from the emailed link>", "password": "..." }
```

`204` on success; all existing tokens of the user are revoked. `400` for an invalid password or link.

### GET /api/auth/oauth/{provider}/start and /callback

`provider` is `google` or `microsoft`. `start` redirects to the provider; `callback` signs the user in, creating or
linking the account by verified email. Details are decided in stage 5.

### POST /api/introspect

For service backends only, authenticated with per-service credentials. Detailed in stage 6.

```json
{ "token": "<user token>" }
```

Response `200`:

```json
{ "active": true, "userId": "3f2a9c1e-...", "email": "user@example.com", "expiresAt": "2026-12-15T10:00:00Z" }
```

An invalid, expired or revoked token gives `{ "active": false }` with status `200`.
