# Auth Server API

> AI generated. Lists only the endpoints that exist in the code.

Base path: `/api`. All requests and responses use JSON. All endpoints require HTTPS outside local development.
Errors use `application/problem+json` (RFC 9457).

The `/api/auth` endpoints can also answer `500` when a service they use (database, Redis, mail server) cannot be
reached.

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/api/auth/email/register_start` | None | Send a registration code by email |
| POST | `/api/auth/email/register_finish` | None | Create the account with the code and a password |
| POST | `/api/auth/email/login_start` | None | Send a login code by email |
| POST | `/api/auth/email/login_finish` | None | Not done yet: checks the request format only |
| GET | `/api/actuator/health` | None | Health check |

The server lowercases every `email` before using it.

### POST /api/auth/email/register_start

Request:

```json
{ "email": "user@example.com" }
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters |

Sends an email to the address. Without an account: a 6-character code of capital letters `A`–`Z` and digits `0`–`9`. With an
account: a note that the account already exists. The answer is the same in both cases.

Limits:

- The code is valid for 10 minutes and works once.
- A new request replaces the previous registration code for that email.
- Requests per client: No limit.

| Status | Meaning |
|---|---|
| 202 | Accepted, no body |
| 400 | Missing, blank or invalid email, or longer than 255 characters |

### POST /api/auth/email/register_finish

Request:

```json
{
  "email": "user@example.com",
  "code": "K4Z9QA",
  "password": "correct-horse-battery",
  "password_repeat": "correct-horse-battery"
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters |
| `code` | string | Yes | Exactly 6 characters, not blank; the format check does not look at which characters; small letters count as capital ones |
| `password` | string | Yes | 6 to 255 characters, not blank; any characters |
| `password_repeat` | string | Yes | 6 to 255 characters, not blank; must equal `password` |

Creates the account when the code is the one sent to that email by `register_start`.

Limits:

- The passwords are compared before the code, so a request with different passwords does not use up the code.
- A wrong code does not use up the stored code.
- Wrong code attempts per email or client: No limit.

| Status | Meaning |
|---|---|
| 201 | Account created, no body |
| 400 | A field is missing, blank or outside its limits |
| 400 | `Passwords do not match.` |
| 400 | `Code is invalid or expired.`: wrong code, expired code, no code requested, or the email already has an account. The answer is the same for all four, so it does not reveal whether an account exists |

### POST /api/auth/email/login_start

Request:

```json
{ "email": "user@example.com", "password": "correct-horse-battery" }
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters |
| `password` | string | Yes | 6 to 255 characters, not blank; the format is checked but the password is not compared with the account yet |

With an account: sends a 6-character code of capital letters `A`–`Z` and digits `0`–`9` to the address. Without an account:
sends nothing. The answer is the same in both cases.

Limits:

- The code is valid for 10 minutes.
- A new request replaces the previous login code for that email.
- Requests per client: No limit.

| Status | Meaning |
|---|---|
| 202 | Accepted, no body |
| 400 | A field is missing, blank or outside its limits |

### POST /api/auth/email/login_finish

Request:

```json
{ "email": "user@example.com", "code": "K4Z9QA" }
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters |
| `code` | string | Yes | Exactly 6 characters, not blank; the format check does not look at which characters; small letters count as capital ones |

Not done yet: the code is not checked and nobody is signed in.

| Status | Meaning |
|---|---|
| 200 | No body, for any code |
| 400 | A field is missing, blank or outside its limits |

### GET /api/actuator/health

| Status | Meaning |
|---|---|
| 200 | `{"status":"UP"}` |
| 503 | `{"status":"DOWN"}`: a required service (e.g. the database) is not reachable |
