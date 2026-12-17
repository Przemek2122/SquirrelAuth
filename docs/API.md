# Auth Server API

> AI generated. Lists only the endpoints that exist in the code.

Base path: `/api`. All requests and responses use JSON. All endpoints require HTTPS outside local development.
Errors use `application/problem+json` (RFC 9457).

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/api/auth/email/start` | None | Start sign-in by email |
| GET | `/api/actuator/health` | None | Health check |

### POST /api/auth/email/start

Request:

```json
{ "email": "user@example.com" }
```

Sends an email to the address: "Sign in" if it has an account, "Create account" if not. The answer is the same in
both cases. The link in the email is not done yet.

| Status | Meaning |
|---|---|
| 202 | Accepted, no body |
| 400 | Missing or invalid email, or longer than 255 characters |

### GET /api/actuator/health

| Status | Meaning |
|---|---|
| 200 | `{"status":"UP"}` |
| 503 | `{"status":"DOWN"}`: a required service (e.g. the database) is not reachable |
