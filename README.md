# SquirrelAuth

> [!WARNING]
> Learning project, under active rewrite. Not fully tested. Do not use in production.

A small authentication service for my own projects (first user: SQRLL). Planned scope: sign-up, login with
opaque tokens kept in Redis, logout and revocation, password reset, Google and Microsoft login (OIDC), and an
introspection endpoint for other services.

API reference: [docs/API.md](docs/API.md) · Use of AI: [AI_USAGE.md](AI_USAGE.md)

## Status

The initial version and setup were made by AI (see [AI_USAGE.md](AI_USAGE.md#history)). The domain code is being
rewritten by hand; the AI-generated version is kept on the
[`ai-reference`](https://github.com/Przemek2122/SquirrelAuth/tree/ai-reference) branch for comparison only.

Current status:

| Part | Status |
|---|---|
| Clean-up: infrastructure kept, generated domain code removed | Done |
| `User` entity and database migration | Done |
| Sign-up by email: a code is mailed, the code and a password make the account | Done |
| Sign-in codes: tied to the browser that asked (flow cookie), 5 tries, longer codes after many wrong tries | Done |
| Rate limits: per client address on every request, per client address and email on each sign-in endpoint, per signed-in user, logout counted apart | Done |
| Login: `login_start` checks the password and mails a code, `login_finish` checks the code and signs the user in | Done |
| Opaque tokens in Redis: in a cookie or the `Authorization` header, replaced before they end, `/auth/me` | Done |
| CSRF protection: a request that changes something and is signed in by the cookie needs the `X-XSRF-TOKEN` header | Done |
| Integration tests: sign-up, login, password reset, tokens, codes, rate limits, client address behind a proxy, Redis and database outages | Done for the parts above |
| Password reset: `reset_start` mails a code, `reset_finish` sets the new password and ends every session | Done |
| Optional 2FA | Planned |
| Logout and revocation: `logout` ends one session, `logout_all` all of them; a disabled account and a copied token are signed out | Done |
| Google and Microsoft login (OIDC) | Planned |
| Introspection for other services, SQRLL integration | Planned |
| PASETO `v4.public` (optional) | Planned |
| Sentry: error reporting, switched on and set up by global settings in `.env` | Planned |
| `docs/API.md` | Kept current with the code |

## Architecture

> Diagram: AI generated, checked against the planned design.

```mermaid
flowchart LR
    Browser -->|HTTPS, session cookie| ServiceBackend[Service backend, e.g. SQRLL]
    Browser -->|sign-up, login| Proxy[Reverse proxy, HTTPS]
    ServiceBackend -->|introspect token| Proxy
    Proxy -->|/api| Auth[Auth server, Spring Boot]
    Auth -->|users| Postgres[(PostgreSQL)]
    Auth -->|tokens, sign-in flows, rate limits| Redis[(Redis)]
    Auth -->|sign-up, login and reset mails| SMTP[SMTP]
    Auth -->|OIDC| Providers[Google, Microsoft]
```

## Stack

- Java 25, Spring Boot 4, Spring Security
- PostgreSQL + Flyway
- Redis
- Mailpit (local mail catcher)
- Gradle

## Use of AI

Service code is handwritten; AI is used for tooling, the example frontend, diagrams and docs.
Details and rules: [AI_USAGE.md](AI_USAGE.md)

## Static analysis

| Tool | Checks | Runs |
|---|---|---|
| SpotBugs + FindSecBugs | Bugs and security problems in Java | Every Gradle build |
| Qodana | IntelliJ's Java inspections | Locally (`qodana.yaml`) |
| CodeQL | Security data-flow analysis of Java and JS | GitHub: `main`, pull requests, weekly |
| Trivy | Dockerfile settings; known vulnerabilities and secrets in images (blocks the push on high or critical) | CI |
| Dependabot | Outdated or vulnerable dependencies | GitHub, weekly |
| GitHub secret scanning | Secrets in the repo, with push protection | GitHub |
| ESLint | Bugs in the example frontend's JavaScript | CI, when `web/` changes |

## Run

Needs Java 25 and Docker.

```bash
./gradlew bootRun
```

Example frontend and API: http://localhost:3000 (API under `/api`), emails: http://localhost:8025

Use Chrome or Firefox on `localhost`: the sign-in cookies are `Secure`, so Safari, or any browser that opens the page
by another address over http, drops them and the code is always rejected.

Tests: `./gradlew test` (needs Docker).

## CI and image

Every push and pull request runs the tests on GitHub Actions. After green tests on `main`, the service is published
as a container image to GitHub Packages:

```bash
docker pull ghcr.io/przemek2122/squirrelauth:latest
```

The image is public, like the repository, so `docker pull` needs no login.

## Running on a server

Needs Docker. Put `compose.prod.yaml` and a filled-in `.env` (copy `.env.example`) in one folder, then:

```bash
docker compose -f compose.prod.yaml pull       # fetch the newest image
docker compose -f compose.prod.yaml up -d      # start, or restart on the newest image
docker compose -f compose.prod.yaml logs -f auth
```

- The API listens on `127.0.0.1:8080`; put a proxy with HTTPS in front of it (it serves everything under `/api`).
- PostgreSQL and Redis data live in the Docker volumes `auth-postgres-data` and `auth-redis-data`, so they survive
  restarts and updates. `docker compose down -v` deletes them.
- PostgreSQL and Redis have no port open outside Docker: only the auth server reaches them. Both need a password.
- Keep `.env` only on the server; it holds the database and Redis passwords and the SMTP key.
