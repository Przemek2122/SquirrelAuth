# SquirrelAuth

> [!WARNING]
> Learning project, under active rewrite. Not fully tested. Do not use in production.

A small authentication service for my own projects: sign-up and sign-in by email, password and a mailed code, or
with Google and Microsoft.

## Contents

- [Documentation](#documentation)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Stack](#stack)
- [Static analysis](#static-analysis)

## Documentation

| Document | For |
|---|---|
| [Status](docs/STATUS.md) | What is done and planned, known bugs |
| [Deploy](docs/DEPLOY.md) | Running the published image on a server |
| [Configuration](docs/CONFIGURATION.md) | The settings files, setting names and secrets |
| [Google and Microsoft sign-in](docs/OIDC.md) | Registering the app at the provider |
| [Operations](docs/OPERATIONS.md) | Updating, backups and rollback |
| [Development](docs/DEVELOPMENT.md) | Running from sources, tests, supported IDEs |
| [API](docs/API.md) | Every endpoint, field, limit and status code |
| [Use of AI](AI_USAGE.md) | How AI is used in this project |

## Quick start

### From sources

Needs Java 25 and Docker. Starts the server with PostgreSQL, Redis, a mail catcher and the example frontend:

```bash
./gradlew bootRun
```

| Open | Address |
|---|---|
| Example frontend, API under `/api` | http://localhost:3000 |
| Mails the server sent | http://localhost:8025 |

More, such as tests and Google sign-in on your machine: [Development](docs/DEVELOPMENT.md).

### From the Docker image

Needs only Docker. Runs the published image with its own PostgreSQL and Redis, without the example frontend.

1. Get the compose file and the two settings files into a new folder:

```bash
mkdir -p squirrelauth/secrets squirrelauth/backups && chmod 755 squirrelauth/secrets && cd squirrelauth
curl -fsSL -o compose.prod.yaml https://raw.githubusercontent.com/Przemek2122/SquirrelAuth/main/compose.prod.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/Przemek2122/SquirrelAuth/main/.env.example
curl -fsSL -o auth.env https://raw.githubusercontent.com/Przemek2122/SquirrelAuth/main/auth.env.example
```

2. In `.env`, set `POSTGRES_PASSWORD` and `REDIS_PASSWORD` to long random values.
3. Start it:

```bash
docker compose -f compose.prod.yaml up -d
```

The API answers at http://127.0.0.1:8080/api. Sign-up and login mail a code, so they work only once the mail
server is set in `auth.env`. That, HTTPS and the other settings for a real server: [Deploy](docs/DEPLOY.md).

## Architecture

> Diagram: AI generated, checked against the planned design.

```mermaid
flowchart LR
    Browser -->|HTTPS, session cookie| ServiceBackend[Service backend, e.g. SQRLL]
    Browser -->|sign-up, login| Proxy[Reverse proxy, HTTPS]
    ServiceBackend -->|introspect token| Proxy
    Proxy -->|/api| Auth[Auth server, Spring Boot]
    Auth -->|users, security events, services| Postgres[(PostgreSQL)]
    Auth -->|security log, a file a day, 90 days| SecurityLog[logs folder]
    Backup[Backup container] -->|daily copy| Postgres
    Heartbeat[Heartbeat container] -->|good copy or fail, every 5 minutes| Healthchecks[Healthchecks.io]
    Auth -->|tokens, sign-in flows, rate limits, name change waits| Redis[(Redis)]
    Auth -->|sign-up, login, reset, connected-provider and copied-token mails, after the answer| SMTP[SMTP]
    Auth -->|OIDC| Providers[Google, Microsoft]
```

## Stack

- Java 25, Spring Boot 4, Spring Security
- PostgreSQL + Flyway
- Redis
- Mailpit (local mail catcher)
- Gradle

## Static analysis

| Tool | Checks | Runs |
|---|---|---|
| SpotBugs + FindSecBugs | Bugs and security problems in Java | Every Gradle build |
| Qodana | IntelliJ's Java inspections | Locally (`qodana.yaml`) |
| CodeQL | Security data-flow analysis of Java and JS | GitHub: `main`, pull requests, weekly |
| Trivy | Dockerfile settings; known vulnerabilities and secrets in images (blocks the push on high or critical) | CI |
| Dependabot | Outdated or vulnerable dependencies | GitHub, daily |
| GitHub secret scanning | Secrets in the repo, with push protection | GitHub |
| ESLint, html-validate, Stylelint | The example frontend's JavaScript, HTML and CSS | CI, when `frontend-example/` changes |
