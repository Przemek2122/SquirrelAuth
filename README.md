# Auth Server

> [!WARNING]
> Learning project, not fully tested. Do not use in production.

A small authentication service: sign-up by email link, login, rate limiting.

## Stack

- Java 25, Spring Boot 4, Spring Security
- PostgreSQL + Flyway
- Redis
- Mailpit (local mail catcher)
- Gradle

## Run

Needs Java 25 and Docker.

```bash
./gradlew bootRun
```

Example frontend and API: http://localhost:3000 (API under `/api`), emails: http://localhost:8025

Tests: `./gradlew test` (needs Docker).

## CI and image

Every push and pull request runs the tests on GitHub Actions. After green tests on `main`, the service is published
as a container image to GitHub Packages:

```bash
docker pull ghcr.io/przemek2122/auth_server:latest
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
- PostgreSQL and Redis data live in the Docker volumes `auth-postgres-data` and `auth-redis-data`, so they survive restarts
  and updates. `docker compose down -v` deletes them.
- Keep `.env` only on the server; it holds the database password and the SMTP key.
