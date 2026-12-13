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
