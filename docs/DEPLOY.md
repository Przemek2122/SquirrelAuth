# Deploy

[README](../README.md) · [Status](STATUS.md) · **Deploy** · [Configuration](CONFIGURATION.md) ·
[Google and Microsoft sign-in](OIDC.md) · [Operations](OPERATIONS.md) · [Development](DEVELOPMENT.md)

Runs the published image on a server, with its own PostgreSQL, Redis and daily backup. Needs Docker.

The image is built and published after green tests on `main`. It is public, so pulling it needs no login:
`ghcr.io/przemek2122/squirrelauth:latest`.

## Steps

1. Make a folder for the service, with the folders for secrets and backups, and go into it. Made later, Docker
   makes them as root:

```bash
mkdir -p squirrelauth/secrets squirrelauth/backups && chmod 755 squirrelauth/secrets && cd squirrelauth
```

2. Download the compose file and the two settings templates:

```bash
curl -fsSL -o compose.prod.yaml https://raw.githubusercontent.com/Przemek2122/SquirrelAuth/main/compose.prod.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/Przemek2122/SquirrelAuth/main/.env.example
curl -fsSL -o auth.env https://raw.githubusercontent.com/Przemek2122/SquirrelAuth/main/auth.env.example
```

3. Fill in `.env`: at least `POSTGRES_PASSWORD` and `REDIS_PASSWORD`. What each file holds:
   [Configuration](CONFIGURATION.md#settings-files).
4. Fill in `auth.env`: the mail server (`SPRING_MAIL_*`), `APP_MAIL_FROM` and `APP_MAIL_FRONTEND_URL`. Optional,
   `APP_OWNER_EMAIL`: the email of your own account, which then sees the Admin page.
5. Optional, sign-in with Google or Microsoft: [Google and Microsoft sign-in](OIDC.md).
6. Make the folder of the security log, so the container's user (1002) can write to it:

```bash
mkdir logs && sudo chown 1002 logs
```

7. Pull the image and start:

```bash
docker compose -f compose.prod.yaml pull
docker compose -f compose.prod.yaml up -d
```

8. Check that the server answers. It needs some seconds to start; the command tries again for a minute. The answer
   has `"status":"UP"` in it:

```bash
curl --retry 20 --retry-all-errors --retry-delay 3 http://127.0.0.1:8080/api/actuator/health
```

9. Put a reverse proxy with HTTPS in front of `127.0.0.1:8080`. The server serves everything under `/api`.

The server log, to follow it live:

```bash
docker compose -f compose.prod.yaml logs -f auth
```

## Notes

- **Data:** PostgreSQL and Redis keep their data in the Docker volumes `auth-postgres-data` and `auth-redis-data`, so
  it survives restarts and updates. Folders of your choice instead: set `POSTGRES_DATA` and `REDIS_DATA` in `.env`
  before the first start.
- **Backups:** the database is copied to `backups/` every day: see [Backups](OPERATIONS.md#backups).
- **Network:** PostgreSQL and Redis have no port open outside Docker; only the auth server reaches them.
- **Mail:** goes through the SMTP server of `auth.env`, for example Brevo. The server sends at most 300 mails in 24
  hours; set `APP_RATE_LIMIT_MAIL_SENT_LIMIT` in `auth.env` to the daily limit of your mail service.
- **Files:** keep `compose.prod.yaml` unchanged, so an update only replaces it. Keep `.env` and `auth.env` only on the
  server.

> [!WARNING]
> `docker compose down -v` deletes the data volumes, with every account in them.
