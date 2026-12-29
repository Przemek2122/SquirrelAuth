# Configuration

[README](../README.md) · [Status](STATUS.md) · [Deploy](DEPLOY.md) · **Configuration** ·
[Google and Microsoft sign-in](OIDC.md) · [Operations](OPERATIONS.md) · [Development](DEVELOPMENT.md)

## Settings files

| File | What it holds |
|---|---|
| `.env` (copy of `.env.example`) | What the containers share: image tag, database and Redis passwords, data, secrets and backup folders, `BACKUP_HEARTBEAT_URL` |
| `auth.env` (copy of `auth.env.example`) | Settings of the auth server only: mail server, addresses, client ids, trusted proxy |
| `compose.prod.yaml` | The containers; reads the two files above. Keep it unchanged, so an update only replaces it |
| `secrets/` | The client secrets of Google and Microsoft, one file each: see [Secrets](#secrets) |
| `backups/` | The daily copies of the database: see [Backups](OPERATIONS.md#backups) |
| `src/main/resources/application.properties` | The default of every setting, each with a comment |

`.env.example` and `auth.env.example` explain every line. The database and Redis settings come from `.env` and win
over `auth.env`.

## Setting names

Any setting of `application.properties` can be set by an environment variable: the name in capitals, with `_` for
`.` and `-`.

| Setting | Variable |
|---|---|
| `app.oidc.timeout` | `APP_OIDC_TIMEOUT` |
| `app.mail.frontend-url` | `APP_MAIL_FRONTEND_URL` |

Where to set it:

| Run | Where |
|---|---|
| Published image | A line in `auth.env`, e.g. `APP_OIDC_TIMEOUT=10s` |
| From sources | Before the start command, e.g. `APP_OIDC_TIMEOUT=10s ./gradlew bootRun` |

## Secrets

None is in the repository: `.env`, `auth.env`, `secrets/` and `backups/` are git-ignored.

| Secret | Where | How the server gets it |
|---|---|---|
| Database and Redis passwords | `.env` | Environment variable |
| SMTP password | `auth.env` | Environment variable |
| Client secrets of Google and Microsoft | One file each in a secrets folder | Read from the file at start-up |

A secret read from a file shows in no environment variable and not in `docker inspect`.

### Client secrets on a server

1. In the folder with `compose.prod.yaml`, make the secrets folder before the first start (else Docker makes it as
   root). Nothing happens when [Deploy](DEPLOY.md#steps) made it already:

```bash
mkdir -p secrets && chmod 755 secrets
```

2. Put each secret in its own file, as its only content. Only for a provider you switch on. Replace `<secret>` with the
   value from the provider. Google:

```bash
printf '%s' '<secret>' > secrets/google_client_secret
```

Microsoft:

```bash
printf '%s' '<secret>' > secrets/microsoft_client_secret
```

3. Let the container's user (1002) read them:

```bash
chown 1002 secrets/* && chmod 400 secrets/*
```

4. Set the provider's client id in `auth.env` ([Google and Microsoft sign-in](OIDC.md)), then start again:

```bash
docker compose -f compose.prod.yaml up -d
```

- **Other folder:** set `SECRETS_DIR` in `.env`. The container always sees it as `/run/secrets/squirrelauth`.
- **Nothing else in it:** every file in the folder is read as a setting named as the file.
- **Missing secret:** with a client id and no readable secret the server does not start; the log names the file.

### Client secrets on a run from sources

Keep the files in a folder outside the project. Replace `<secret>` and `<client id>`:

```bash
mkdir -p ~/.config/squirrelauth
printf '%s' '<secret>' > ~/.config/squirrelauth/google_client_secret
chmod 600 ~/.config/squirrelauth/google_client_secret
```

Then start with that folder and the client id:

```bash
APP_SECRETS_DIR=~/.config/squirrelauth APP_OIDC_PROVIDERS_GOOGLE_CLIENT_ID='<client id>' ./gradlew bootRun
```

Without `APP_SECRETS_DIR` the server looks in `/run/secrets/squirrelauth`, which a local machine does not have.
