# Operations

[README](../README.md) · [Status](STATUS.md) · [Deploy](DEPLOY.md) · [Configuration](CONFIGURATION.md) ·
[Google and Microsoft sign-in](OIDC.md) · **Operations** · [Development](DEVELOPMENT.md)

Run every command in the folder with `compose.prod.yaml`.

## Update

1. Make a copy of the database to go back to. The command prints the name of the copy, a file in `backups/`:

```bash
docker compose -f compose.prod.yaml exec backup backup
```

2. Pull the new image and start the server from it:

```bash
docker compose -f compose.prod.yaml pull
docker compose -f compose.prod.yaml up -d
```

Accounts and sessions are kept: they live on the machine, not in the image.

- **From a version with `ALERT_MAIL_TO`:** it no longer does anything. Set up [Backup alerts](#backup-alerts) in its
  place, or a failed backup goes unnoticed.
- **From a version without the security log:** before step 2, make its folder: `mkdir logs && sudo chown 1002 logs`.
  See [Security log](#security-log).

> [!WARNING]
> Keep the copy of step 1: it is the only way back if the update goes wrong. Better still, set `BACKUP_DIR` in `.env`
> to a folder on another disk or machine.

## Security log

The server writes the events that matter after a break-in to `logs/security.log` (the folder `LOGS_DIR` of `.env`),
one file a day, kept 90 days:

| Event | When |
|---|---|
| `password_changed` | A password reset set a new password |
| `logout_all` | A user signed out on all devices |
| `provider_connected`, `provider_disconnected` | A user connected or removed a Google or Microsoft account |
| `provider_joined` | A first sign-in through Google or Microsoft joined the account of its email |
| `copied_token` | A copy of a replaced token was used: its session was ended and the owner got a mail |
| `many_code_tries` | The codes of one email reached 25 tries; its next codes are longer. Each time the count reaches 25: it lasts a day, and a right code clears it |

Each line has the user id (`no-account` for an email without one, `unknown` when it could not be looked up) and the
client address. All but `many_code_tries` are also shown to the user on the account page (Recent activity), for 90 days,
with the sign-ins (`signed_in`), which are not written to this log.

When the folder is missing or the server cannot write to it, the server does not start. Its log then says
`Logback configuration error detected` and `security.log (Permission denied)`. Docker makes a missing folder owned by
root; give it to the server's user:

```bash
mkdir -p logs && sudo chown 1002 logs
docker compose -f compose.prod.yaml up -d
```

To read the newest entries:

```bash
tail -n 50 logs/security.log
```

## Backups

The `backup` container copies the database at every start and then once a day, into `backups/`.

| What | How |
|---|---|
| A good copy | Counts only after it was loaded into a spare database with every table |
| Old copies | Deleted after a good copy, when older than `BACKUP_KEEP_DAYS` in `.env` (14 days) |
| No good copy | Reported to Healthchecks.io when the newest good copy is older than 26 hours: see [Backup alerts](#backup-alerts) |
| Health | The container is `unhealthy` while it has no good copy from the last 26 hours |

- **Privacy:** the copies hold the password hashes of every account; keep the folder private.

One more copy now:

```bash
docker compose -f compose.prod.yaml exec backup backup
```

## Backup alerts

The `heartbeat` container tells [Healthchecks.io](https://healthchecks.io) every 5 minutes whether there is a good
copy from the last 26 hours. Healthchecks.io mails you when it hears that there is none, or when the calls stop
because the server or the container is down.

1. Make an account at Healthchecks.io (the free plan is enough) and add a check with these settings:

| Setting | Value |
|---|---|
| Schedule | Simple |
| Period | 5 minutes |
| Grace time | 30 minutes |

2. Put its ping URL in `.env`, as `BACKUP_HEARTBEAT_URL`:

```text
BACKUP_HEARTBEAT_URL=https://hc-ping.com/<uuid>
```

3. Start the container again:

```bash
docker compose -f compose.prod.yaml up -d heartbeat
```

The check turns green after about 5 minutes. The log of the container says when a call failed:

```bash
docker compose -f compose.prod.yaml logs heartbeat
```

## Rollback

1. Set `AUTH_TAG` in `.env` to the tag of the image you ran before: the full SHA of its commit.
2. Start it:

```bash
docker compose -f compose.prod.yaml up -d
```

3. If the update changed the database tables (a new migration), the older server may not work with them: put back the
   copy made before the update. Replace the file name with yours from `backups/`:

```bash
docker compose -f compose.prod.yaml stop auth
docker compose -f compose.prod.yaml exec backup restore auth-20000101-120000.sql.gz
docker compose -f compose.prod.yaml up -d
```

> [!WARNING]
> `restore` deletes the whole database and loads the named copy in its place. Everything saved after that copy is
> lost. Every user is signed out: sessions ended after the copy would otherwise work again.
