# Development

[README](../README.md) · [Status](STATUS.md) · [Deploy](DEPLOY.md) · [Configuration](CONFIGURATION.md) ·
[Google and Microsoft sign-in](OIDC.md) · [Operations](OPERATIONS.md) · **Development**

## Run from sources

Needs Java 25 and Docker. To run or debug from an IDE, see [supported IDEs](#supported-ides).

```bash
./gradlew bootRun
```

It starts PostgreSQL, Redis, a mail catcher and the example frontend from `compose.yaml` by itself.

| Open | Address |
|---|---|
| Example frontend, API under `/api` | http://localhost:3000 |
| Mails the server sent | http://localhost:8025 |

- **Browser:** use Chrome or Firefox on `localhost`. The sign-in cookies are `Secure`, so Safari, or a browser that
  opens the page by another address over http, drops them and every code is rejected.
- **Google or Microsoft sign-in:** [register the app](OIDC.md) with `http://localhost:3000/api` as `<API>`, then
  [start with the secret](CONFIGURATION.md#client-secrets-on-a-run-from-sources).
- **Update:** `git pull`, then `./gradlew bootRun`; the local database is brought up to date by itself.

## Tests

Needs Docker.

```bash
./gradlew test
```

Every push and pull request runs them on GitHub Actions.

## Supported IDEs

| IDE | Notes |
|---|---|
| IntelliJ IDEA | Start or debug the server with the run configuration of `AuthApplication`; it starts the containers of `compose.yaml` too. When only some of them run, it starts none: run `docker compose up -d` first |
