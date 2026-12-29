# Status

[README](../README.md) · **Status** · [Deploy](DEPLOY.md) · [Configuration](CONFIGURATION.md) ·
[Google and Microsoft sign-in](OIDC.md) · [Operations](OPERATIONS.md) · [Development](DEVELOPMENT.md)

## Parts

Project development is accelerated with AI.

| Part | Status |
|---|---|
| Sign-up by email: a mailed code and a password make the account | Done |
| Login: password, then a mailed code; codes tied to the browser, 5 tries | Done |
| Password reset by a mailed code; ends every session | Done |
| Opaque tokens in Redis, in a cookie or the `Authorization` header; `/auth/me` | Done |
| CSRF protection for cookie sign-in (`X-XSRF-TOKEN` header) | Done |
| Logout of one or all sessions; a disabled account is signed out | Done |
| Rate limits on every endpoint: per client address, plus email or provider; per signed-in user alone | Done |
| Mails sent after the answer, so their time and errors show nothing; a mail limit per client address and one for the whole service | Done |
| Security events: sign-ins, password changes, sign-outs everywhere, connected providers and copied tokens on the account page (Recent activity) with address and browser, a mail for a copied token, and a security log file; 90 days | Done |
| A database restore signs every user out, so sessions ended after the copy do not work again | Done |
| Google and Microsoft login (OIDC), connect and disconnect on the account page | Done |
| Integration tests of all parts above, Redis and database outages included | Done |
| Daily database backup, each copy checked | Done |
| Backup alerts through a heartbeat at Healthchecks.io: no good copy for 26 hours or a silent server | Done |
| `docs/API.md` | Kept current with the code |
| Frontend on another address than the API: cookie sign-in through CORS, origins by pattern | Planned |
| Config check at start-up: a clear error for an empty or malformed setting | Planned |
| Automated tests of the Docker image in CI: start, data upgrade, no change to published migrations | Planned |
| More checks reported to Healthchecks.io, such as a nearly full disk | Planned |
| More 2FA, such as an authenticator app (TOTP); it also lets users sign in while the service's mail limit is used up | Planned |
| Captcha on the requests that send mails | Planned |
| Introspection for other services, SQRLL integration | Planned |
| Short-lived JWT for other services (optional) | Planned |
| Sentry error reporting | Planned |
| A limit on password hashes computed at once (each takes 19 MiB), so many sign-ins at once cannot use up the memory | Planned |
| The auth server connects to the database with its own role, not the PostgreSQL superuser | Planned |
| Documentation on GitHub Pages: the Documentation page of the example frontend with only the documents, published by a workflow on each change to them | Planned |
| "Set a password" on the account page, through the mailed code of a password reset to the account's own email | Planned |
| Email change, only with a code to the old address and one to the new, a mail to the old address after it, and every other session ended | Planned |
| Smart IP banning: how it decides is still to be designed | Planned |

## Known bugs

| Bug | Since |
|---|---|
| A disconnected Google or Microsoft account with the account's email joins it again at its next sign-in (a mail tells the owner). To fix: remember the disconnect until the user connects it again | Sign-in with Google and Microsoft |
