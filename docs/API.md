# Auth Server API

> AI generated. Lists only the endpoints that exist in the code.

Base path: `/api`. All requests and responses use JSON. All cookies are `Secure`, so a browser needs HTTPS.
Errors answered by an endpoint use `application/problem+json` (RFC 9457); the message is in the `detail` field.
Errors answered before the request reaches an endpoint (`401`, `403`, the `429` of the limits per client address and
per user, `500`) do not: rely on their status and headers only.

All numbers of limits and lifetimes below are the defaults of `application.properties`. A deployment can change them.

## Endpoints

### Register

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/api/auth/email/register_start` | None | Send a registration code by email |
| POST | `/api/auth/email/register_finish` | None | Create the account with the code and a password |

### Login and logout

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/api/auth/email/login_start` | None | Check the password and send a login code by email |
| POST | `/api/auth/email/login_finish` | None | Sign in with the code: answers the token cookie |
| GET | `/api/auth/oidc/{provider}` | None; token with `connect` | Send the browser to Google or Microsoft to sign in, or to connect an account |
| GET | `/api/auth/oidc/{provider}/callback` | None | The provider sends the browser back here: answers the token cookie, or connects the account |
| POST | `/api/auth/refresh_with_bearer` | Token in the `Authorization` header | Replace the token by a new one |
| POST | `/api/auth/logout` | Token | End the session of the sent token |
| POST | `/api/auth/logout_all` | Token | End every session of the user |

### Password reset

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/api/auth/email/reset_start` | None | Send a password reset code by email |
| POST | `/api/auth/email/reset_finish` | None | Set a new password with the code: ends every session |

### Account

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/auth/me` | Token | The signed-in user |
| POST | `/api/auth/me/name` | Token | Change the name the user is shown by |
| GET | `/api/auth/connections` | Token | Which providers the user can sign in through |
| POST | `/api/auth/connections/{provider}/disconnect` | Token | Remove the sign-in through a provider from the account |
| GET | `/api/auth/activity` | Token | What happened to the account lately: sign-ins, password changes, sign-outs, connected providers |

### Admin

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/auth/admin/services` | Owner's token | The services whose users sign in here |
| POST | `/api/auth/admin/services` | Owner's token | Add a service: answers its client id and secret |
| POST | `/api/auth/admin/services/{client_id}/delete` | Owner's token | Remove a service |

### Other

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/actuator/health` | None | Health check |

Every other path needs a token and answers `401` without one.

## Rules for all endpoints

### Email

Every `email` is checked as it was sent. Then the server removes spaces at both ends and lowercases it.

### User name

Every user has a name others see them by, and a public id. Both are in [`GET /api/auth/me`](#get-apiauthme).

- A name may repeat: two users can have the same one. The public id tells them apart.
- The server first puts the name in Unicode NFC form, then turns every run of spaces, of any kind (also the
  spaces of other scripts, not tabs or line breaks), into one space and removes the space at both ends. The rules
  below are checked on that form, and it is what is stored.
- Then the name has 1 to 50 characters (Unicode code points). It may have letters of any script, digits of any
  script, spaces and `. - ' _`. A letter may carry up to 3 marks (accents, vowel signs). Anything else is refused,
  such as emoji, control characters (tabs and line breaks too), and invisible or direction characters.
- A user who registers without a name, and an account made through Google or Microsoft, gets a random one such as
  `Swift Otter 4821`. It is never made from the email, nor taken from the provider.
- The public id is random, 12 characters of `2`–`9` and `a`–`z` without `i`, `l`, `o` and `u`, shown as
  `k7m4-qx9t-2hwp`. It never changes. It is not the id of the account, which no endpoint shows.

### Password

Every `password` has 8 to 255 characters (`app.password.min-length`, `app.password.max-length`; 255 is the most
a deployment can set): the same rule for
registration, login and password reset. Any characters are allowed.

### Codes and flows

`register_start`, `login_start` and `reset_start` each start a flow. A flow has an id and a code.

- The id goes to the client in a cookie. The code goes to the mailbox. The matching `_finish` request needs both.
- The mail texts are files (`app.mail.templates`). The built-in ones contain the address of the frontend (`app.mail.frontend-url`). A mail with a code gives the code and a link to the frontend that ends in `#code=<code>`: the part after `#` is not sent to a server, and the page only fills the code field with it.
- The id is 32 characters of `0`–`9` and `a`–`f`.
- The code is 6 characters of capital letters `A`–`Z` and digits `0`–`9`.
- A flow is valid for 10 minutes.
- The right code works once.
- A flow takes 5 tries. The fifth wrong try removes the flow.
- The `email` of the `_finish` request must be the one of the `_start` request.
- A flow finishes only its own kind of request: a login flow cannot finish a registration or a password reset, and so on.
- A login or reset flow belongs to the sessions of its account: when they are all ended (a password reset,
  `logout_all`, or the account is disabled), every login and reset flow started before stops working.
- A new `_start` request does not end earlier flows. It replaces the cookie, so a browser holds only the newest one.
- Flows open at once per email: No limit, apart from the rate limits.

Longer codes: the server counts the tries of each email, from every client address, for registration, login and
password reset together. The count ends one day after its first try, or with a right code. From 25 tries on, new codes for that
email have 9 characters. Above 25 tries, a 6-character code is not accepted any more.

### Cookies

| Cookie | Set by | Value | Attributes | Lifetime |
|---|---|---|---|---|
| `__Host-register_flow` | `register_start` | Flow id | `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/` | 10 minutes |
| `__Host-login_flow` | `login_start` | Flow id | `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/` | 10 minutes |
| `__Host-reset_flow` | `reset_start` | Flow id | `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/` | 10 minutes |
| `__Host-oidc_flow` | `oidc/{provider}` | Flow id | `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`. `Lax`, because the browser comes back from the site of the provider | 10 minutes; taken back by the callback |
| `__Host-token` | `login_finish`, `oidc/{provider}/callback`, and any request that replaces the token | The token | `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/` | As long as the token works: 24 hours, or less at the end of the session |
| `__Host-XSRF-TOKEN` | Any request that comes without this cookie | CSRF value | `Secure`, `SameSite=Strict`, `Path=/`; not `HttpOnly`, so the page can read it | 30 days |

No cookie has a `Domain` attribute. A cookie is removed by an empty value with `Max-Age=0`.

### Token

- A token is exactly 128 characters of `A`–`Z`, `a`–`z`, `0`–`9`, `_` and `-`. A value of another form is never accepted.
- The only places a token is first given are the `__Host-token` cookie of `login_finish` and of a sign-in through
  a provider (`oidc/{provider}/callback`). No response body holds it.
- A request sends the token in one of two ways:
  - the `__Host-token` cookie;
  - the header `Authorization: Bearer <token>`. The word `Bearer` can be in any letter case.
- If the request has a `Bearer` header, the cookie is not looked at, also when the token of the header does not work.
  A header of another scheme (e.g. `Basic`) is ignored and the cookie is used.
- A token works for 24 hours.
- A session starts at `login_finish` or at a sign-in through a provider and lasts 30 days. No token works longer than its session. After that the user
  signs in again.
- Sessions of one user at once: No limit.

Replacing a token:

- Cookie: the server does it on its own. When a request is signed in by the cookie and the token has less than
  half of its lifetime left (12 hours), the response sets a new `__Host-token` cookie.
- Header: the client asks for it with `POST /api/auth/refresh_with_bearer`. A token sent in the header is never
  replaced on its own.
- A token is not replaced on its own when the session ends before a new token could work 30 seconds longer.
- A replaced token still works for 30 seconds, or less if it had less left. It cannot be replaced again.
- If a replaced token is used after that time, the whole session ends: the server takes it as a copied token. The
  server notices this for 24 hours after the token was replaced.

A token stops working at once when:

- its session was ended by `logout`;
- `logout_all` was called for the user;
- the account was disabled or removed. Enabling the account again does not bring its sessions back.

### CSRF

A request needs the header `X-XSRF-TOKEN` when both are true:

- its method is not `GET`, `HEAD`, `TRACE` or `OPTIONS`;
- it is signed in by a working token from the `__Host-token` cookie.

So a browser that is signed in needs it for every `POST`: `logout`, `logout_all`, `refresh_with_bearer`, and also the
six `/api/auth/email/` endpoints.

The header value is the value of the `__Host-XSRF-TOKEN` cookie. A request without this cookie gets one in its
response, whatever the status. The cookie is not replaced while the browser has one.

Without the header, with an empty or wrong value, or without the cookie, the answer is `403`.

The header is not needed when the request is signed in by the `Authorization` header, or has no working token.

### Pages on another address

A browser page on another origin can call the API only when its origin is listed in `app.cors.allowed-origins`.
The default list is empty. Allowed methods: `GET`, `POST`. Allowed request headers: `Content-Type`, `Authorization`.
The server does not allow cookies in such requests. A request from an origin that is not listed gets `403`.

### Rate limits

| Limit | Counted per | Requests | Window | Applies to |
|---|---|---|---|---|
| Global | Client address | 100 | 1 minute | Every request, the health check too |
| User | Signed-in user, from any address and with any token | 25 | 1 minute | Every request with a working token, except `logout` and `logout_all` |
| Register | Client address + email | 10 | 30 minutes | `register_start` |
| Register verify | Client address + email | 10 | 30 minutes | `register_finish` |
| Login | Client address + email | 10 | 30 minutes | `login_start` |
| Login verify | Client address + email | 10 | 30 minutes | `login_finish` |
| Reset | Client address + email | 10 | 30 minutes | `reset_start` |
| Reset verify | Client address + email | 10 | 30 minutes | `reset_finish` |
| Logout | Client address + user | 25 | 1 minute | `logout` and `logout_all` together |
| Provider sign-in | Client address + provider | 30 | 10 minutes | `oidc/{provider}` |
| Provider sign-in verify | Client address + provider | 30 | 10 minutes | `oidc/{provider}/callback`, when it has the cookie `__Host-oidc_flow` |
| Mail | Client address | 30 | 1 hour | `register_start`, `login_start` and `reset_start` together, also a login with a wrong password |
| Mails sent | The whole service | 300 | 24 hours | Every mail the server tries to send, also one that fails. Over it the mail is not sent; the answer does not change |

- The window starts with the first counted request. A refused request is counted too.
- With a limit of 10, ten requests are served and the eleventh is refused.
- An IPv6 client counts by its `/64` network. Addresses in `64:ff9b::/96` (translated IPv4) count one by one.
- The user limit counts only requests with a working token. A request with a wrong token counts for no user.
- The six limits per email and the mail limit count a request only after its fields passed the format checks.
- The mail limit counts a request only when the limit per email of its endpoint was not reached.
- The answer to a reached limit is `429` with the header `Retry-After`. Its value is the whole window in seconds,
  not the time left: `60` for the global, user and logout limits, `600` for the two provider sign-in limits, `3600` for
  the mail limit, `1800` for the other six.
- The `429` of the global, user and the two provider sign-in limits has no `problem+json` body. The other eight have one, with
  `Limit reached.` in `detail`.
- The user limit is checked before CSRF: a user over the limit gets `429` also without the `X-XSRF-TOKEN` header.

### Statuses any endpoint can answer

| Status | Meaning |
|---|---|
| 400 | The proxy gave a client address that is not a plain IP address |
| 403 | The `X-XSRF-TOKEN` header is needed and is missing or wrong, see [CSRF](#csrf); or the origin is not allowed |
| 429 | Global limit reached; or, with a working token, user limit reached. Header `Retry-After: 60` |
| 500 | Redis cannot be reached: no request is served, because it could not be counted. The health check answers `500` then too |
| 500 | The database cannot be reached and the request needs it |

Mails are sent after the answer. A mail server that cannot be reached, or a mail that cannot be sent, changes no answer:
the mail is only logged as not sent.

`401` answers come with the header `WWW-Authenticate: Bearer`. The causes are the same for every endpoint that needs
a token: no token, a token of another form, an unknown or expired token, an ended session, a disabled or removed
account. The answer is the same for all of them.

## Endpoint details

### POST /api/auth/email/register_start

Request:

```json
{ "email": "user@example.com" }
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters |

Starts a registration flow and sends an email to the address. Without an account: the code. With an account: a note
that the account already exists, and no code. The answer is the same in both cases.

Response: no body. Sets the cookie `__Host-register_flow` with the flow id, for 10 minutes.

Limits:

- 10 requests in 30 minutes per client address + email.
- The mail limit: 30 requests in 1 hour per client address, see [Rate limits](#rate-limits).
- The code is valid for 10 minutes, see [Codes and flows](#codes-and-flows).

| Status | Meaning |
|---|---|
| 202 | Accepted, no body. The same whether the email has an account or not |
| 400 | Missing, blank or invalid email, or longer than 255 characters; or the body is not valid JSON |
| 429 | Limit reached. Header `Retry-After: 1800`; `3600` for the mail limit |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/email/register_finish

Request, with the cookie `__Host-register_flow` of `register_start`:

```json
{
  "email": "user@example.com",
  "code": "K4Z9QA",
  "password": "correct-horse-battery",
  "password_repeat": "correct-horse-battery",
  "name": "Ada Lovelace"
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters; must be the email of `register_start` |
| `code` | string | Yes | 6 to 9 characters, not blank; the format check does not look at which characters; small letters count as capital ones |
| `password` | string | Yes | 8 to 255 characters, not blank; any characters |
| `password_repeat` | string | Yes | 8 to 255 characters, not blank; must equal `password` |
| `name` | string | No | The name others see, see [User name](#user-name). Missing or `null`: a random name. An empty one is refused |
| `__Host-register_flow` (cookie) | string | Yes | The flow id: 32 characters of `0`–`9` and `a`–`f` |

Creates the account when the code is the one of the flow. The new account is not signed in.

Response: no body. Removes the cookie `__Host-register_flow`. An error answer keeps the cookie.

Limits:

- 10 requests in 30 minutes per client address + email. A request with different passwords is counted too.
- The passwords are compared before the code, so a request with different passwords does not use a try of the flow.
- 5 tries per flow, see [Codes and flows](#codes-and-flows).

| Status | Meaning |
|---|---|
| 201 | Account created, no body |
| 400 | A field is missing, blank or outside its limits; or the body is not valid JSON. A name that breaks the rules gets this answer before anything else is checked, so it is the same whether the email has an account or not |
| 400 | `Passwords do not match.` |
| 400 | `Code is invalid or expired.`: wrong code, expired flow, flow used up, missing or wrong flow cookie, another email than in `register_start`, or the email already has an account. The answer is the same for all of them, so it does not reveal whether an account exists |
| 429 | Limit reached. Header `Retry-After: 1800` |
| 500 | Redis or the database cannot be reached; or two requests created the same account at the same moment |

### POST /api/auth/email/login_start

Request:

```json
{ "email": "user@example.com", "password": "correct-horse-battery" }
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters |
| `password` | string | Yes | 8 to 255 characters, not blank |

Starts a login flow. The code is mailed only when the email has an enabled account and the password is right.
Otherwise nothing is mailed, and the code of that flow never works. The answer is the same in all cases.

Response: no body. Sets the cookie `__Host-login_flow` with the flow id, for 10 minutes.

Limits:

- 10 requests in 30 minutes per client address + email.
- The mail limit: 30 requests in 1 hour per client address, see [Rate limits](#rate-limits).
- The code is valid for 10 minutes, see [Codes and flows](#codes-and-flows).

| Status | Meaning |
|---|---|
| 202 | Accepted, no body. The same for a right password, a wrong password, a disabled account and an email without an account |
| 400 | A field is missing, blank or outside its limits; or the body is not valid JSON |
| 429 | Limit reached. Header `Retry-After: 1800`; `3600` for the mail limit |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/email/login_finish

Request, with the cookie `__Host-login_flow` of `login_start`:

```json
{ "email": "user@example.com", "code": "K4Z9QA" }
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters; must be the email of `login_start` |
| `code` | string | Yes | 6 to 9 characters, not blank; the format check does not look at which characters; small letters count as capital ones |
| `__Host-login_flow` (cookie) | string | Yes | The flow id: 32 characters of `0`–`9` and `a`–`f` |

Signs the user in: starts a session and answers its first token.

Response: no body. Sets the cookie `__Host-token` with the token, for 24 hours. Removes the cookie
`__Host-login_flow`. An error answer keeps the flow cookie.

Limits:

- 10 requests in 30 minutes per client address + email.
- 5 tries per flow, see [Codes and flows](#codes-and-flows).
- The session lasts 30 days, see [Token](#token).

| Status | Meaning |
|---|---|
| 200 | Signed in, no body |
| 400 | A field is missing, blank or outside its limits; or the body is not valid JSON |
| 400 | `Code is invalid or expired.`: wrong code, expired flow, flow used up, missing or wrong flow cookie, another email than in `login_start`, a wrong password in `login_start`, no account, a disabled account, or the sessions of the account were ended since `login_start`. The answer is the same for all of them, so it does not reveal whether an account exists |
| 429 | Limit reached. Header `Retry-After: 1800` |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/email/reset_start

Request:

```json
{ "email": "user@example.com" }
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters |

Starts a password reset flow and sends an email to the address. With an enabled account: the code. Without an
account, or with a disabled one: a note that the email has no active account, and no code. The answer is the same in
all cases.

Response: no body. Sets the cookie `__Host-reset_flow` with the flow id, for 10 minutes.

Limits:

- 10 requests in 30 minutes per client address + email.
- The mail limit: 30 requests in 1 hour per client address, see [Rate limits](#rate-limits).
- The code is valid for 10 minutes, see [Codes and flows](#codes-and-flows).

| Status | Meaning |
|---|---|
| 202 | Accepted, no body. The same whether the email has an account or not |
| 400 | Missing, blank or invalid email, or longer than 255 characters; or the body is not valid JSON |
| 429 | Limit reached. Header `Retry-After: 1800`; `3600` for the mail limit |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/email/reset_finish

Request, with the cookie `__Host-reset_flow` of `reset_start`:

```json
{
  "email": "user@example.com",
  "code": "K4Z9QA",
  "password": "staple-battery-horse",
  "password_repeat": "staple-battery-horse"
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, not blank, at most 255 characters; must be the email of `reset_start` |
| `code` | string | Yes | 6 to 9 characters, not blank; the format check does not look at which characters; small letters count as capital ones |
| `password` | string | Yes | 8 to 255 characters, not blank; any characters |
| `password_repeat` | string | Yes | 8 to 255 characters, not blank; must equal `password` |
| `__Host-reset_flow` (cookie) | string | Yes | The flow id: 32 characters of `0`–`9` and `a`–`f` |

Sets the new password when the code is the one of the flow, and ends every session of the user: all their tokens stop
working at once. Logins and other resets started before no longer finish. The user is not signed in; they log in
with the new password. A mail tells the address that the password was changed; the reset succeeds also when that
mail cannot be sent. This mail does not count for the mail limit.

Response: no body. Removes the cookie `__Host-reset_flow`. An error answer keeps the cookie.

Limits:

- 10 requests in 30 minutes per client address + email. A request with different passwords is counted too.
- The passwords are compared before the code, so a request with different passwords does not use a try of the flow.
- 5 tries per flow, see [Codes and flows](#codes-and-flows).

| Status | Meaning |
|---|---|
| 204 | Password changed, no body |
| 400 | A field is missing, blank or outside its limits; or the body is not valid JSON |
| 400 | `Passwords do not match.` |
| 400 | `Code is invalid or expired.`: wrong code, expired flow, flow used up, missing or wrong flow cookie, another email than in `reset_start`, no account, a disabled account, or the sessions of the account were ended since `reset_start`. The answer is the same for all of them, so it does not reveal whether an account exists |
| 429 | Limit reached. Header `Retry-After: 1800` |
| 500 | Redis or the database cannot be reached |

### GET /api/auth/oidc/{provider}

Starts a sign-in at another identity provider (OpenID Connect). The browser opens this address itself, as a link or
a redirect; it is not for `fetch`. Only `GET`.

With `connect`, the provider account is not signed in but connected to the account of the signed-in user, who
can then sign in through it. The provider is asked to show its account chooser (`prompt=select_account`), so no
account is connected without the user picking it. The request must carry the token cookie; without a working token
the answer is a `302` to `app.oidc.connect-failure-url`.

| Field | Type | Required | Constraints |
|---|---|---|---|
| `provider` (path) | string | Yes | `google` or `microsoft`; only a provider whose client id is set on the server |
| `connect` (query) | string | No | Any value: connect the provider account to the signed-in user |

Response: `302` to the sign-in page of the provider, with `response_type=code`, `scope=openid email`, a `state`, a
`nonce`, a PKCE `code_challenge` (`S256`) and, with `connect`, `prompt=select_account`. Sets the cookie
`__Host-oidc_flow`, for 10 minutes.

Limits:

- 30 requests in 10 minutes per client address + provider. The callback is counted apart. A start with `connect`
  and no working token is not counted.
- A request with a working token also counts for the user limit.

| Status | Meaning |
|---|---|
| 302 | To the provider; or, with `connect` and no working token, to `app.oidc.connect-failure-url` |
| 404 | The provider is not set up on this server |
| 405 | Another method than `GET` |
| 429 | Limit reached, no body. Header `Retry-After: 600`; `60` for the user limit |
| 500 | Redis cannot be reached |

### GET /api/auth/oidc/{provider}/callback

The provider sends the browser here after the user signed in there. This address must be listed at the provider as a
redirect URI: `app.oidc.api-url` + `/auth/oidc/{provider}/callback`.

| Field | Type | Required | Constraints |
|---|---|---|---|
| `provider` (path) | string | Yes | The provider the sign-in was started at |
| `code` (query) | string | Yes, unless `error` is sent | Given by the provider |
| `error` (query) | string | No | Sent by the provider in place of `code` when the sign-in failed there, e.g. the user cancelled |
| `state` (query) | string | Yes | The `state` of the start |
| `__Host-oidc_flow` (cookie) | string | Yes | The flow id of the start |

The server exchanges `code` for the ID token of the provider and checks its signature, issuer, audience, time and
nonce. Then:

- A user this provider signed in before (same provider and same user id, the `sub` claim) gets their account,
  whatever email the provider reports now.
- A first sign-in needs an email the provider vouches for. Google: `email_verified` is true, and
  the address ends in `@gmail.com` or `@googlemail.com` or the token has the Workspace claim `hd`. Microsoft: the
  claim `xms_edov` is true, and the address is in a domain of `app.oidc.providers.microsoft.own-email-domains` (by
  default `outlook.com`, `hotmail.com`, `live.com`, `msn.com`). The sign-in then joins the account of that email, or makes one. When it joins an account that existed, a mail tells the address
  of the account. A password reset leaves the connection; it is removed with
  `POST /api/auth/connections/{provider}/disconnect`. An account made this way has no password until its user sets one
  by a password reset.
- No code is mailed: the sign-in at the provider is the proof.

When the start had `connect`: the provider account is connected to the user who started, whatever its email. It is
refused when that provider account belongs to another user, when the user has another account of this provider
connected, or when the session that started has ended meanwhile: by `logout`, `logout_all`, a password reset, its
lifetime or a copied token that was noticed, or because the account was disabled. A new connection is mailed to the address of the account.

A first sign-in is refused the same way when the account of its email has another account of this provider.

Response: `302` without a body, for every request that is not answered with one of the other statuses below.

- Signed in: to `app.oidc.success-url`, with the cookie `__Host-token` as `login_finish` sets it.
- Connected: to `app.oidc.success-url`, without a token: the user is signed in already.
- Connect refused, for a reason of the paragraph above, a code or ID token that is not right, or a provider that
  refused or did not answer in time: to `app.oidc.connect-failure-url`, without a token.
- Not connected: to `app.oidc.failure-url` with `reason=not_connected` and `provider=<provider>` added to its query,
  without a token. The provider signed the user in, but no account here knows that provider account and its email is
  not one the provider vouches for. The user can sign in another way and connect it with `connect`. Says nothing
  about whether the email has an account.
- Refused: to `app.oidc.failure-url`, without a token. The address is the same for every other reason: a wrong or
  used `state` (also of a connect), a missing flow cookie, a code or ID token that is not right, a disabled account,
  the user cancelled at the provider, or the provider did not answer in time.

A flow works once and for 10 minutes. A request with the `state` of the flow, at the address of its provider, uses
it up and takes its cookie back, whatever the answer; any other request leaves it.

Limits:

- 30 requests in 10 minutes per client address + provider. The start is counted apart. Only a request with the
  cookie `__Host-oidc_flow` is counted by this limit; one without it is refused as below.

| Status | Meaning |
|---|---|
| 302 | Signed in, connected or refused, see above |
| 404 | The provider is not set up on this server |
| 405 | Another method than `GET` |
| 429 | Limit reached, no body. Header `Retry-After: 600` |
| 500 | Redis or the database cannot be reached |

### GET /api/auth/connections

The providers that are set up on the server, and whether the signed-in user can sign in through each. A provider
that was switched off on the server is listed too while the user still has it connected, so it can be removed.

Response:

```json
{ "connections": [ { "provider": "google", "connected": true }, { "provider": "microsoft", "connected": false } ] }
```

| Field | Type | Constraints |
|---|---|---|
| `connections` | array | One entry per provider whose client id is set on the server or that the user has connected, sorted by name; empty when there is none |
| `connections[].provider` | string | `google` or `microsoft`; another name only for a connection of a provider the server no longer has |
| `connections[].connected` | boolean | Whether an account of this provider signs in to this account |

Limits: the user limit.

| Status | Meaning |
|---|---|
| 200 | The list |
| 401 | No working token |
| 429 | User limit reached. Header `Retry-After: 60` |

### POST /api/auth/connections/{provider}/disconnect

Removes the sign-in through the provider from the account of the signed-in user. No body. Sessions that are
running go on, also one that was started through the provider; `logout_all` ends them.

| Field | Type | Required | Constraints |
|---|---|---|---|
| `provider` (path) | string | Yes | A provider whose client id is set on the server (`google` or `microsoft`), or any name `GET /api/auth/connections` lists as connected |

A user whose account was made through the provider has no password: after disconnecting, a password reset is the
way to sign in. A later sign-in through the provider with an email it vouches for connects it again.

Limits: the user limit.

| Status | Meaning |
|---|---|
| 204 | Disconnected, no body. The same when it was not connected |
| 401 | No working token |
| 403 | Signed in by the cookie without the `X-XSRF-TOKEN` header, see [CSRF](#csrf) |
| 404 | The provider is not set up on this server and the user has not connected it |
| 429 | User limit reached. Header `Retry-After: 60` |

### GET /api/auth/activity

The latest sign-ins and security events of the signed-in user's account, so the owner can notice what they did not do,
a page at a time. Request: no body.

| Parameter | Type | Required | Constraints |
|---|---|---|---|
| `limit` (query) | integer | No | 1 to 50; 20 when not sent |
| `before` (query) | string | No | The `next` of an earlier answer: the page after that one. Not sent: the newest events |

Response:

```json
{ "events": [ { "event": "signed_in", "provider": "google", "client": "203.0.113.10", "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0", "time": "2000-01-01T12:00:00Z" } ], "next": "MjAwMC0wMS0wMVQxMjowMDowMFogMGI5ZjNjMWUtNmQwYS00YzU4LTlhNTEtMmY2ZjBmMWY3YTEw" }
```

| Field | Type | Constraints |
|---|---|---|
| `events` | array | At most `limit`, newest first; empty when there is none. Events older than 90 days are removed |
| `next` | string or `null` | Send it as `before` for the older events; `null` when there are none. Events that come later do not move the pages |
| `events[].event` | string | `signed_in` (`login_finish`, or a sign-in through a provider; not a token refresh), `password_changed`, `logout_all`, `provider_connected`, `provider_joined` (a first sign-in through the provider joined the account of its email), `provider_disconnected` or `copied_token` (a copy of a replaced token was used, and its session was ended) |
| `events[].provider` | string or `null` | `google` or `microsoft` for the three provider events and a sign-in through a provider, another name only for a provider the server no longer has; `null` for the others, a sign-in with password and code too |
| `events[].client` | string | The client address that caused it: an IPv4 or IPv6 address, at most 45 characters |
| `events[].user_agent` | string or `null` | The `User-Agent` header of that request, cut to 255 characters; `null` when it had none or an empty one |
| `events[].time` | string | ISO 8601 in UTC |

A `copied_token` event also sends a mail to the address of the account.

Limits: the user limit.

| Status | Meaning |
|---|---|
| 200 | The list |
| 400 | `limit` is not a whole number from 1 to 50, or `before` is not a `next` of this endpoint |
| 401 | No working token |
| 429 | User limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### GET /api/auth/me

Request: no body and no parameters. The token, in the cookie or in the `Authorization` header.

Response:

```json
{ "public_id": "k7m4-qx9t-2hwp", "name": "Swift Otter 4821", "email": "user@example.com", "role": "user" }
```

| Field | Type | Constraints |
|---|---|---|
| `public_id` | string | The id others see the user by, 14 characters with the dashes, see [User name](#user-name). Never changes. Never missing or `null` |
| `name` | string | The name others see, 1 to 50 characters. Never missing or `null` |
| `email` | string | The email of the account, lowercased, at most 255 characters. Never missing or `null` |
| `role` | string | `owner` for the account whose email is the server's `app.owner-email`, else `user`. Never missing or `null` |

A request signed in by the cookie can also get a new `__Host-token` cookie, see [Token](#token).

Limits:

- Own limit: No limit. The user limit (25 per minute) and the global limit apply.

| Status | Meaning |
|---|---|
| 200 | The user |
| 401 | No working token. Header `WWW-Authenticate: Bearer` |
| 401 | The account was removed while the request was served. This one has no `WWW-Authenticate` header |
| 429 | User or global limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/me/name

Changes the name the user is shown by.

Request:

```json
{ "name": "Ada Lovelace" }
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `name` | string | Yes | See [User name](#user-name). It cannot be removed, only changed: an empty name is refused |

Response: no body.

Limits:

- After a change the next one must wait 2 hours (`app.user-name.change-wait`). The first change after registering
  needs no wait, whether the name was chosen or random.
- A refused name does not start the wait. The same name as now is a change like any other.
- The wait is per user. No earlier name is kept.
- The user limit applies.

| Status | Meaning |
|---|---|
| 204 | Changed, no body |
| 400 | `name` is missing or breaks the rules, or the body is not valid JSON |
| 401 | No working token |
| 403 | Signed in by the cookie without the `X-XSRF-TOKEN` header, see [CSRF](#csrf) |
| 429 | Changed within the wait. Header `Retry-After: 7200`, the whole wait, not the time left; `problem+json` body with `Limit reached.` in `detail` |
| 429 | User limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/refresh_with_bearer

For clients that send the token in the `Authorization` header.

Request: no body. Header `Authorization: Bearer <token>`.

Response:

```json
{ "access_token": "<new token>", "token_type": "Bearer", "expires_in": 86400 }
```

| Field | Type | Constraints |
|---|---|---|
| `access_token` | string | The new token: exactly 128 characters of `A`–`Z`, `a`–`z`, `0`–`9`, `_` and `-` |
| `token_type` | string | Always `Bearer` |
| `expires_in` | number | Seconds the new token works: 86400, or less when the session ends earlier; at least 1 |

The new token belongs to the same session. The session does not get longer. The sent token works 30 seconds more,
or less if it had less left. No cookie holds the new token.

Limits:

- A token can be replaced once. It can be replaced at any time, not only near its end.
- Own limit: No limit. The user limit (25 per minute) and the global limit apply. A refused request replaces nothing.

| Status | Meaning |
|---|---|
| 200 | The new token |
| 400 | `Send the token in the Authorization header.`: the request was signed in by the cookie |
| 401 | No working token. Header `WWW-Authenticate: Bearer` |
| 403 | Signed in by the cookie without the `X-XSRF-TOKEN` header |
| 409 | `Token was already replaced or its session is over.` |
| 429 | User or global limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/logout

Request: no body. The token, in the cookie or in the `Authorization` header. With the cookie, also the
`X-XSRF-TOKEN` header.

Ends the session of the sent token, on this device only. No token of that session works any more, also the ones it
replaced. Other sessions of the user stay.

Response: no body. A request signed in by the cookie gets the `__Host-token` cookie removed. A request signed in by
the header gets no cookie change.

Limits:

- 25 requests in 1 minute per client address + user, shared with `logout_all`.
- Not counted for the user limit. A request over the logout limit ends no session.

| Status | Meaning |
|---|---|
| 204 | Session ended, no body |
| 401 | No working token. Header `WWW-Authenticate: Bearer` |
| 403 | Signed in by the cookie without the `X-XSRF-TOKEN` header; the session stays |
| 429 | Logout limit reached, with `Limit reached.`; or global limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/logout_all

Request: no body. The token, in the cookie or in the `Authorization` header. With the cookie, also the
`X-XSRF-TOKEN` header.

Ends every session of the user, on all devices, at once. No token of the user works any more.

Response: no body. A request signed in by the cookie gets the `__Host-token` cookie removed. Other devices keep
their cookie, but its token does not work.

Limits:

- 25 requests in 1 minute per client address + user, shared with `logout`.
- Not counted for the user limit. A request over the logout limit ends no session.

| Status | Meaning |
|---|---|
| 204 | All sessions ended, no body |
| 401 | No working token. Header `WWW-Authenticate: Bearer` |
| 403 | Signed in by the cookie without the `X-XSRF-TOKEN` header; the sessions stay |
| 429 | Logout limit reached, with `Limit reached.`; or global limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### Admin endpoints

Only the owner may call these: the account whose email is the server's `app.owner-email` (environment variable
`APP_OWNER_EMAIL`), compared lowercased. The role is not stored: it follows the setting at every request. With the
setting empty nobody is the owner. Any other signed-in user gets `403`: rely on its status only.

Limits: the user limit.

### GET /api/auth/admin/services

The services whose users sign in here, oldest first. The secrets are never in it. A service never learns the
email of a user: it knows users by their id (`sub`) and gets their public id, and their name only with `share_name`.

Response:

```json
{ "services": [ {
  "client_id": "kq3V0b7fJ2mH9xQe4sLr1w",
  "name": "SQRLL",
  "redirect_uris": [ "https://sqrll.net/login/callback" ],
  "access_token_lifetime": 300,
  "refresh_token_lifetime": 2592000,
  "activity": "first_sign_in",
  "share_name": false,
  "created_at": "2026-12-30T12:00:00Z"
} ] }
```

| Field | Type | Constraints |
|---|---|---|
| `services` | array | Empty when there is none |
| `services[].client_id` | string | The public id of the service, 22 characters of `A-Z a-z 0-9 - _` |
| `services[].name` | string | 1 to 100 characters, as the users read it |
| `services[].redirect_uris` | array of strings | 1 to 10 addresses, sorted |
| `services[].access_token_lifetime` | integer | Seconds, 300 to 86400 |
| `services[].refresh_token_lifetime` | integer | Seconds, 3600 to 7776000; `0` when the service gets no refresh token |
| `services[].activity` | string | Which sign-ins to the service go into Recent activity: `never`, `first_sign_in` or `every_sign_in` |
| `services[].share_name` | boolean | Whether the service gets the user's name, as well as the public id |
| `services[].created_at` | string | When it was added, ISO 8601 in UTC |

| Status | Meaning |
|---|---|
| 200 | The list |
| 401 | No working token |
| 403 | The user is not the owner |
| 429 | User limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/admin/services

Adds a service. Its secret is in this answer only: the server keeps an Argon2 hash of it, never the secret.

Request:

```json
{
  "name": "SQRLL",
  "redirect_uris": [ "https://sqrll.net/login/callback", "http://localhost:8080/login/callback" ],
  "access_token_lifetime": 300,
  "refresh_token_lifetime": 2592000,
  "activity": "first_sign_in",
  "share_name": true
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `name` | string | Yes | 1 to 100 characters, not only spaces; spaces at the ends are removed |
| `redirect_uris` | array of strings | Yes | 1 to 10 addresses, each at most 512 characters. Each is `https://` with a host of letters, digits, dots and dashes, or `http://` with the host `localhost`, `127.0.0.1` or `[::1]`; no `#` part and no user name. An address sent twice is kept once |
| `access_token_lifetime` | integer | No | Seconds, 300 to 86400. Default 300 |
| `refresh_token_lifetime` | integer | No | Seconds, `0` (no refresh token) or 3600 to 7776000. Default 2592000 (30 days) |
| `activity` | string | No | `never`, `first_sign_in` or `every_sign_in`. Default `first_sign_in` |
| `share_name` | boolean | No | `true`: the service gets the user's name. Default `false` |

Response:

```json
{ "service": { "client_id": "kq3V0b7fJ2mH9xQe4sLr1w", "name": "SQRLL", "...": "as in GET /api/auth/admin/services" },
  "client_secret": "Zx8b2Q0n4R6t1V3y5W7u9A-cE_gI1kM3oQ5sU7wY9a0" }
```

| Field | Type | Constraints |
|---|---|---|
| `service` | object | The new service, with the fields of `GET /api/auth/admin/services` |
| `client_secret` | string | 43 characters of `A-Z a-z 0-9 - _` |

| Status | Meaning |
|---|---|
| 201 | Added |
| 400 | A field is missing or breaks its constraints, or the body is not valid JSON |
| 400 | `detail` `name must not be only spaces.`: the name has only spaces of other kinds than the ASCII one |
| 400 | `detail` `Not an address: <address>`: a return address cannot be read as an address |
| 400 | `detail` `The host of a return address may have only letters, digits, dots and dashes: <address>`, e.g. a host with `_` or `*` |
| 400 | `detail` `A return address must be https (http only for localhost), without # or a user name: <address>` |
| 400 | `detail` `access_token_lifetime must be 300 to 86400 seconds.` |
| 400 | `detail` `refresh_token_lifetime must be 0 or 3600 to 7776000 seconds.` |
| 401 | No working token |
| 403 | The user is not the owner; or signed in by the cookie without the `X-XSRF-TOKEN` header, see [CSRF](#csrf) |
| 429 | User limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### POST /api/auth/admin/services/{client_id}/delete

Removes the service. No body.

| Field | Type | Required | Constraints |
|---|---|---|---|
| `client_id` (path) | string | Yes | The `client_id` of the service |

| Status | Meaning |
|---|---|
| 204 | Removed, no body |
| 401 | No working token |
| 403 | The user is not the owner; or signed in by the cookie without the `X-XSRF-TOKEN` header, see [CSRF](#csrf) |
| 404 | No service has this `client_id` |
| 429 | User limit reached. Header `Retry-After: 60` |
| 500 | Redis or the database cannot be reached |

### GET /api/actuator/health

Request: no body and no parameters.

Limits:

- Own limit: No limit. The global limit applies. A request with a working token also counts for the user limit.

| Status | Meaning |
|---|---|
| 200 | `{"status":"UP"}` |
| 429 | Global limit reached. Header `Retry-After: 60` |
| 500 | Redis cannot be reached: the request could not be counted |
| 503 | `{"status":"DOWN"}`: a required service (e.g. the database) is not reachable. The mail server is not checked |
