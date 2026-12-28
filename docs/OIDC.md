# Google and Microsoft sign-in

[README](../README.md) · [Status](STATUS.md) · [Deploy](DEPLOY.md) · [Configuration](CONFIGURATION.md) ·
**Google and Microsoft sign-in** · [Operations](OPERATIONS.md) · [Development](DEVELOPMENT.md)

A provider is on when its client id is set. It then needs its client secret too.

`<API>` below is the address of the API as browsers reach it:

| Run | `<API>` |
|---|---|
| Server | `APP_MAIL_FRONTEND_URL` + `/api`, e.g. `https://example.com/api`; another one: `APP_OIDC_API_URL` in `auth.env` |
| From sources | `http://localhost:3000/api` |

## At the provider

| | Google | Microsoft |
|---|---|---|
| Create | [OAuth client](https://console.cloud.google.com/auth/clients/create), type "Web application" | [App registration](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade), "New registration" |
| Open an existing one | [OAuth clients](https://console.cloud.google.com/auth/clients), then its name | [App registrations](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade), tab "All applications", then its name; or straight to it: `https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Overview/appId/<client id>` |
| Redirect URI | "Authorized redirect URIs": `<API>/auth/oidc/google/callback` | Platform "Web": `<API>/auth/oidc/microsoft/callback` |
| Client id | The "Client ID" | "Overview" of the app registration: the "Application (client) ID" |
| Client secret | The "Client secret" | "Certificates & secrets", tab "Client secrets", "New client secret": the "Value" column, not the "Secret ID"; shown only once |

<!-- image: Google console, "Create OAuth client ID" form with the type "Web application" and the redirect URI field marked -->
<!-- image: Microsoft Entra, "Token configuration" with the optional ID token claims email and xms_edov added -->

Microsoft only:

- **Token claims:** in "Token configuration", add the optional ID token claims `email` and `xms_edov`. Without
  `xms_edov` no new user can sign in.
- **Who may sign in:** personal Microsoft accounts when nothing is set. For the accounts of your organisation, set
  `APP_OIDC_MICROSOFT_TENANT` to its tenant id and `APP_OIDC_PROVIDERS_MICROSOFT_OWN_EMAIL_DOMAINS` to its email
  domains, both in `auth.env`.
- **Account types:** for personal accounts the registration's "Supported account types" must include personal
  Microsoft accounts. Otherwise Microsoft answers `unauthorized_client: The client does not exist or is not enabled
  for consumers`; the same answer comes for a wrong client id.

## On the server

| | Google | Microsoft |
|---|---|---|
| Client id, in `auth.env` | `APP_OIDC_PROVIDERS_GOOGLE_CLIENT_ID` | `APP_OIDC_PROVIDERS_MICROSOFT_CLIENT_ID` |
| Client secret, as the only content of | `secrets/google_client_secret` | `secrets/microsoft_client_secret` |

How to make the secret files and their rights: [Secrets](CONFIGURATION.md#client-secrets-on-a-server). On a run from
sources: [there](CONFIGURATION.md#client-secrets-on-a-run-from-sources).
