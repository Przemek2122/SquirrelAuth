-- Other services whose users sign in here (OAuth 2.1 / OpenID Connect clients), added on the Admin page
CREATE TABLE services (
    id                     UUID PRIMARY KEY,
    -- Random, public: the service sends it with every request
    client_id              VARCHAR(64)  NOT NULL UNIQUE,
    -- Only an Argon2 hash; the secret itself is shown once, when the service is added
    secret_hash            VARCHAR(255) NOT NULL,
    name                   VARCHAR(100) NOT NULL,
    access_token_seconds   INTEGER      NOT NULL,
    -- 0: the service gets no refresh token
    refresh_token_seconds  INTEGER      NOT NULL,
    -- Which sign-ins to the service go into Recent activity: NEVER, FIRST_SIGN_IN or EVERY_SIGN_IN
    activity               VARCHAR(16)  NOT NULL,
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- The exact addresses the browser may be sent back to with a code
CREATE TABLE service_redirect_uris (
    service_id UUID          NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    uri        VARCHAR(512)  NOT NULL,
    PRIMARY KEY (service_id, uri)
);
