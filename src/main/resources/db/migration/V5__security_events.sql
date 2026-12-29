-- Sign-ins and what happened to an account, for its owner to see (Recent activity). Removed after 90 days (app.security-events.retention)
CREATE TABLE security_events (
    id         UUID PRIMARY KEY,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    event      VARCHAR(32) NOT NULL,
    -- Of the provider events, and of a sign-in through a provider
    provider   VARCHAR(32),
    -- The address of the client that caused it; 45 characters hold any IPv6 address
    client     VARCHAR(45) NOT NULL,
    -- The User-Agent header of that client (browser and system), cut to 255 characters; none when it sent none
    user_agent VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX security_events_user_time ON security_events (user_id, created_at DESC);
CREATE INDEX security_events_time ON security_events (created_at);
