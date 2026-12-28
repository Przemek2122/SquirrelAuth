-- A user as another identity provider (Google, Microsoft) knows them.
-- An account is found by provider and subject, never by the email of the provider, which can change.
CREATE TABLE user_identities (
    id         UUID PRIMARY KEY,
    user_id    UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider   VARCHAR(32)  NOT NULL,
    subject    VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT user_identities_provider_subject_key UNIQUE (provider, subject),
    -- One account of each provider per user: the account page shows a provider as connected or not
    CONSTRAINT user_identities_user_provider_key UNIQUE (user_id, provider)
);
