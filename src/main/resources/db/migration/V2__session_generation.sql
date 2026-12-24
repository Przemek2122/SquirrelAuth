-- Raised by "log out everywhere": a session made under an older number no longer signs the user in
ALTER TABLE users ADD COLUMN session_generation INTEGER NOT NULL DEFAULT 0;

-- Disabling an account ends its sessions for good: enabling it again does not bring them back.
-- In the database, so it holds however the account is disabled
CREATE FUNCTION end_sessions_of_disabled_user() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.session_generation := OLD.session_generation + 1;
    RETURN NEW;
END
$$;

CREATE TRIGGER users_disabling_ends_sessions
    BEFORE UPDATE OF enabled ON users
    FOR EACH ROW
    WHEN (OLD.enabled AND NOT NEW.enabled)
    EXECUTE FUNCTION end_sessions_of_disabled_user();
