-- Checked by every save of an account: a save of an account that was changed since it was read fails
ALTER TABLE users ADD COLUMN version INTEGER NOT NULL DEFAULT 0;

-- A change that does not raise the number itself (plain SQL, as disabling an account) gets it raised here
CREATE FUNCTION raise_version_of_user() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.version := OLD.version + 1;
    RETURN NEW;
END
$$;

CREATE TRIGGER users_change_raises_version
    BEFORE UPDATE ON users
    FOR EACH ROW
    WHEN (NEW.version = OLD.version)
    EXECUTE FUNCTION raise_version_of_user();
