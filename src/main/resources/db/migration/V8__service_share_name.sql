-- Whether the service gets the user's name with the public id; off unless the owner ticks it
ALTER TABLE services ADD COLUMN share_name BOOLEAN NOT NULL DEFAULT FALSE;
