-- Where to find each credential. Never the credential itself.

CREATE TABLE credentials (
  id        INTEGER PRIMARY KEY,
  name      TEXT NOT NULL UNIQUE,
  source    TEXT NOT NULL CHECK (source IN ('keychain', 'environment')),
  reference TEXT NOT NULL, -- the variable, or the name in the keychain
  added_by  TEXT NOT NULL,
  added_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE settings (
  name  TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;
