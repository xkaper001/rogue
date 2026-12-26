-- The names that stand in for real ones in what the AI sees.
CREATE TABLE aliases (
  id     INTEGER PRIMARY KEY,
  kind   TEXT NOT NULL CHECK (kind IN ('HOST', 'DOMAIN')),
  number INTEGER NOT NULL,
  value  TEXT NOT NULL UNIQUE,
  UNIQUE (kind, number)
) STRICT;
