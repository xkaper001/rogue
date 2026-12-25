-- What the operator said no to, and what they allowed without asking again.

CREATE TABLE declines (
  id         INTEGER PRIMARY KEY,
  target     TEXT NOT NULL,
  kind       TEXT NOT NULL,
  via        TEXT NOT NULL DEFAULT '',
  said_by    TEXT NOT NULL,
  said_at    INTEGER NOT NULL,
  cleared_at INTEGER -- the operator asked for it after all
) STRICT;
CREATE INDEX declines_cleared_at ON declines (cleared_at);

CREATE TABLE always_allowed (
  id             INTEGER PRIMARY KEY,
  kind           TEXT NOT NULL,
  target         TEXT NOT NULL,
  fields         TEXT NOT NULL CHECK (json_valid(fields)),
  limits         TEXT NOT NULL CHECK (json_valid(limits)),
  scope_revision INTEGER NOT NULL REFERENCES scope_revisions,
  allowed_by     TEXT NOT NULL,
  allowed_at     INTEGER NOT NULL,
  ends_at        INTEGER NOT NULL CHECK (ends_at > allowed_at AND ends_at <= allowed_at + 86400000)
) STRICT;
CREATE INDEX always_allowed_scope_revision ON always_allowed (scope_revision);
