-- What a person ticked or skipped.

-- Nothing has written to this table yet. A target can be something nobody has
-- seen, so it is not always an asset. An item that nobody decided has no row.
DROP TABLE checklist;
CREATE TABLE checklist (
  id     INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  item   TEXT NOT NULL,
  state  TEXT NOT NULL CHECK (state IN ('done', 'skipped')),
  reason TEXT NOT NULL CHECK (reason <> ''),
  who    TEXT NOT NULL,
  at     INTEGER NOT NULL,
  UNIQUE (target, item)
) STRICT;
