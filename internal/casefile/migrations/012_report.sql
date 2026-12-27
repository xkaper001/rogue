-- The report: who wrote a version, and what is not saved as one yet.

ALTER TABLE report_revisions ADD COLUMN who TEXT NOT NULL DEFAULT 'operator' CHECK (who IN ('operator', 'agent'));

-- What a person is writing. It survives a crash, and there is only one.
CREATE TABLE report_draft (
  id       INTEGER PRIMARY KEY CHECK (id = 1),
  text     TEXT NOT NULL CHECK (json_valid(text)),
  saved_at INTEGER NOT NULL
) STRICT;
