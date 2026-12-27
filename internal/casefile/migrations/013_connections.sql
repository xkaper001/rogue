-- What the content is, as its sender said, if it is not text. Only a result of
-- an MCP server has this. The agent never gets such evidence.

ALTER TABLE evidence ADD COLUMN type TEXT NOT NULL DEFAULT '';
CREATE TRIGGER evidence_type_no_change BEFORE UPDATE OF type ON evidence
  BEGIN SELECT RAISE(ABORT, 'evidence never changes'); END;
