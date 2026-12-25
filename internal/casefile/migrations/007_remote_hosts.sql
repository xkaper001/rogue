-- What a built-in action was asked for. A tool on a remote host can end after
-- Rogue was closed, and its output is then read with these.
ALTER TABLE actions ADD COLUMN fields TEXT NOT NULL DEFAULT '{}';
