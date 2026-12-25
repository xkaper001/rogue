-- One row covers a run of ports, because a scan can be stopped on all of them.
ALTER TABLE blocked_connections ADD COLUMN last_port INTEGER;
ALTER TABLE blocked_connections ADD COLUMN protocol TEXT NOT NULL DEFAULT '';
