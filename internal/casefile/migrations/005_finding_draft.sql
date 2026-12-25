-- The answers for a finding that is not finished. There is at most one, and it
-- is not a finding yet.
CREATE TABLE finding_draft (
  id      INTEGER PRIMARY KEY CHECK (id = 1),
  answers TEXT NOT NULL CHECK (json_valid(answers))
) STRICT;
