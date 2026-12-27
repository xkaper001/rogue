-- What a person pinned in the graph. The graph itself is made from the case each
-- time, so graph_nodes and graph_links stay empty.
CREATE TABLE graph_pins (
  type  TEXT NOT NULL,
  label TEXT NOT NULL,
  PRIMARY KEY (type, label)
) STRICT;
