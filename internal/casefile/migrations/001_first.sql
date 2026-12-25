-- The tables in docs/11-database.md. Times are milliseconds since 1970, UTC.

CREATE TABLE counters (
  prefix TEXT PRIMARY KEY CHECK (prefix IN ('T', 'E', 'F', 'R')),
  last   INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO counters (prefix) VALUES ('T'), ('E'), ('F'), ('R');

-- Scope

CREATE TABLE scope_revisions (
  id               INTEGER PRIMARY KEY,
  number           INTEGER NOT NULL UNIQUE,
  created_at       INTEGER NOT NULL,
  created_by       TEXT NOT NULL,
  permission       TEXT NOT NULL CHECK (permission IN ('own_lab', 'training', 'client', 'none')),
  client_reference TEXT NOT NULL DEFAULT '',
  expires_at       INTEGER,
  hours_days       INTEGER CHECK (hours_days BETWEEN 1 AND 127),
  hours_start      INTEGER CHECK (hours_start BETWEEN 0 AND 86399),
  hours_end        INTEGER CHECK (hours_end BETWEEN 0 AND 86400),
  hours_zone       TEXT,
  CHECK ((hours_days IS NULL) = (hours_start IS NULL) AND (hours_days IS NULL) = (hours_end IS NULL)
     AND (hours_days IS NULL) = (hours_zone IS NULL))
) STRICT;

CREATE TABLE targets (
  id            INTEGER PRIMARY KEY,
  number        INTEGER NOT NULL UNIQUE,
  type          TEXT NOT NULL CHECK (type IN ('ip', 'cidr', 'domain', 'wildcard', 'app')),
  value         TEXT NOT NULL,
  first_address TEXT,
  last_address  TEXT,
  UNIQUE (type, value)
) STRICT;

CREATE TABLE scope_entries (
  id        INTEGER PRIMARY KEY,
  revision  INTEGER NOT NULL REFERENCES scope_revisions,
  target    INTEGER NOT NULL REFERENCES targets,
  rule      TEXT NOT NULL CHECK (rule IN ('include', 'exclude')),
  covers    TEXT CHECK (covers IN ('website', 'server')),
  web_ports TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(web_ports)),
  confirmed TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(confirmed)),
  UNIQUE (revision, target, rule)
) STRICT;
CREATE INDEX scope_entries_target ON scope_entries (target);

CREATE TABLE name_lookups (
  name      TEXT PRIMARY KEY,
  addresses TEXT NOT NULL CHECK (json_valid(addresses)),
  alias     TEXT NOT NULL DEFAULT '',
  seen_at   INTEGER NOT NULL
) STRICT;

-- Work

CREATE TABLE jobs (
  id               INTEGER PRIMARY KEY,
  goal             TEXT NOT NULL,
  mode             TEXT NOT NULL CHECK (mode IN ('learn', 'direct', 'assist', 'autonomous')),
  scope_revision   INTEGER NOT NULL REFERENCES scope_revisions,
  brief            TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(brief)),
  limits           TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(limits)),
  plan_approved_by TEXT,
  plan_approved_at INTEGER,
  used             TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(used)),
  state            TEXT NOT NULL CHECK (state IN ('draft', 'running', 'paused', 'done', 'stopped', 'interrupted')),
  started_at       INTEGER,
  ended_at         INTEGER
) STRICT;
CREATE INDEX jobs_scope_revision ON jobs (scope_revision);

CREATE TABLE plan_steps (
  id         INTEGER PRIMARY KEY,
  job        INTEGER NOT NULL REFERENCES jobs,
  position   INTEGER NOT NULL,
  what       TEXT NOT NULL,
  why        TEXT NOT NULL DEFAULT '',
  depends_on TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(depends_on)),
  state      TEXT NOT NULL CHECK (state IN ('waiting', 'running', 'needs_you', 'done', 'skipped', 'failed', 'interrupted')),
  result     TEXT NOT NULL DEFAULT '',
  reason     TEXT NOT NULL DEFAULT '',
  CHECK (state NOT IN ('skipped', 'failed') OR reason <> '')
) STRICT;
CREATE INDEX plan_steps_job ON plan_steps (job);

CREATE TABLE plan_changes (
  id     INTEGER PRIMARY KEY,
  job    INTEGER NOT NULL REFERENCES jobs,
  step   INTEGER REFERENCES plan_steps ON DELETE SET NULL,
  change TEXT NOT NULL,
  reason TEXT NOT NULL,
  at     INTEGER NOT NULL
) STRICT;
CREATE INDEX plan_changes_job ON plan_changes (job);
CREATE INDEX plan_changes_step ON plan_changes (step);

CREATE TABLE assets (
  id         INTEGER PRIMARY KEY,
  kind       TEXT NOT NULL CHECK (kind IN ('host', 'domain', 'app')),
  value      TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  UNIQUE (kind, value)
) STRICT;
CREATE INDEX assets_value ON assets (value);

CREATE TABLE actions (
  id             INTEGER PRIMARY KEY,
  job            INTEGER REFERENCES jobs,
  plan_step      INTEGER REFERENCES plan_steps ON DELETE SET NULL,
  actor          TEXT NOT NULL CHECK (actor IN ('operator', 'agent')),
  kind           TEXT NOT NULL,
  command        TEXT NOT NULL,
  tools_host     TEXT NOT NULL,
  asset          INTEGER REFERENCES assets,
  risk           TEXT NOT NULL CHECK (risk IN ('passive', 'active', 'intrusive')),
  state          TEXT NOT NULL CHECK (state IN ('proposed', 'waiting_approval', 'queued', 'held', 'running',
                   'done', 'failed', 'refused', 'declined', 'skipped', 'interrupted', 'cancelled')),
  scope_revision INTEGER REFERENCES scope_revisions,
  time_limit     INTEGER,
  tool_path      TEXT NOT NULL DEFAULT '',
  tool_version   TEXT NOT NULL DEFAULT '',
  tool_hash      TEXT NOT NULL DEFAULT '',
  started_at     INTEGER,
  ended_at       INTEGER,
  reason         TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX actions_job ON actions (job);
CREATE INDEX actions_plan_step ON actions (plan_step);
CREATE INDEX actions_asset ON actions (asset);
CREATE INDEX actions_scope_revision ON actions (scope_revision);
CREATE INDEX actions_state ON actions (state);

CREATE TABLE action_targets (
  id      INTEGER PRIMARY KEY,
  action  INTEGER NOT NULL REFERENCES actions,
  target  TEXT NOT NULL,
  verdict TEXT NOT NULL
) STRICT;
CREATE INDEX action_targets_action ON action_targets (action);

CREATE TABLE approvals (
  id          INTEGER PRIMARY KEY,
  action      INTEGER NOT NULL REFERENCES actions,
  command     TEXT NOT NULL,
  tools_host  TEXT NOT NULL,
  answer      TEXT NOT NULL CHECK (answer IN ('approved', 'declined')),
  answered_by TEXT NOT NULL,
  answered_at INTEGER NOT NULL
) STRICT;
CREATE INDEX approvals_action ON approvals (action);

CREATE TABLE blocked_connections (
  id      INTEGER PRIMARY KEY,
  action  INTEGER REFERENCES actions,
  address TEXT NOT NULL,
  port    INTEGER,
  at      INTEGER NOT NULL
) STRICT;
CREATE INDEX blocked_connections_action ON blocked_connections (action);

CREATE TABLE ai_usage (
  id         INTEGER PRIMARY KEY,
  job        INTEGER REFERENCES jobs,
  provider   TEXT NOT NULL,
  model      TEXT NOT NULL,
  tokens_in  INTEGER NOT NULL,
  tokens_out INTEGER NOT NULL,
  cost       REAL,
  at         INTEGER NOT NULL
) STRICT;
CREATE INDEX ai_usage_job ON ai_usage (job);

-- Evidence

CREATE TABLE evidence (
  id         INTEGER PRIMARY KEY,
  number     INTEGER NOT NULL UNIQUE,
  action     INTEGER REFERENCES actions,
  kind       TEXT NOT NULL CHECK (kind IN ('output', 'import', 'note', 'screenshot')),
  file       TEXT NOT NULL UNIQUE,
  sha256     TEXT NOT NULL CHECK (length(sha256) = 64),
  size       INTEGER NOT NULL CHECK (size >= 0),
  incomplete INTEGER NOT NULL DEFAULT 0 CHECK (incomplete IN (0, 1)),
  sensitive  INTEGER NOT NULL DEFAULT 0 CHECK (sensitive IN (0, 1)),
  created_at INTEGER NOT NULL,
  deleted_at INTEGER,
  deleted_by TEXT,
  reason     TEXT,
  CHECK ((deleted_at IS NULL) = (deleted_by IS NULL) AND (deleted_at IS NULL) = (reason IS NULL))
) STRICT;
CREATE INDEX evidence_action ON evidence (action);
CREATE INDEX evidence_sha256 ON evidence (sha256);

-- What was seen

CREATE TABLE associations (
  id         INTEGER PRIMARY KEY,
  domain     INTEGER NOT NULL REFERENCES assets,
  address    INTEGER NOT NULL REFERENCES assets,
  evidence   INTEGER NOT NULL REFERENCES evidence,
  state      TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'allowed', 'excluded')),
  decided_by TEXT,
  decided_at INTEGER,
  UNIQUE (domain, address)
) STRICT;
CREATE INDEX associations_address ON associations (address);
CREATE INDEX associations_evidence ON associations (evidence);

CREATE TABLE services (
  id       INTEGER PRIMARY KEY,
  asset    INTEGER NOT NULL REFERENCES assets,
  port     INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
  protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'sctp')),
  UNIQUE (asset, port, protocol)
) STRICT;

CREATE TABLE service_observations (
  id       INTEGER PRIMARY KEY,
  service  INTEGER NOT NULL REFERENCES services ON DELETE CASCADE,
  state    TEXT NOT NULL CHECK (state IN ('open', 'closed', 'filtered', 'open_filtered', 'not_tested')),
  product  TEXT NOT NULL DEFAULT '',
  version  TEXT NOT NULL DEFAULT '',
  seen_at  INTEGER NOT NULL,
  evidence INTEGER NOT NULL REFERENCES evidence,
  basis    TEXT NOT NULL CHECK (basis IN ('observed', 'inferred'))
) STRICT;
CREATE INDEX service_observations_service ON service_observations (service, seen_at);
CREATE INDEX service_observations_evidence ON service_observations (evidence);

CREATE TABLE web_pages (
  id       INTEGER PRIMARY KEY,
  asset    INTEGER NOT NULL REFERENCES assets,
  url      TEXT NOT NULL,
  status   INTEGER,
  size     INTEGER,
  title    TEXT NOT NULL DEFAULT '',
  redirect TEXT NOT NULL DEFAULT '',
  evidence INTEGER NOT NULL REFERENCES evidence
) STRICT;
CREATE INDEX web_pages_asset ON web_pages (asset);
CREATE INDEX web_pages_evidence ON web_pages (evidence);

CREATE TABLE leads (
  id       INTEGER PRIMARY KEY,
  evidence INTEGER NOT NULL REFERENCES evidence,
  asset    INTEGER REFERENCES assets,
  service  INTEGER REFERENCES services ON DELETE SET NULL,
  title    TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high')),
  state    TEXT NOT NULL DEFAULT 'new' CHECK (state IN ('new', 'used', 'dismissed'))
) STRICT;
CREATE INDEX leads_evidence ON leads (evidence);
CREATE INDEX leads_asset ON leads (asset);
CREATE INDEX leads_service ON leads (service);

-- Findings and reports

CREATE TABLE findings (
  id             INTEGER PRIMARY KEY,
  number         INTEGER NOT NULL UNIQUE,
  written_by     TEXT NOT NULL CHECK (written_by IN ('operator', 'agent')),
  title          TEXT NOT NULL,
  summary        TEXT NOT NULL DEFAULT '',
  severity       TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high')),
  state          TEXT NOT NULL DEFAULT 'needs_review' CHECK (state IN ('needs_review', 'confirmed', 'fixed')),
  discarded      INTEGER NOT NULL DEFAULT 0 CHECK (discarded IN (0, 1)),
  uncertain      TEXT NOT NULL DEFAULT '',
  fix            TEXT NOT NULL DEFAULT '',
  asset          INTEGER REFERENCES assets,
  service        INTEGER REFERENCES services ON DELETE SET NULL,
  scope_revision INTEGER REFERENCES scope_revisions
) STRICT;
CREATE INDEX findings_state ON findings (state);
CREATE INDEX findings_asset ON findings (asset);
CREATE INDEX findings_service ON findings (service);
CREATE INDEX findings_scope_revision ON findings (scope_revision);

CREATE TABLE finding_evidence (
  finding  INTEGER NOT NULL REFERENCES findings,
  evidence INTEGER NOT NULL REFERENCES evidence,
  lines    TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (finding, evidence)
) STRICT;
CREATE INDEX finding_evidence_evidence ON finding_evidence (evidence);

CREATE TABLE finding_revisions (
  id      INTEGER PRIMARY KEY,
  finding INTEGER NOT NULL REFERENCES findings,
  change  TEXT NOT NULL,
  who     TEXT NOT NULL,
  at      INTEGER NOT NULL
) STRICT;
CREATE INDEX finding_revisions_finding ON finding_revisions (finding);

CREATE TABLE reports (
  id     INTEGER PRIMARY KEY,
  number INTEGER NOT NULL UNIQUE,
  title  TEXT NOT NULL
) STRICT;

CREATE TABLE report_revisions (
  id       INTEGER PRIMARY KEY,
  report   INTEGER NOT NULL REFERENCES reports,
  text     TEXT NOT NULL,
  saved_at INTEGER NOT NULL
) STRICT;
CREATE INDEX report_revisions_report ON report_revisions (report);

CREATE TABLE report_findings (
  report_revision  INTEGER NOT NULL REFERENCES report_revisions,
  finding          INTEGER NOT NULL REFERENCES findings,
  finding_revision INTEGER REFERENCES finding_revisions,
  PRIMARY KEY (report_revision, finding)
) STRICT;
CREATE INDEX report_findings_finding ON report_findings (finding);
CREATE INDEX report_findings_finding_revision ON report_findings (finding_revision);

CREATE TABLE checklist (
  id       INTEGER PRIMARY KEY,
  asset    INTEGER NOT NULL REFERENCES assets,
  item     TEXT NOT NULL,
  state    TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'done', 'skipped')),
  reason   TEXT NOT NULL DEFAULT '',
  evidence INTEGER REFERENCES evidence,
  UNIQUE (asset, item)
) STRICT;
CREATE INDEX checklist_evidence ON checklist (evidence);

-- Agent and graph

CREATE TABLE chats (
  id    INTEGER PRIMARY KEY,
  asset INTEGER REFERENCES assets
) STRICT;
CREATE INDEX chats_asset ON chats (asset);

CREATE TABLE chat_turns (
  id   INTEGER PRIMARY KEY,
  chat INTEGER NOT NULL REFERENCES chats,
  role TEXT NOT NULL CHECK (role IN ('operator', 'agent', 'summary')),
  text TEXT NOT NULL,
  at   INTEGER NOT NULL
) STRICT;
CREATE INDEX chat_turns_chat ON chat_turns (chat);

CREATE TABLE tool_calls (
  id     INTEGER PRIMARY KEY,
  turn   INTEGER NOT NULL REFERENCES chat_turns,
  tool   TEXT NOT NULL,
  input  TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT '',
  action INTEGER REFERENCES actions
) STRICT;
CREATE INDEX tool_calls_turn ON tool_calls (turn);
CREATE INDEX tool_calls_action ON tool_calls (action);

CREATE TABLE tool_call_evidence (
  tool_call INTEGER NOT NULL REFERENCES tool_calls,
  evidence  INTEGER NOT NULL REFERENCES evidence,
  PRIMARY KEY (tool_call, evidence)
) STRICT;
CREATE INDEX tool_call_evidence_evidence ON tool_call_evidence (evidence);

CREATE TABLE graph_nodes (
  id     INTEGER PRIMARY KEY,
  type   TEXT NOT NULL CHECK (type IN ('host', 'service', 'domain', 'user', 'group', 'credential', 'finding', 'evidence')),
  label  TEXT NOT NULL,
  record TEXT NOT NULL,
  UNIQUE (type, record)
) STRICT;

CREATE TABLE graph_links (
  id         INTEGER PRIMARY KEY,
  from_node  INTEGER NOT NULL REFERENCES graph_nodes ON DELETE CASCADE,
  to_node    INTEGER NOT NULL REFERENCES graph_nodes ON DELETE CASCADE,
  label      TEXT NOT NULL,
  confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
  evidence   INTEGER REFERENCES evidence
) STRICT;
CREATE INDEX graph_links_from ON graph_links (from_node);
CREATE INDEX graph_links_to ON graph_links (to_node);
CREATE INDEX graph_links_evidence ON graph_links (evidence);

-- Log. Each hash covers the entry and the hash before it.

CREATE TABLE log (
  id        INTEGER PRIMARY KEY,
  at        INTEGER NOT NULL,
  actor     TEXT NOT NULL,
  event     TEXT NOT NULL,
  details   TEXT NOT NULL CHECK (json_valid(details)),
  prev_hash TEXT NOT NULL,
  hash      TEXT NOT NULL UNIQUE
) STRICT;
CREATE INDEX log_at ON log (at);

-- These stop mistakes. Someone with the file can remove them, which is why the
-- log is chained as well.
CREATE TRIGGER log_no_update BEFORE UPDATE ON log BEGIN SELECT RAISE(ABORT, 'the log can only be added to'); END;
CREATE TRIGGER log_no_delete BEFORE DELETE ON log BEGIN SELECT RAISE(ABORT, 'the log can only be added to'); END;
CREATE TRIGGER scope_revisions_no_update BEFORE UPDATE ON scope_revisions BEGIN SELECT RAISE(ABORT, 'scope revisions never change'); END;
CREATE TRIGGER scope_revisions_no_delete BEFORE DELETE ON scope_revisions BEGIN SELECT RAISE(ABORT, 'scope revisions never change'); END;
CREATE TRIGGER scope_entries_no_update BEFORE UPDATE ON scope_entries BEGIN SELECT RAISE(ABORT, 'scope revisions never change'); END;
CREATE TRIGGER scope_entries_no_delete BEFORE DELETE ON scope_entries BEGIN SELECT RAISE(ABORT, 'scope revisions never change'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'the record of evidence is always kept'); END;
CREATE TRIGGER evidence_no_change BEFORE UPDATE OF number, action, kind, file, sha256, size, created_at ON evidence
  BEGIN SELECT RAISE(ABORT, 'evidence never changes'); END;

-- Search

CREATE VIRTUAL TABLE search USING fts5 (kind UNINDEXED, record UNINDEXED, text);
INSERT INTO search (search, rank) VALUES ('secure-delete', 1);
