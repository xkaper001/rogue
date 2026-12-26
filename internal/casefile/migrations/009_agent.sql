-- The agent's chats and jobs.

-- A chat is about one target, or about the whole engagement when it is empty.
-- The target can be something nobody has seen yet, so it is not always an asset.
ALTER TABLE chats ADD COLUMN target TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX chats_target ON chats (target);
-- The AI service and model that read this chat last, and the first turn it may read.
ALTER TABLE chats ADD COLUMN ai TEXT NOT NULL DEFAULT '';
ALTER TABLE chats ADD COLUMN shared_from INTEGER NOT NULL DEFAULT 0;

-- What the operator lets the agent read in a chat without asking again.
CREATE TABLE chat_shared (
  chat INTEGER NOT NULL REFERENCES chats ON DELETE CASCADE,
  what TEXT NOT NULL,
  PRIMARY KEY (chat, what)
) STRICT;

-- For a summary: the last turn it stands for.
ALTER TABLE chat_turns ADD COLUMN covers INTEGER NOT NULL DEFAULT 0;
ALTER TABLE chat_turns ADD COLUMN job INTEGER REFERENCES jobs;
CREATE INDEX chat_turns_job ON chat_turns (job);

-- The name the model gave the call, and whether it has ended or failed.
ALTER TABLE tool_calls ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'done', 'failed'));

ALTER TABLE jobs ADD COLUMN chat INTEGER REFERENCES chats;
ALTER TABLE jobs ADD COLUMN reason TEXT NOT NULL DEFAULT '';
CREATE INDEX jobs_chat ON jobs (chat);

ALTER TABLE ai_usage ADD COLUMN chat INTEGER REFERENCES chats;
CREATE INDEX ai_usage_chat ON ai_usage (chat);
