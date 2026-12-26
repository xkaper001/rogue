package casefile

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Chat is one conversation with the agent.
type Chat struct {
	ID     int64
	Target string // empty for the whole engagement
	AI     string // the service and model that read it last
	From   int64  // the first turn that this AI may read
}

// Who wrote a turn.
const (
	ByOperator = "operator"
	ByAgent    = "agent"
	ASummary   = "summary"
)

// Turn is one message in a chat.
type Turn struct {
	ID     int64
	Role   string
	Text   string
	At     time.Time
	Job    int64 // 0 outside a job
	Covers int64 // for a summary: the last turn it stands for
	Calls  []ToolCall
}

// States of a tool call. An open one was cut off if nothing runs any more.
const (
	CallOpen   = "open"
	CallDone   = "done"
	CallFailed = "failed"
)

// ToolCall is something the agent did.
type ToolCall struct {
	ID       int64
	Name     string // that the model gave it
	Tool     string
	Input    string
	Result   string // exactly what the model was told
	State    string
	Action   int64   // 0 if it started none
	Evidence []int64 // whose text is in Result
}

// OpenChat returns the chat about a target, and starts it if there is none.
func (c *Case) OpenChat(ctx context.Context, target string) (ch Chat, err error) {
	target = strings.ToLower(strings.TrimSpace(target))
	err = c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("INSERT INTO chats (target, asset) VALUES (?1, (SELECT min(id) FROM assets WHERE value = ?1)) ON CONFLICT (target) DO NOTHING", target); err != nil {
			return err
		}
		return tx.tx.QueryRowContext(ctx, "SELECT id, target, ai, shared_from FROM chats WHERE target = ?", target).Scan(&ch.ID, &ch.Target, &ch.AI, &ch.From)
	})
	return ch, err
}

// Chats lists the chats in which something was said.
func (c *Case) Chats(ctx context.Context) ([]Chat, error) {
	return query(ctx, c, "SELECT id, target, ai, shared_from FROM chats WHERE EXISTS (SELECT 1 FROM chat_turns WHERE chat = chats.id) ORDER BY target <> '', id", nil,
		func(scan func(...any) error, ch *Chat) error { return scan(&ch.ID, &ch.Target, &ch.AI, &ch.From) })
}

// ShareChat says which AI reads a chat, and from which turn on.
func (c *Case) ShareChat(ctx context.Context, who string, chat int64, ai string, from int64) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("UPDATE chats SET ai = ?, shared_from = ? WHERE id = ?", ai, from, chat); err != nil {
			return err
		}
		return tx.Log(who, "chat_shared", map[string]any{"chat": chat, "ai": ai, "from": from})
	})
}

// AddTurn saves a message with its tool calls, before any of them runs. It fills
// in the IDs.
func (c *Case) AddTurn(ctx context.Context, chat int64, t *Turn) error {
	return c.Tx(ctx, func(tx *Tx) (err error) {
		var job any
		if t.Job != 0 {
			job = t.Job
		}
		t.At = tx.now
		if t.ID, err = tx.insert("INSERT INTO chat_turns (chat, role, text, at, covers, job) VALUES (?, ?, ?, ?, ?, ?)", chat, t.Role, t.Text, tx.now.UnixMilli(), t.Covers, job); err != nil {
			return err
		}
		for i := range t.Calls {
			x := &t.Calls[i]
			x.State = CallOpen
			if x.ID, err = tx.insert("INSERT INTO tool_calls (turn, name, tool, input) VALUES (?, ?, ?, ?)", t.ID, x.Name, x.Tool, x.Input); err != nil {
				return err
			}
		}
		return nil
	})
}

// EndCall saves what came of a tool call.
func (c *Case) EndCall(ctx context.Context, x ToolCall) error {
	return c.Tx(ctx, func(tx *Tx) error {
		var action any
		if x.Action != 0 {
			action = x.Action
		}
		if _, err := tx.exec("UPDATE tool_calls SET result = ?, state = ?, action = ? WHERE id = ?", x.Result, x.State, action, x.ID); err != nil {
			return err
		}
		for _, n := range x.Evidence {
			if _, err := tx.exec("INSERT OR IGNORE INTO tool_call_evidence (tool_call, evidence) SELECT ?, id FROM evidence WHERE number = ?", x.ID, n); err != nil {
				return err
			}
		}
		// The evidence may have been deleted in the meantime.
		_, err := tx.exec(`UPDATE tool_calls SET result = '[deleted]' WHERE id = ?1 AND EXISTS (SELECT 1 FROM tool_call_evidence t JOIN evidence e ON e.id = t.evidence
			WHERE t.tool_call = ?1 AND e.deleted_at IS NOT NULL)`, x.ID)
		return err
	})
}

// Turns lists the messages of a chat, oldest first.
func (c *Case) Turns(ctx context.Context, chat int64) ([]Turn, error) {
	turns, err := query(ctx, c, "SELECT id, role, text, at, covers, coalesce(job, 0) FROM chat_turns WHERE chat = ? ORDER BY id", []any{chat}, func(scan func(...any) error, t *Turn) error {
		var at int64
		err := scan(&t.ID, &t.Role, &t.Text, &at, &t.Covers, &t.Job)
		t.At = when(at)
		return err
	})
	if err != nil {
		return nil, err
	}
	at := map[int64]int{}
	for i, t := range turns {
		at[t.ID] = i
	}
	type row struct {
		ToolCall
		turn int64
	}
	calls, err := query(ctx, c, `SELECT x.id, x.turn, x.name, x.tool, x.input, x.result, x.state, coalesce(x.action, 0),
		(SELECT json_group_array(e.number) FROM tool_call_evidence q JOIN evidence e ON e.id = q.evidence WHERE q.tool_call = x.id)
		FROM tool_calls x JOIN chat_turns t ON t.id = x.turn WHERE t.chat = ? ORDER BY x.id`, []any{chat}, func(scan func(...any) error, r *row) error {
		var numbers string
		err := scan(&r.ID, &r.turn, &r.Name, &r.Tool, &r.Input, &r.Result, &r.State, &r.Action, &numbers)
		return errors.Join(err, json.Unmarshal([]byte(numbers), &r.Evidence))
	})
	for _, r := range calls {
		t := &turns[at[r.turn]]
		t.Calls = append(t.Calls, r.ToolCall)
	}
	return turns, err
}

// DeleteChat removes everything that was said in a chat. What the agent ran and
// found stays in the case.
func (c *Case) DeleteChat(ctx context.Context, who string, chat int64) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		for _, q := range []string{
			"DELETE FROM tool_call_evidence WHERE tool_call IN (SELECT x.id FROM tool_calls x JOIN chat_turns t ON t.id = x.turn WHERE t.chat = ?)",
			"DELETE FROM tool_calls WHERE turn IN (SELECT id FROM chat_turns WHERE chat = ?)",
			"DELETE FROM chat_turns WHERE chat = ?",
			"DELETE FROM chat_shared WHERE chat = ?",
			"UPDATE chats SET ai = '', shared_from = 0 WHERE id = ?",
		} {
			if _, err := tx.exec(q, chat); err != nil {
				return err
			}
		}
		return tx.Log(who, "chat_deleted", map[string]any{"chat": chat})
	})
}

// Shared reports whether the operator lets the agent read something in this chat
// without asking again.
func (c *Case) Shared(ctx context.Context, chat int64, what string) (yes bool, err error) {
	err = c.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM chat_shared WHERE chat = ? AND what = ?)", chat, what).Scan(&yes)
	return yes, err
}

// AnswerShare writes down whether the operator shared something. With always,
// the agent may read it in this chat from now on.
func (c *Case) AnswerShare(ctx context.Context, who string, chat int64, what string, bytes int, yes, always bool) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if yes && always {
			if _, err := tx.exec("INSERT OR IGNORE INTO chat_shared (chat, what) VALUES (?, ?)", chat, what); err != nil {
				return err
			}
		}
		return tx.Log(who, "ai_sharing", map[string]any{"chat": chat, "what": what, "bytes": bytes, "shared": yes, "always": always})
	})
}

// Usage is what the AI used.
type Usage struct {
	Dollars float64
	Tokens  int64
}

// AddUsage counts one call to an AI service.
func (c *Case) AddUsage(ctx context.Context, chat, job int64, service, model string, in, out int64, dollars float64) error {
	var j any
	if job != 0 {
		j = job
	}
	return c.Tx(ctx, func(tx *Tx) error {
		_, err := tx.exec("INSERT INTO ai_usage (chat, job, provider, model, tokens_in, tokens_out, cost, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", chat, j, service, model, in, out, dollars, tx.now.UnixMilli())
		return err
	})
}

// ChatUsage adds up what a chat used.
func (c *Case) ChatUsage(ctx context.Context, chat int64) (u Usage, err error) {
	err = c.db.QueryRowContext(ctx, "SELECT coalesce(sum(cost), 0.0), coalesce(sum(tokens_in + tokens_out), 0) FROM ai_usage WHERE chat = ?", chat).Scan(&u.Dollars, &u.Tokens)
	return u, err
}
