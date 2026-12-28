package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/scope"
)

// GoalSetting is where a workspace keeps what the operator wants to find out.
const GoalSetting = "goal"

// Choice is one answer to a question with fixed answers.
type Choice struct{ Value, Label, Help string }

// Permissions are the answers to "Who said you can test this?".
var Permissions = []Choice{
	{string(scope.OwnLab), "It's my own lab", ""},
	{string(scope.Training), "It's a training platform", "They say what you may test"},
	{string(scope.Client), "A client asked me to", "You'll add their reference next"},
	{string(scope.NoPermission), "I don't have permission yet", "You can prepare, but nothing will run"},
}

// Draft holds the answers for a new workspace. Saving one starts nothing and
// contacts nobody. It has no place for a password.
type Draft struct {
	ID         string    `json:"id"`
	Saved      time.Time `json:"saved"`
	Step       string    `json:"step"` // the question to come back to
	Name       string    `json:"name"`
	Goal       string    `json:"goal"`
	Permission string    `json:"permission"`
	Reference  string    `json:"reference"`
	LastDay    string    `json:"last_day"`
	Hours      string    `json:"hours"`
	Targets    []Rule    `json:"targets"`
	Excludes   []Rule    `json:"excludes"`
	VPN        *VPNDraft `json:"vpn,omitempty"` // its Step is not used here
}

// Rule is one line of a draft's scope.
type Rule struct {
	Value     string   `json:"value"`
	Whole     bool     `json:"whole_server,omitempty"`
	Confirmed []string `json:"confirmed,omitempty"`
}

// NewDraft starts an empty draft.
func NewDraft() *Draft { return &Draft{ID: rand.Text()} }

var draftID = regexp.MustCompile(`^[A-Z0-9]{26}$`)

func draftFile(id string) (string, error) {
	if !draftID.MatchString(id) {
		return "", errors.New("this is not a draft")
	}
	return filepath.Join("drafts", id+".json"), nil
}

// SaveDraft keeps the answers so far.
func (a *App) SaveDraft(d Draft) error {
	name, err := draftFile(d.ID)
	if err != nil {
		return err
	}
	a.files.Lock()
	defer a.files.Unlock()
	d.Saved = time.Now()
	return writeFile(name, d)
}

// LoadDraft returns a saved draft.
func (a *App) LoadDraft(id string) (*Draft, error) {
	name, err := draftFile(id)
	if err != nil {
		return nil, err
	}
	var d Draft
	if err := readFile(name, &d); err != nil {
		return nil, err
	}
	if d.ID != id {
		return nil, errors.New("this draft is no longer there")
	}
	return &d, nil
}

// DropDraft deletes a draft.
func (a *App) DropDraft(id string) error {
	name, err := draftFile(id)
	if err != nil {
		return err
	}
	dir, err := home()
	if err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, name))
}

func listDrafts() ([]Draft, error) {
	dir, err := home()
	if err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(dir, "drafts", "*.json"))
	var out []Draft
	for _, f := range files {
		var d Draft
		// One broken draft must not hide the others.
		if readFile(filepath.Join("drafts", filepath.Base(f)), &d) == nil && d.ID+".json" == filepath.Base(f) {
			out = append(out, d)
		}
	}
	return out, err
}

// CheckName says why a workspace cannot have this name.
func CheckName(name string) error {
	dir, err := Folder(name)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, ".rogue")); err == nil {
		return errors.New("there is already a workspace with this name")
	}
	return nil
}

// CheckLastDay says what is wrong with a last day.
func CheckLastDay(s string) error { _, err := lastDay(s); return err }

// CheckHours says what is wrong with testing hours.
func CheckHours(s string) error { _, err := hours(s); return err }

func lastDay(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	day, err := time.ParseInLocation(time.DateOnly, s, time.Local)
	if err != nil {
		return time.Time{}, errors.New("write the last day like 2027-01-15")
	}
	return day.AddDate(0, 0, 1), nil
}

func hours(s string) (*scope.Hours, error) {
	if s == "" {
		return nil, nil
	}
	from, to, ok := strings.Cut(strings.ReplaceAll(s, " ", ""), "-")
	start, err1 := time.Parse("15:04", from)
	end, err2 := time.Parse("15:04", to)
	if !ok || err1 != nil || err2 != nil {
		return nil, errors.New("write the hours like 22:00-06:00")
	}
	clock := func(t time.Time) time.Duration {
		return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
	}
	h := &scope.Hours{Start: clock(start), End: clock(end), Location: Zone()}
	for day := time.Sunday; day <= time.Saturday; day++ {
		h.Days |= scope.Weekdays(day)
	}
	return h, h.Check()
}

// Zone names this computer's time zone, so that the agreed hours do not move
// when the computer travels.
func Zone() *time.Location {
	name := os.Getenv("TZ")
	if name == "" {
		link, _ := os.Readlink("/etc/localtime")
		_, name, _ = strings.Cut(link, "zoneinfo/")
	}
	if l, err := time.LoadLocation(name); err == nil && name != "" {
		return l
	}
	return time.Local
}

// ParseRule reads something that may be tested, or must never be touched.
func ParseRule(text string, exclude bool) (scope.Entry, error) {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "!") {
		return scope.Entry{}, errors.New("leave out the !, and say what must never be touched separately")
	}
	e, err := scope.ParseEntry(text)
	e.Rule = scope.Include
	if exclude {
		e.Rule = scope.Exclude
	}
	return e, err
}

// Revision turns the answers into a scope.
func (d *Draft) Revision() (casefile.Revision, error) {
	r := casefile.Revision{Reference: d.Reference}
	i := slices.IndexFunc(Permissions, func(c Choice) bool { return c.Value == d.Permission })
	if i < 0 {
		return r, errors.New("the permission must be own_lab, training, client or none")
	}
	r.Terms.Permission = scope.Permission(d.Permission)
	if r.Terms.Permission != scope.Client {
		r.Reference = ""
	}
	var err1, err2 error
	r.Terms.Expires, err1 = lastDay(d.LastDay)
	r.Terms.Hours, err2 = hours(d.Hours)
	if err := errors.Join(err1, err2); err != nil {
		return r, err
	}
	for i, rule := range slices.Concat(d.Targets, d.Excludes) {
		e, err := ParseRule(rule.Value, i >= len(d.Targets))
		if err != nil {
			return r, fmt.Errorf("%s: %w", rule.Value, err)
		}
		if rule.Whole && e.Rule == scope.Include && e.Type == scope.TypeDomain {
			e.Covers = scope.WholeServer
		}
		for _, s := range rule.Confirmed {
			addr, err := scope.ParseAddr(s)
			if err != nil {
				return r, fmt.Errorf("%s: %w", rule.Value, err)
			}
			e.Confirmed = append(e.Confirmed, addr)
		}
		r.Entries = append(r.Entries, e)
	}
	return r, nil
}

// Create makes the workspace and returns its folder. The draft goes only once
// everything is saved.
func (a *App) Create(ctx context.Context, d Draft) (dir string, err error) {
	return a.createWith(ctx, d, nil)
}

func (a *App) createWith(ctx context.Context, d Draft, more func(dir string) error) (dir string, err error) {
	mode, host := a.StartMode(), a.defaultHost()
	if guarded, _ := a.Options.Gateway(); mode == Autonomous && host == "" && !guarded {
		mode = Assist // nothing works alone here
	}
	return a.create(ctx, d, mode, host, more)
}

// create is Create in a mode of its own, with its tools on this host. more, if
// there is any, adds to the finished workspace before the draft goes.
func (a *App) create(ctx context.Context, d Draft, mode, host string, more func(dir string) error) (dir string, err error) {
	rev, err := d.Revision()
	if err != nil {
		return "", err
	}
	if dir, err = Folder(d.Name); err != nil {
		return "", err
	}
	c, err := casefile.Create(ctx, dir, filepath.Base(dir))
	if errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("there is already a workspace at %s", dir)
	} else if err != nil {
		return "", err
	}
	who := string(action.Operator)
	_, err = c.SaveScope(ctx, who, rev)
	if err == nil && d.Goal != "" {
		err = c.SetSetting(ctx, who, GoalSetting, d.Goal)
	}
	if err == nil && mode != Direct {
		err = c.SetSetting(ctx, who, modeSetting, mode)
	}
	if err == nil && host != "" {
		err = c.SetSetting(ctx, who, engine.HostSetting, host)
	}
	if err = errors.Join(err, c.Close()); err != nil {
		return dir, fmt.Errorf("the workspace at %s is not complete: %w", dir, err)
	}
	if more != nil {
		err = more(dir)
	}
	if gone := a.DropDraft(d.ID); !errors.Is(gone, os.ErrNotExist) {
		err = errors.Join(err, gone)
	}
	return dir, errors.Join(err, a.remember(dir, func(r *recent) { r.Used = time.Now() }))
}

// WhenText describes the agreed testing times.
func WhenText(t scope.Terms) string {
	when := "any time"
	if h := t.Hours; h != nil {
		clock := func(d time.Duration) string { return fmt.Sprintf("%02d:%02d", int(d.Hours()), int(d.Minutes())%60) }
		when = fmt.Sprintf("%s to %s, %s", clock(h.Start), clock(h.End), h.Location)
		if h.Days != 127 {
			when += ", on some days only"
		}
	}
	if !t.Expires.IsZero() {
		when = "until " + t.Expires.Add(-time.Second).Local().Format("2 Jan 2006") + ", " + when
	}
	return when
}

// Covers says how much an entry of the scope takes in.
func Covers(e scope.Entry) string {
	r, isRange := e.Range()
	switch {
	case e.Rule == scope.Exclude:
		return "always wins"
	case isRange:
		if n := scope.Size(r); n != 1 {
			return commas(n) + " addresses"
		}
		return "1 address"
	case e.Covers == scope.WholeServer:
		return "whole server"
	}
	return "website only"
}

func commas(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// PrepareLaunch says, before sudo asks, why it is needed.
func PrepareLaunch(say func(string), withoutPassword bool) {
	if withoutPassword {
		say("Note: sudo needs no password here, so any program you start can take over this computer.")
		return
	}
	say("Each tool runs as its own user, so that it cannot read your files. Starting it that way needs sudo.")
}

// SingleName reports whether an entry is one name, which may be only a website
// or a whole server.
func SingleName(e scope.Entry) bool { return e.Rule == scope.Include && e.Type == scope.TypeDomain }

// SingleAddress reports whether an entry is one address, whose machine may have
// others.
func SingleAddress(e scope.Entry) bool { return e.Type == scope.TypeIP }
