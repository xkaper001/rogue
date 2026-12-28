package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/scope"
)

// OwnCommand is the kind of an action the operator writes.
const OwnCommand = string(action.Command)

// Action is something that can be run on the selection.
type Action struct {
	Kind, Title, Help string
	Risk              string
	Unavailable       string // why it cannot run here
	Fields            map[string]string
}

var actionHelp = map[action.Kind]string{
	action.FindHosts: "Finds which addresses answer", action.DNSLookup: "Finds the addresses behind a name",
	action.ServiceScan: "Finds common open ports and what runs on them", action.FullPortScan: "Checks all 65,535 TCP ports. This takes long",
	action.UDPScan: "Checks the most common UDP ports", action.WebFingerprint: "Finds what a website is built with",
	action.PageCheck: "Fetches one page, without following redirects", action.ContentDiscovery: "Finds pages and folders that aren't linked",
	action.KnownIssues: "Tests for known weaknesses",
}

// Actions lists what fits a target and, if port is not 0, a port of it.
func (w *Workspace) Actions(ctx context.Context, target Target, port Port) ([]Action, error) {
	missing, err := w.e.Missing(ctx)
	if err != nil {
		return nil, err
	}
	var kinds []action.Kind
	web := []action.Kind{action.WebFingerprint, action.PageCheck, action.ContentDiscovery, action.KnownIssues}
	switch {
	case target.State == Excluded:
		return nil, errors.New("this is excluded, so nothing may touch it")
	case port.Number != 0 && port.Protocol == "tcp" && port.Web() != "":
		kinds = append(web, action.ServiceScan)
	case port.Number != 0:
		kinds = []action.Kind{action.ServiceScan}
	case target.Kind == RangeTarget:
		kinds = []action.Kind{action.FindHosts, action.ServiceScan}
	case target.Kind == NameTarget && target.Whole:
		kinds = append([]action.Kind{action.DNSLookup, action.ServiceScan, action.FullPortScan}, web...)
	case target.Kind == NameTarget:
		kinds = append([]action.Kind{action.DNSLookup}, web...)
	default:
		kinds = []action.Kind{action.ServiceScan, action.FullPortScan, action.UDPScan, action.PageCheck}
	}
	var out []Action
	for _, k := range kinds {
		value := target.Name
		if slices.Contains(web, k) {
			if value = target.URL; value == "" || port.Number != 0 {
				value = address(target.Name, port)
			}
		}
		out = append(out, Action{
			Kind: string(k), Title: k.Title(), Help: actionHelp[k], Risk: string(action.Active), Unavailable: missing[k],
			Fields: map[string]string{action.Fields(k)[0].Name: value},
		})
	}
	return append(out, Action{Kind: OwnCommand, Title: "Write my own command", Help: "Rogue checks what it reaches before it runs"}), nil
}

// address is the web address of a port.
func address(host string, p Port) string {
	scheme := p.Web()
	switch {
	case p.Number == 0, scheme == "http" && p.Number == 80, scheme == "https" && p.Number == 443:
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	default:
		host = net.JoinHostPort(host, strconv.Itoa(p.Number))
	}
	if scheme == "" {
		scheme = "http"
	}
	return scheme + "://" + host + "/"
}

// Reach is something an action would contact.
type Reach struct {
	Name, Verdict, Reason string
	InScope               bool
}

// What has to happen before an action runs.
const (
	RunNow   = string(action.Run)
	AskFirst = string(action.Ask)
	TypeHost = string(action.TypeHost)
	Refused  = string(action.Refuse)
)

// Check is everything the operator sees before an action runs.
type Check struct {
	Command   string
	Call      *Call  // if this uses a server instead of a command
	Answer    string // one of the values above
	Reason    string
	Confirm   string // a question that needs its own yes
	Reasons   []string
	Warnings  []string
	Reaches   []Reach
	NotTested []string // in the range, but the gateway blocks them
	Names     []string // what to type for TypeHost
	Estimate  time.Duration
	Limit     time.Duration
	Passwords int // written out in the command
	// Instead is the same action without what is excluded, if this was refused.
	Instead map[string]string
	Safer   string // its command

	ask       engine.Ask
	passwords []string
	instead   int64 // the agent's step that this replaces
}

func checkOf(ask engine.Ask, p engine.Proposal) Check {
	c := Check{
		Command: p.Command, Call: p.Call, Answer: string(p.Answer), Reason: p.Reason, Confirm: p.Confirm, Reasons: slices.Compact(slices.Clone(p.Reasons)),
		Warnings: slices.Compact(slices.Clone(p.Warnings)), Names: p.Names, Estimate: p.Estimate, Limit: p.TimeLimit,
		Passwords: len(p.Passwords), ask: ask, passwords: p.Passwords,
	}
	for _, a := range p.NotTested {
		c.NotTested = append(c.NotTested, a.String())
	}
	for _, t := range p.Targets {
		c.Reaches = append(c.Reaches, Reach{short(t.Target.String()), t.Verdict.String(), t.Reason, t.Verdict == scope.InScope})
	}
	return c
}

// same reports whether the operator has already seen everything in o.
func (c Check) same(o Check) bool {
	return c.Command == o.Command && c.Answer == o.Answer && c.Reason == o.Reason && c.Confirm == o.Confirm &&
		slices.Equal(c.Reasons, o.Reasons) && slices.Equal(c.Reaches, o.Reaches) && slices.Equal(c.Names, o.Names)
}

func (w *Workspace) askFor(kind string, fields map[string]string, command string) (engine.Ask, error) {
	ask := engine.Ask{Actor: action.Operator, Mode: action.Direct, Kind: action.Kind(kind), Fields: fields}
	if w.mode.Load() == action.Learn {
		ask.Mode = action.Learn
	}
	if kind != OwnCommand {
		return ask, readsWords(&ask)
	}
	if strings.TrimSpace(command) == "" {
		return ask, errors.New("type a command first")
	}
	var err error
	ask.Command, ask.Fields = command, nil
	ask.Folder, err = os.Getwd()
	return ask, err
}

// wordsField names the word list of an action. Rogue reads the file here, checks
// each word and sends it to the tools host, so it is on this computer.
const wordsField = "words"

func readsWords(ask *engine.Ask) (err error) {
	name := ask.Fields[wordsField]
	own := slices.ContainsFunc(action.Fields(ask.Kind), func(f action.Field) bool { return f.Name == wordsField && f.Default == name })
	if name == "" || own {
		return nil
	}
	ask.Fields = maps.Clone(ask.Fields)
	if ask.Fields[wordsField], err = path(name); err != nil {
		return err
	}
	ask.Folder, err = os.Getwd()
	return err
}

// Check says what an action would do. It starts nothing.
func (w *Workspace) Check(ctx context.Context, kind string, fields map[string]string, command string) (Check, error) {
	ask, err := w.askFor(kind, fields, command)
	if err != nil {
		return Check{}, err
	}
	p, err := w.e.Preview(ctx, ask)
	c := checkOf(ask, p)
	if err == nil && p.Instead != nil {
		other, err := w.e.Preview(ctx, *p.Instead)
		if err != nil {
			return c, err
		}
		c.Instead, c.Safer = p.Instead.Fields, other.Command
	}
	return c, err
}

// Changed means that what an action would do is no longer what was shown.
type Changed struct{ Now Check }

func (*Changed) Error() string { return "something changed since this was shown. Look at it again" }

// Start runs what was shown. Typed is the host name for TypeHost, and agreed
// says that every question was answered with yes.
func (w *Workspace) Start(ctx context.Context, shown Check, typed string, agreed bool) error {
	if shown.Answer == Refused {
		return errors.New(shown.Reason)
	}
	if shown.Answer != RunNow && (shown.Answer != TypeHost || shown.Confirm != "") && !agreed {
		return errors.New("this needs a yes first")
	}
	if shown.Answer == TypeHost && !slices.Equal(shown.Names, strings.Fields(typed)) {
		return engine.ErrWrongHost
	}
	ask := shown.ask
	ask.Agree = func(p engine.Proposal) error {
		if now := checkOf(shown.ask, p); !shown.same(now) {
			return &Changed{now}
		}
		return nil
	}
	propose := w.e.Propose
	if shown.instead != 0 {
		propose = func(ctx context.Context, ask engine.Ask) (engine.Proposal, error) {
			return w.e.Replace(ctx, shown.instead, ask)
		}
	}
	p, err := propose(ctx, ask)
	if err != nil || p.Answer == action.Run {
		return err
	}
	return w.e.Approve(ctx, p.ID, typed, agreed)
}

// GatewayAllowed reports whether tools may run: the gateway holds them to the
// scope, or the operator agreed to run them without it in this workspace.
func (w *Workspace) GatewayAllowed(ctx context.Context) (bool, error) {
	if on, _ := w.e.Gateway(); on {
		return true, nil
	}
	return w.e.Unprotected(ctx)
}

// Gateway reports whether the gateway holds tools to the scope right now, and
// if not, why. It can stop while Rogue is open.
func (w *Workspace) Gateway() (on bool, why string) { return w.e.Gateway() }

// AlwaysBlocked reports whether the gateway keeps every tool away from an
// excluded target. It knows only addresses, so names and pages are left to the
// check before each run.
func (w *Workspace) AlwaysBlocked(target string) bool {
	on, _ := w.Gateway()
	_, address := scope.Bounds(target)
	return on && address
}

// AllowWithoutGateway saves that agreement.
func (w *Workspace) AllowWithoutGateway(ctx context.Context) error { return w.e.AllowUnprotected(ctx) }

// Ready reports whether tools can start without asking for a password.
func (w *Workspace) Ready() bool { return w.e.Ready() }

// Prepare starts the part that runs tools. ssh and sudo may ask for a password in
// the way that the context says. Without one, it works only if they need none.
func (w *Workspace) Prepare(ctx context.Context) error {
	if mayAsk(ctx) == nil {
		ctx = askpass.With(ctx, func(context.Context, askpass.Question) (askpass.Secret, error) { return nil, errNobodyAsks })
	}
	return w.e.Prepare(ctx)
}

// KeepPassword moves the first password in a command to the keychain, and
// returns the command with a placeholder in its place.
func (w *Workspace) KeepPassword(ctx context.Context, c Check, name string) (command string, err error) {
	for _, p := range c.passwords {
		if !strings.Contains(c.Command, p) {
			continue
		}
		if err := w.e.AddKeychainCredential(ctx, name, p); err != nil {
			return "", err
		}
		return strings.ReplaceAll(c.Command, p, redact.Placeholder(name)), nil
	}
	return c.Command, nil
}

// Imported says what a file holds.
type Imported struct {
	Format   string
	Evidence string // empty if it is not imported yet
	Before   bool   // the same file is already here
	Scanned  time.Time
	Hosts    int
	Open     int
	New      int      // open ports that were not known
	Review   []string // hosts outside the scope
	Excluded []string // kept in the original only
	Pages    int
	Leads    int
}

// LookAt reads a file without importing it.
func (w *Workspace) LookAt(ctx context.Context, file string) (Imported, error) {
	dir, err := path(file)
	if err != nil {
		return Imported{}, err
	}
	got, err := w.e.LookAt(ctx, dir)
	if errors.Is(err, os.ErrNotExist) {
		return Imported{}, errors.New("there is no file there")
	} else if err != nil {
		return Imported{}, err
	}
	return w.describe(ctx, got)
}

// Import adds a file to the case.
func (w *Workspace) Import(ctx context.Context, file string) (Imported, error) {
	dir, err := path(file)
	if err != nil {
		return Imported{}, err
	}
	got, err := w.e.Import(ctx, dir)
	if err != nil {
		return Imported{}, err
	}
	return Imported{Format: string(got.Format), Evidence: got.Evidence, Before: got.Before}, nil
}

// path understands what terminals paste when a file is dropped on them.
func path(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	} else {
		s = strings.ReplaceAll(s, `\ `, " ")
	}
	if s == "" {
		return "", errors.New("type the name of a file")
	}
	if rest, ok := strings.CutPrefix(s, "~/"); ok {
		dir, err := os.UserHomeDir()
		return dir + "/" + rest, err
	}
	return s, nil
}

func (w *Workspace) describe(ctx context.Context, got engine.Imported) (Imported, error) {
	out := Imported{Format: string(got.Format), Evidence: got.Evidence, Before: got.Before, Scanned: got.Facts.SeenAt, Excluded: got.Excluded,
		Pages: len(got.Facts.Pages), Leads: len(got.Facts.Leads)}
	known, err := w.e.Case().Ports(ctx)
	if err != nil {
		return out, err
	}
	sc, err := w.scopeNow(ctx)
	if err != nil {
		return out, err
	}
	open := map[string]bool{}
	for _, p := range known {
		if p.State == casefile.PortOpen {
			open[p.Host+" "+strconv.Itoa(p.Port)+p.Protocol] = true
		}
	}
	hosts := map[string]bool{}
	for _, a := range got.Facts.Assets {
		if a.Kind == casefile.HostAsset {
			hosts[a.Value] = true
		}
	}
	for _, s := range got.Facts.Services {
		hosts[s.Host] = true
		if s.State == casefile.PortOpen {
			out.Open++
			if !open[s.Host+" "+strconv.Itoa(s.Port)+s.Protocol] {
				out.New++
			}
		}
	}
	for h := range hosts {
		if stateOf(sc, h) != InScope {
			out.Review = append(out.Review, h)
		}
	}
	slices.Sort(out.Review)
	out.Hosts = len(hosts)
	return out, nil
}

// Where writes a port with its host, such as 10.0.0.5:80.
func Where(p Port) string { return where(p.Host, p.Number, p.Protocol) }

// Option is a field of an action that has a default.
type Option struct {
	Name, Label, Default string
	Most                 int
	Choices              []string
	Path                 PathKind // it takes a file on this computer
}

// Options lists what can be changed about an action, besides its target.
func Options(kind string) (out []Option) {
	fields := action.Fields(action.Kind(kind))
	for i, f := range fields {
		if i > 0 {
			o := Option{Name: f.Name, Label: f.Label, Default: f.Default, Most: f.Most, Choices: f.Choices}
			if f.Name == wordsField {
				o.Path = PathToFile
			}
			out = append(out, o)
		}
	}
	return out
}

// ExplainSudo says why the terminal is about to ask for a password.
func (a *App) ExplainSudo(out io.Writer) {
	free := a.PasswordFree != nil && a.PasswordFree()
	PrepareLaunch(func(s string) { fmt.Fprintln(out, "\n"+s) }, free)
}
