package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

const goalSetting = "goal"

// draft holds the answers for a new workspace.
type draft struct {
	name, goal, permission, reference, lastDay, hours string
	targets, excludes                                 []string
	withoutGateway                                    bool

	revision casefile.Revision
}

var permissions = []struct {
	value scope.Permission
	label string
}{
	{scope.OwnLab, "It's my own lab"},
	{scope.Training, "It's a training platform"},
	{scope.Client, "A client asked me to"},
	{scope.NoPermission, "I don't have permission yet (nothing will run)"},
}

func (a *app) newCommand() *cobra.Command {
	var d draft
	cmd := &cobra.Command{
		Use: "new [name]", Short: "Make a workspace", Args: cobra.MaximumNArgs(1),
		Long: "Make a workspace. Rogue asks one question at a time.\n\nWith --permission it asks nothing and takes every answer from the flags.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				d.name = args[0]
			}
			return a.create(cmd.Context(), d)
		},
	}
	f := cmd.Flags()
	f.StringVar(&d.permission, "permission", "", "who allowed this: own_lab, training, client or none")
	f.StringVar(&d.goal, "goal", "", "what you want to find out")
	f.StringVar(&d.reference, "reference", "", "the client's contract or ticket number")
	f.StringVar(&d.lastDay, "last-day", "", "the last day of testing, such as 2027-01-15")
	f.StringVar(&d.hours, "hours", "", "when testing is allowed each day, such as 22:00-06:00")
	f.StringArrayVar(&d.targets, "target", nil, "an address, range, name or web address you may test")
	f.StringArrayVar(&d.excludes, "never", nil, "an address, range, name or page that must never be touched")
	f.BoolVar(&d.withoutGateway, "without-gateway", false, "allow tools to run although the gateway is not built yet")
	return cmd
}

func (a *app) create(ctx context.Context, d draft) error {
	var err error
	if d.permission == "" {
		err = a.questions(ctx, &d)
	} else {
		err = a.fromFlags(&d)
	}
	if err != nil {
		return err
	}
	dir, err := folder(d.name)
	if err != nil {
		return err
	}
	c, err := casefile.Create(ctx, dir, filepath.Base(dir))
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("there is already a workspace at %s", dir)
	} else if err != nil {
		return err
	}
	who := string(action.Operator)
	_, err = c.SaveScope(ctx, who, d.revision)
	if err == nil && d.goal != "" {
		err = c.SetSetting(ctx, who, goalSetting, d.goal)
	}
	if err = errors.Join(err, c.Close()); err != nil {
		return fmt.Errorf("the workspace at %s is not complete: %w", dir, err)
	}
	if d.withoutGateway {
		e, err := a.open(ctx, dir, nil)
		if err != nil {
			return err
		}
		if err := errors.Join(e.AllowUnprotected(ctx), e.Close()); err != nil {
			return err
		}
	}
	if a.json {
		return a.print(map[string]string{"name": filepath.Base(dir), "folder": dir})
	}
	fmt.Fprintf(a.out, "Created %s\n", dir)
	a.say("Next: rogue run %s service_scan <target>", filepath.Base(dir))
	return nil
}

func (a *app) fromFlags(d *draft) error {
	if d.name == "" {
		return errors.New("the workspace needs a name")
	}
	if err := d.setPermission(d.permission); err != nil {
		return err
	}
	if err := errors.Join(d.setLastDay(d.lastDay), d.setHours(d.hours)); err != nil {
		return err
	}
	d.revision.Reference = d.reference
	for _, s := range d.targets {
		e, err := parseTarget(s, scope.Include)
		if err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
		if e.Host() != "" {
			a.say("Only the website may be tested at %s, and Rogue asks before it uses an address of that name.", e.Value)
		}
		d.revision.Entries = append(d.revision.Entries, e)
	}
	for _, s := range d.excludes {
		e, err := parseTarget(s, scope.Exclude)
		if err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
		d.revision.Entries = append(d.revision.Entries, e)
	}
	return nil
}

func parseTarget(text string, rule scope.Rule) (scope.Entry, error) {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "!") {
		return scope.Entry{}, errors.New("leave out the !, and say what must never be touched separately")
	}
	e, err := scope.ParseEntry(text)
	e.Rule = rule
	return e, err
}

func (d *draft) setPermission(s string) error {
	for _, p := range permissions {
		if string(p.value) == s {
			d.revision.Terms.Permission = p.value
			return nil
		}
	}
	return errors.New("the permission must be own_lab, training, client or none")
}

func (d *draft) setLastDay(s string) error {
	d.revision.Terms.Expires = time.Time{}
	if s == "" {
		return nil
	}
	day, err := time.ParseInLocation(time.DateOnly, s, time.Local)
	if err != nil {
		return errors.New("write the last day like 2027-01-15")
	}
	d.revision.Terms.Expires = day.AddDate(0, 0, 1)
	return nil
}

func (d *draft) setHours(s string) error {
	d.revision.Terms.Hours = nil
	if s == "" {
		return nil
	}
	bad := errors.New("write the hours like 22:00-06:00")
	from, to, ok := strings.Cut(strings.ReplaceAll(s, " ", ""), "-")
	start, err1 := time.Parse("15:04", from)
	end, err2 := time.Parse("15:04", to)
	if !ok || err1 != nil || err2 != nil {
		return bad
	}
	clock := func(t time.Time) time.Duration {
		return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
	}
	h := &scope.Hours{Start: clock(start), End: clock(end), Location: zone()}
	for day := time.Sunday; day <= time.Saturday; day++ {
		h.Days |= scope.Weekdays(day)
	}
	if err := h.Check(); err != nil {
		return err
	}
	d.revision.Terms.Hours = h
	return nil
}

// zone names this computer's time zone, so that the agreed hours do not move
// when the computer travels.
func zone() *time.Location {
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

// questions asks for everything, one thing at a time.
func (a *app) questions(ctx context.Context, d *draft) error {
	// until asks again while the answer is not usable.
	until := func(question string, use func(string) error) error {
		for {
			s, err := a.ask(ctx, question)
			if err != nil {
				return err
			}
			if err := use(s); err != nil {
				a.say("%s", escape(err.Error()))
				continue
			}
			return nil
		}
	}
	unused := func(s string) error {
		dir, err := folder(s)
		if err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(dir, ".rogue")); err == nil {
			return errors.New("there is already a workspace with this name")
		}
		d.name = s
		return nil
	}
	if d.name == "" {
		if err := until("What should we call this?", unused); err != nil {
			return err
		}
	} else if err := unused(d.name); err != nil {
		return err
	}
	if err := until("What do you want to find out? (enter to skip)", func(s string) error { d.goal = s; return nil }); err != nil {
		return err
	}
	a.say("Who said you can test this? Testing without permission can be illegal.")
	for i, p := range permissions {
		a.say("  %d  %s", i+1, p.label)
	}
	if err := until("Choose 1 to 4:", func(s string) error {
		if len(s) != 1 || s[0] < '1' || s[0] > '4' {
			return errors.New("type a number from 1 to 4")
		}
		return d.setPermission(string(permissions[s[0]-'1'].value))
	}); err != nil {
		return err
	}
	if d.revision.Terms.Permission == scope.Client {
		if err := until("What's the client's reference? (enter to skip)", func(s string) error { d.revision.Reference = s; return nil }); err != nil {
			return err
		}
	}
	if err := until("What is the last day of testing, such as 2027-01-15? (enter for no end date)", d.setLastDay); err != nil {
		return err
	}
	if err := until(fmt.Sprintf("At which hours, such as 22:00-06:00, %s time? (enter for any time)", zone()), d.setHours); err != nil {
		return err
	}
	if err := a.addEntries(ctx, d, scope.Include, "What may you test? An address, a range or a name:", "Anything else? (enter when done)"); err != nil {
		return err
	}
	if err := a.addEntries(ctx, d, scope.Exclude, "Is anything off limits? An address, a name or a page (enter if nothing):", "Anything else, such as another address of the same machine? (enter when done)"); err != nil {
		return err
	}
	a.say("")
	a.scope(d.name, d.goal, d.revision)
	ok, err := a.yes(ctx, "Create this workspace?")
	if err == nil && !ok {
		err = errors.New("nothing was created")
	}
	return err
}

func (a *app) addEntries(ctx context.Context, d *draft, rule scope.Rule, question, more string) error {
	for {
		s, err := a.ask(ctx, question)
		if err != nil {
			return err
		}
		if s == "" {
			return nil
		}
		e, err := parseTarget(s, rule)
		if err != nil {
			a.say("%s", escape(err.Error()))
			continue
		}
		if rule == scope.Include && e.Host() != "" {
			if err := a.nameDetails(ctx, &e); err != nil {
				return err
			}
		}
		d.revision.Entries = append(d.revision.Entries, e)
		question = more
	}
}

// nameDetails asks what a name covers, and which addresses are the right ones.
func (a *app) nameDetails(ctx context.Context, e *scope.Entry) error {
	if e.Type == scope.TypeWildcard {
		a.say("Only websites may be tested at %s. Rogue asks about each name the first time.", e.Value)
		return nil
	}
	if e.Type == scope.TypeDomain {
		whole, err := a.yes(ctx, fmt.Sprintf("Other companies' websites may share the server of %s. Does your permission cover the whole server?", e.Value))
		if err != nil {
			return err
		}
		if whole {
			e.Covers = scope.WholeServer
		}
	}
	l, err := a.opts.Lookup(ctx, e.Host())
	if err != nil || len(l.Addrs) == 0 {
		a.say("%s could not be looked up now, so Rogue asks before the first run.", e.Host())
		return nil
	}
	var texts []string
	for _, addr := range l.Addrs {
		texts = append(texts, addr.String())
	}
	if l.Alias != "" {
		a.say("%s is another name for %s, which may belong to another company.", e.Host(), escape(l.Alias))
	}
	ok, err := a.yes(ctx, fmt.Sprintf("%s is at %s. Is that right?", e.Host(), strings.Join(texts, ", ")))
	if ok {
		e.Confirmed = slices.Clone(l.Addrs)
	}
	return err
}

func (a *app) scope(name, goal string, r casefile.Revision) {
	line := func(label, text string) {
		if text != "" {
			fmt.Fprintf(a.out, "%-12s %s\n", label, escape(text))
		}
	}
	line("Name", name)
	line("Goal", goal)
	for _, p := range permissions {
		if p.value == r.Terms.Permission {
			line("Permission", p.label)
		}
	}
	line("Reference", r.Reference)
	when := "any time"
	if h := r.Terms.Hours; h != nil {
		clock := func(d time.Duration) string { return fmt.Sprintf("%02d:%02d", int(d.Hours()), int(d.Minutes())%60) }
		when = fmt.Sprintf("%s to %s, %s", clock(h.Start), clock(h.End), h.Location)
		if h.Days != 127 {
			when += ", on some days only"
		}
	}
	if !r.Terms.Expires.IsZero() {
		when += ", until the end of " + r.Terms.Expires.Add(-time.Second).Local().Format("2 Jan 2006")
	}
	line("When", when)
	for _, e := range r.Entries {
		if e.Rule == scope.Exclude {
			line("Never touch", e.Value)
			continue
		}
		text := e.Value
		if e.Host() != "" {
			text += map[bool]string{true: " (whole server)", false: " (website only)"}[e.Covers == scope.WholeServer]
		}
		line("May test", text)
	}
}

// Overview is what "rogue open --json" writes.
type Overview struct {
	Name     string             `json:"name"`
	Goal     string             `json:"goal,omitempty"`
	Enforced bool               `json:"enforced"`
	Scope    []ScopeLine        `json:"scope"`
	Ports    []casefile.Service `json:"ports"`
	Actions  []ActionLine       `json:"actions"`
}

// ScopeLine is one entry of the scope.
type ScopeLine struct {
	Rule      scope.Rule   `json:"rule"`
	Value     string       `json:"value"`
	Covers    scope.Covers `json:"covers,omitempty"`
	Confirmed []netip.Addr `json:"confirmed,omitempty"`
}

// ActionLine is one action in a list.
type ActionLine struct {
	ID      int64          `json:"id"`
	Command string         `json:"command"`
	State   casefile.State `json:"state"`
	Reason  string         `json:"reason,omitempty"`
}

func (a *app) show(ctx context.Context, name string) (err error) {
	e, err := a.open(ctx, name, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, e.Close()) }()
	c := e.Case()
	rev, err1 := c.CurrentScope(ctx)
	goal, err2 := c.Setting(ctx, goalSetting)
	ports, err3 := c.Services(ctx)
	actions, err4 := c.LastActions(ctx, 10)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return err
	}
	if a.json {
		o := Overview{Name: c.Name(), Goal: goal, Scope: []ScopeLine{}, Ports: append([]casefile.Service{}, ports...), Actions: []ActionLine{}}
		for _, s := range rev.Entries {
			o.Scope = append(o.Scope, ScopeLine{s.Rule, s.Value, s.Covers, s.Confirmed})
		}
		for _, s := range actions {
			o.Actions = append(o.Actions, ActionLine{s.ID, s.Command, s.State, s.Reason})
		}
		return a.print(o)
	}
	fmt.Fprintln(a.out, notEnforced)
	fmt.Fprintln(a.out)
	a.scope(c.Name(), goal, rev)
	if len(ports) > 0 {
		fmt.Fprintln(a.out, "\nPorts")
	}
	for _, s := range ports {
		fmt.Fprintf(a.out, "  %s %d/%s %s %s  %s\n", s.Host, s.Port, s.Protocol, s.State, strings.TrimSpace(escape(s.Product+" "+s.Version)), s.Evidence)
	}
	if len(actions) > 0 {
		fmt.Fprintln(a.out, "\nLast actions")
	}
	for _, s := range actions {
		fmt.Fprintf(a.out, "  %s: %s\n", s.State, escape(s.Command))
		if s.Reason != "" {
			fmt.Fprintf(a.out, "    %s\n", escape(s.Reason))
		}
	}
	return nil
}

func (a *app) importFile(ctx context.Context, name, file string) (err error) {
	e, err := a.open(ctx, name, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, e.Close()) }()
	a.say("%s · %s", e.Case().Name(), notEnforced)
	got, err := e.Import(ctx, file)
	if err != nil {
		return err
	}
	switch {
	case a.json:
		return a.print(map[string]any{"evidence": got.Evidence, "format": got.Format, "already_there": got.Before, "found": got.Facts})
	case got.Before:
		fmt.Fprintf(a.out, "This file is already here as %s. Nothing changed.\n", got.Evidence)
	default:
		a.facts(got.Facts)
		a.say("Saved as %s.", got.Evidence)
	}
	return nil
}

func (a *app) inventory(ctx context.Context) (err error) {
	r, err := a.opts.Launch(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	tools, err := engine.Inventory(ctx, r)
	if err != nil {
		return err
	}
	installed := func(name string) bool {
		return slices.ContainsFunc(tools, func(t runner.Tool) bool { return t.Name == name })
	}
	host := action.Setup{OS: runtime.GOOS, RawSockets: runtime.GOOS == "linux"}
	why := map[action.Kind]string{}
	for _, k := range action.Kinds() {
		if s := k.Unavailable(host, installed); s != "" {
			why[k] = s
		}
	}
	if a.json {
		type tool struct {
			Name    string `json:"name"`
			Path    string `json:"path"`
			Version string `json:"version"`
			SHA256  string `json:"sha256"`
		}
		out := []tool{}
		for _, t := range tools {
			out = append(out, tool{t.Name, t.Path, t.Version, t.SHA256})
		}
		return a.print(map[string]any{"tools": out, "unavailable": why})
	}
	for _, t := range tools {
		fmt.Fprintf(a.out, "%-12s %s  %s\n", t.Name, t.Path, escape(t.Version))
	}
	for _, k := range action.Kinds() {
		if why[k] != "" {
			fmt.Fprintf(a.out, "%s is unavailable: %s\n", k, why[k])
		}
	}
	return nil
}
