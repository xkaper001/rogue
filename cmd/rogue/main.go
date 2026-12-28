// Command rogue is a terminal app for authorised penetration testing.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	link "github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/proxy"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/ui"
)

// enforcement says what holds tools to the scope.
func enforcement(on bool, why string) string {
	if on {
		return "The network gateway holds every tool to your scope."
	}
	return "NOT ENFORCED: Rogue checks each command, but nothing on the network stops a tool that goes elsewhere. The gateway is not running: " + why + "."
}

func main() {
	// ssh and sudo start Rogue again as their helper when they need a password.
	// Its output goes to them alone, and it does nothing else.
	if askpass.Called() {
		if askpass.Help(os.Stdout) != nil {
			os.Exit(1) // Rogue knows why, and ssh would only repeat it
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	a := &app{
		in: bufio.NewReader(os.Stdin), out: os.Stdout, err: os.Stderr,
		terminal: isTerminal(os.Stdin) && isTerminal(os.Stderr), screens: isTerminal(os.Stdin) && isTerminal(os.Stdout),
	}
	a.opts.Launch = a.launch
	if err := a.execute(ctx, os.Args[1:]); err != nil {
		stop()
		os.Exit(1)
	}
}

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	return err == nil
}

type app struct {
	in       *bufio.Reader
	out, err io.Writer
	terminal bool // someone is there to answer
	screens  bool // there is a terminal to draw in
	json     bool
	opts     engine.Options
}

// inTurn lets one writer finish before the next starts. What a tool prints
// arrives while Rogue writes its own lines, often to the same terminal.
type inTurn struct {
	mu *sync.Mutex
	w  io.Writer
}

func (t inTurn) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.w.Write(p)
}

func (a *app) command() *cobra.Command {
	var mu sync.Mutex
	turn := func(w io.Writer) io.Writer {
		if f, ok := w.(*os.File); ok {
			return turnFile{inTurn{&mu, f}, f}
		}
		return inTurn{&mu, w}
	}
	a.out, a.err = turn(a.out), turn(a.err)
	root := &cobra.Command{
		Use: "rogue [workspace]", Short: "A terminal app for authorised penetration testing",
		Args: cobra.MaximumNArgs(1), SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return a.show(cmd.Context(), args[0])
			}
			if !a.screens {
				return cmd.Help()
			}
			return a.draw(cmd.Context(), "")
		},
	}
	root.SetVersionTemplate("rogue {{.Version}}\n")
	root.SetOut(forHelp(a.out))
	root.SetErr(forHelp(a.err))
	root.PersistentFlags().BoolVar(&a.json, "json", false, "write the result as JSON")
	open := &cobra.Command{Use: "open <workspace>", Short: "Open a workspace, or print what it holds if there is no terminal", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return a.show(cmd.Context(), args[0]) }}
	imports := &cobra.Command{Use: "import <workspace> <file>", Short: "Add the results of a scan made elsewhere", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error { return a.importFile(cmd.Context(), args[0], args[1]) }}
	inventory := &cobra.Command{Use: "inventory", Short: "List the tools on this computer", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.inventory(cmd.Context()) }}
	notices := false
	version := &cobra.Command{Use: "version", Short: "Show the version", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if notices {
				_, err := fmt.Fprintln(a.out, link.Notices())
				return err
			}
			return a.version()
		}}
	version.Flags().BoolVar(&notices, "licences", false, "print the notices of the font and of what writes the PDFs")
	// Rogue starts these itself, as root.
	run := &cobra.Command{Use: "runner", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runner.Serve(os.Stdin, os.Stdout) }}
	run.AddCommand(&cobra.Command{Use: "watch", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runner.Watch(os.Stdin, os.Stdout) }},
		&cobra.Command{Use: "sandbox", Hidden: true, Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return runner.Sandbox() }},
		&cobra.Command{Use: "proxy", Hidden: true, Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return proxy.Help(os.Stdin, os.Stdout, proxy.FromHere) }},
		&cobra.Command{Use: "start", Hidden: true, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error { return runner.Begin(args[0]) }},
		&cobra.Command{Use: "stay", Hidden: true, Args: cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error { return runner.Stay(args[0], args[1]) }},
		&cobra.Command{Use: "connect", Hidden: true, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error { return runner.Connect(args[0], os.Stdin, os.Stdout) }},
		a.stopCommand(),
		&cobra.Command{Use: "names", Hidden: true, Args: cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error { return gateway.NamesProcess(args[0], args[1]) }})
	root.AddCommand(a.newCommand(), open, a.runCommand(), imports, a.exportCommand(), a.graphCommand(), a.changesCommand(), a.vpnCommand(), a.mcpCommand(), inventory, version, run)
	return root
}

func (a *app) stopCommand() *cobra.Command {
	var all bool
	c := &cobra.Command{Use: "stop --all", Short: "Stop every tool that your runners started on this computer", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if !all {
				return errors.New("this stops the tools of every workspace, so say: rogue runner stop --all")
			}
			return runner.StopAll(a.out)
		}}
	c.Flags().BoolVar(&all, "all", false, "in every workspace")
	return c
}

// say writes a line for the person. Results go to a.out.
func (a *app) say(format string, args ...any) { fmt.Fprintf(a.err, format+"\n", args...) }

func (a *app) print(v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := a.out.Write(link.VisibleJSON(b.Bytes())) // a terminal may show it
	return err
}

var errNobody = errors.New("this needs an answer from you, so run it in a terminal")

// ask reads one answer. It never takes one from a pipe.
func (a *app) ask(ctx context.Context, question string) (string, error) {
	s, err := a.line(ctx, question)
	return strings.TrimSpace(s), err
}

// line keeps the spaces around an answer, because a password may have them.
func (a *app) line(ctx context.Context, question string) (string, error) {
	if !a.terminal {
		return "", errNobody
	}
	fmt.Fprint(a.err, question+" ")
	type answer struct {
		text string
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		s, err := a.in.ReadString('\n')
		got <- answer{strings.TrimRight(s, "\r\n"), err}
	}()
	select {
	case r := <-got:
		return r.text, r.err
	case <-ctx.Done():
		a.say("")
		return "", errors.New("stopped")
	}
}

func (a *app) yes(ctx context.Context, question string) (bool, error) {
	s, err := a.ask(ctx, question+" [y/N]")
	return strings.EqualFold(s, "y") || strings.EqualFold(s, "yes"), err
}

func (a *app) link() *link.App { return &link.App{Options: a.opts} }

func (a *app) open(ctx context.Context, name string, events func(engine.Event)) (*engine.Engine, error) {
	dir, err := link.Folder(name)
	if err != nil {
		return nil, err
	}
	opts := a.link().WithHosts(a.opts, func() bool { return a.terminal })
	opts.Events = events
	e, err := engine.Open(ctx, dir, opts)
	if errors.Is(err, casefile.ErrNotWorkspace) {
		return nil, fmt.Errorf("there is no workspace at %s. Make one with: rogue new", dir)
	}
	return e, err
}

// draw shows the screens.
func (a *app) draw(ctx context.Context, workspace string) error {
	opts := a.opts
	opts.Launch = func(ctx context.Context) (engine.Runner, error) { return runner.Launch(ctx) }
	screens := &link.App{Options: opts, PasswordFree: func() bool { return runner.WithoutPassword(ctx) }}
	return ui.Run(ctx, screens, ui.Options{Open: workspace, NoEmoji: os.Getenv("ROGUE_NO_EMOJI") != "", NoAnim: os.Getenv("ROGUE_NO_ANIM") != ""})
}

// launch starts the runner, after saying why it needs sudo.
func (a *app) launch(ctx context.Context) (engine.Runner, error) {
	free := runner.WithoutPassword(ctx)
	if !free && !a.terminal {
		return nil, errors.New("sudo needs your password to start the runner, so run this in a terminal")
	}
	link.PrepareLaunch(func(s string) { a.say("%s", s) }, free)
	return runner.Launch(ctx)
}

// number is the version of this program.
func number() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "development"
}

func (a *app) version() error {
	v := number()
	if a.json {
		return a.print(map[string]string{"version": v, "os": runtime.GOOS, "arch": runtime.GOARCH, "runner": strconv.Itoa(runner.Version)})
	}
	fmt.Fprintf(a.out, "rogue %s %s/%s\n", v, runtime.GOOS, runtime.GOARCH)
	return nil
}
