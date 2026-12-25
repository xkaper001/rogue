// Command rogue is a terminal app for authorised penetration testing.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/runner"
)

const notEnforced = "NOT ENFORCED: Rogue checks each command, but nothing on the network stops a tool that goes elsewhere."

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	a := &app{
		in: bufio.NewReader(os.Stdin), out: os.Stdout, err: os.Stderr,
		terminal: isTerminal(os.Stdin) && isTerminal(os.Stderr),
	}
	a.opts.Launch = a.launch
	if err := a.command().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "rogue: "+escape(err.Error()))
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
	json     bool
	opts     engine.Options
}

func (a *app) command() *cobra.Command {
	root := &cobra.Command{
		Use: "rogue [workspace]", Short: "A terminal app for authorised penetration testing",
		Args: cobra.MaximumNArgs(1), SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			return a.show(cmd.Context(), args[0])
		},
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetOut(a.out)
	root.SetErr(a.err)
	root.PersistentFlags().BoolVar(&a.json, "json", false, "write the result as JSON")
	open := &cobra.Command{Use: "open <workspace>", Short: "Show what a workspace holds", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return a.show(cmd.Context(), args[0]) }}
	imports := &cobra.Command{Use: "import <workspace> <file>", Short: "Add the results of a scan made elsewhere", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error { return a.importFile(cmd.Context(), args[0], args[1]) }}
	inventory := &cobra.Command{Use: "inventory", Short: "List the tools on this computer", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.inventory(cmd.Context()) }}
	version := &cobra.Command{Use: "version", Short: "Show the version", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return a.version() }}
	// Rogue starts these two itself, as root.
	run := &cobra.Command{Use: "runner", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runner.Serve(os.Stdin, os.Stdout) }}
	run.AddCommand(&cobra.Command{Use: "watch", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runner.Watch(os.Stdin, os.Stdout) }})
	root.AddCommand(a.newCommand(), open, a.runCommand(), imports, inventory, version, run)
	return root
}

// say writes a line for the person. Results go to a.out.
func (a *app) say(format string, args ...any) { fmt.Fprintf(a.err, format+"\n", args...) }

func (a *app) print(v any) error {
	enc := json.NewEncoder(a.out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

var errNobody = errors.New("this needs an answer from you, so run it in a terminal")

// ask reads one answer. It never takes one from a pipe.
func (a *app) ask(ctx context.Context, question string) (string, error) {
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
		got <- answer{strings.TrimSpace(s), err}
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

var goodName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// folder finds a workspace by its name, or by a path with a slash in it.
func folder(name string) (string, error) {
	if strings.ContainsRune(name, filepath.Separator) {
		return filepath.Abs(name)
	}
	if !goodName.MatchString(name) {
		return "", errors.New("a workspace name has only letters, digits, dots, - and _")
	}
	if dir := os.Getenv("ROGUE_WORKSPACES"); dir != "" {
		return filepath.Abs(filepath.Join(dir, name))
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, "Rogue", "Workspaces", name), err
}

func (a *app) open(ctx context.Context, name string, events func(engine.Event)) (*engine.Engine, error) {
	dir, err := folder(name)
	if err != nil {
		return nil, err
	}
	opts := a.opts
	opts.Events = events
	e, err := engine.Open(ctx, dir, opts)
	if errors.Is(err, casefile.ErrNotWorkspace) {
		return nil, fmt.Errorf("there is no workspace at %s. Make one with: rogue new", dir)
	}
	return e, err
}

// launch starts the runner, after saying why it needs sudo.
func (a *app) launch(ctx context.Context) (engine.Runner, error) {
	if runner.WithoutPassword(ctx) {
		a.say("Note: sudo needs no password here, so any program you start can take over this computer.")
	} else if !a.terminal {
		return nil, errors.New("sudo needs your password to start the runner, so run this in a terminal")
	} else {
		a.say("Each tool runs as its own user, so that it cannot read your files. Starting it that way needs sudo.")
	}
	return runner.Launch(ctx)
}

func (a *app) version() error {
	v := "development"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		v = info.Main.Version
	}
	if a.json {
		return a.print(map[string]string{"version": v, "os": runtime.GOOS, "arch": runtime.GOARCH})
	}
	fmt.Fprintf(a.out, "rogue %s %s/%s\n", v, runtime.GOOS, runtime.GOARCH)
	return nil
}
