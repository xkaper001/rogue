package main

import (
	"context"
	"fmt"
	"image/color"
	"io"
	"os"
	"regexp"
	"runtime"

	"charm.land/fang/v2"
	"charm.land/lipgloss/v2"
	"github.com/spf13/cobra"

	link "github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/ui"
)

// execute runs one command line and shows what went wrong. Fang draws the help.
func (a *app) execute(ctx context.Context, args []string) error {
	root := a.command()
	root.SetArgs(args)
	if len(args) > 0 && args[0] == "runner" {
		// Rogue starts these itself and reads what they write, so nothing comes
		// between.
		root.CompletionOptions.DisableDefaultCmd = true
		err := root.ExecuteContext(ctx)
		if err != nil {
			a.failed(err, "")
		}
		return err
	}
	// Fang asks the terminal for its colours before it shows an error. After the
	// screens or a question that could wait for an answer that never comes, so it
	// only gets the errors in the command line itself.
	var err error
	keepErrors(root, &err)
	wrong := fang.Execute(ctx, root, fang.WithVersion(number()+" "+runtime.GOOS+"/"+runtime.GOARCH), fang.WithColorSchemeFunc(colours),
		fang.WithErrorHandler(func(_ io.Writer, _ fang.Styles, err error) { a.failed(err, "Try --help to see how it is used.") }))
	if wrong != nil {
		return wrong
	}
	if err != nil {
		a.failed(err, "")
	}
	return err
}

// keepErrors puts what goes wrong while a command runs in to.
func keepErrors(c *cobra.Command, to *error) {
	if run := c.RunE; run != nil {
		c.RunE = func(c *cobra.Command, args []string) error {
			*to = run(c, args)
			return nil
		}
	}
	for _, sub := range c.Commands() {
		keepErrors(sub, to)
	}
}

// failed shows an error. It may hold text from a target.
func (a *app) failed(err error, tip string) {
	text := link.Escape(err.Error())
	if !coloured(a.err) {
		fmt.Fprintln(a.err, "rogue: "+text)
		if tip != "" {
			fmt.Fprintln(a.err, tip)
		}
		return
	}
	head := lipgloss.NewStyle().Bold(true).Padding(0, 1).Foreground(lipgloss.Color("#450a0a")).Background(lipgloss.Color("#f87171"))
	_, _ = lipgloss.Fprintln(a.err, "\n  "+head.Render("ERROR")+"\n\n  "+text)
	if tip != "" {
		_, _ = lipgloss.Fprintln(a.err, "\n  "+tip)
	}
	fmt.Fprintln(a.err)
}

// colours are those of the default theme, on a dark or a light terminal.
func colours(pick lipgloss.LightDarkFunc) fang.ColorScheme {
	t := ui.Themes[0]
	c := lipgloss.Color
	plain := lipgloss.NoColor{}
	accent, grey := pick(c(t.Primary), c(t.Bright)), pick(c("#71717a"), c("#a1a1aa"))
	return fang.ColorScheme{
		Base: plain, Title: accent, Description: plain, Codeblock: plain, Program: accent, Command: accent, DimmedArgument: grey, Comment: grey,
		Flag: accent, FlagDefault: grey, QuotedString: plain, Argument: plain, Help: plain, Dash: plain, ErrorHeader: [2]color.Color{plain, plain}, ErrorDetails: plain,
	}
}

// turnFile is a file that is written in turn. Fang asks it whether it is a
// terminal.
type turnFile struct {
	inTurn
	*os.File
}

func (t turnFile) Write(p []byte) (int, error)       { return t.inTurn.Write(p) }
func (t turnFile) WriteString(s string) (int, error) { return t.inTurn.Write([]byte(s)) }

// coloured reports whether colour may go to w: only to a terminal, and not if
// NO_COLOR has any value.
func coloured(w io.Writer) bool {
	f, ok := w.(turnFile)
	return ok && isTerminal(f.File) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

// bare leaves out the colours, whatever the environment asks for.
type bare struct{ w io.Writer }

var colouring = regexp.MustCompile("\x1b\\[[0-9;:]*m")

func (b bare) Write(p []byte) (int, error) {
	if _, err := b.w.Write(colouring.ReplaceAll(p, nil)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// forHelp is where the help goes.
func forHelp(w io.Writer) io.Writer {
	if coloured(w) {
		return w
	}
	return bare{w}
}
