package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/export"
)

// Editor opens some text in the operator's own editor. It takes the terminal
// until the editor ends.
type Editor struct {
	command []string
	folder  string // where Rogue keeps its own files
	before  string

	in       io.Reader
	out, err io.Writer

	text    string
	cleaned bool
}

// editing begins the name of the folder that an editor works in.
const editing = "editing-"

// internalFolder is where a workspace keeps what is Rogue's own. The rest of
// the workspace may hold files of the operator, so nothing is swept there.
func internalFolder(workspace string) string { return filepath.Join(workspace, ".rogue") }

// Editor prepares an editor for some text. It runs what VISUAL or EDITOR says.
func (w *Workspace) Editor(text string) (*Editor, error) {
	command := strings.Fields(os.Getenv("VISUAL"))
	if len(command) == 0 {
		command = strings.Fields(os.Getenv("EDITOR"))
	}
	if len(command) == 0 {
		return nil, errors.New("no editor is set. Run export EDITOR=nano, or name the one you like, and start Rogue again")
	}
	return &Editor{command: command, folder: internalFolder(w.folder), before: text}, nil
}

// SetStdin is for Bubble Tea, which hands over the terminal.
func (e *Editor) SetStdin(r io.Reader) { e.in = r }

// SetStdout does the same for what the editor shows.
func (e *Editor) SetStdout(w io.Writer) { e.out = w }

// SetStderr does the same for its errors.
func (e *Editor) SetStderr(w io.Writer) { e.err = w }

// Text is what came back. Cleaned says that hidden characters were taken out.
func (e *Editor) Text() (text string, cleaned bool) { return e.text, e.cleaned }

// Run waits for the editor. The file is in a folder of its own that only the
// operator can open, so what the editor saves beside it goes away with it.
func (e *Editor) Run() (err error) {
	dir, err := os.MkdirTemp(e.folder, editing)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	file := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(file, []byte(e.before), 0o600); err != nil {
		return err
	}
	cmd := exec.Command(e.command[0], append(e.command[1:len(e.command):len(e.command)], file)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = e.in, e.out, e.err
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the editor %s did not end well, so nothing was changed: %w", e.command[0], err)
	}
	e.text, e.cleaned, err = readEdited(file)
	return err
}

// readEdited reads what an editor left. It may be anything.
func readEdited(file string) (text string, cleaned bool, err error) {
	info, err := os.Lstat(file)
	if err != nil {
		return "", false, errors.New("the editor left no file, so nothing was changed")
	}
	if !info.Mode().IsRegular() {
		return "", false, errors.New("the editor did not leave a normal file, so nothing was changed")
	}
	f, err := os.Open(file)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, casefile.MostReport+1))
	if err != nil {
		return "", false, err
	}
	if len(b) > casefile.MostReport {
		return "", false, fmt.Errorf("the text is longer than %d KB, so nothing was changed", casefile.MostReport>>10)
	}
	if !utf8.Valid(b) {
		return "", false, errors.New("the file is not plain text, so nothing was changed")
	}
	text, cleaned = PlainText(string(b))
	return strings.TrimRight(text, "\n"), cleaned, nil
}

// PlainText takes out the colours of pasted output, and every hidden character
// except line ends and tabs. What is left of a colour could split a password in
// two, and then an export would not recognise it.
func PlainText(s string) (text string, cleaned bool) {
	s = strings.TrimPrefix(strings.ReplaceAll(s, "\r\n", "\n"), "\ufeff")
	text = strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (hidden(r) || unicode.IsControl(r)) {
			return -1
		}
		return r
	}, export.NoColours(s))
	return text, text != s
}

// sweep removes what an editor left behind when Rogue was killed. Give it only
// the internal folder.
func sweep(folder string) error {
	list, err := os.ReadDir(folder)
	for _, x := range list {
		if strings.HasPrefix(x.Name(), editing) {
			err = errors.Join(err, os.RemoveAll(filepath.Join(folder, x.Name())))
		}
	}
	return err
}
