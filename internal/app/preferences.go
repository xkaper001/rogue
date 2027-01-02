package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Preferences are the choices about the program itself. The zero value is what
// somebody has who chose nothing.
type Preferences struct {
	OpenLast bool   `json:"open_last,omitempty"`      // start in the last workspace
	Folder   string `json:"workspaces,omitempty"`     // for new workspaces
	NoMouse  bool   `json:"no_mouse,omitempty"`       // the terminal keeps the mouse
	NoHints  bool   `json:"no_key_hints,omitempty"`   // along the bottom
	Editor   string `json:"editor,omitempty"`         // before VISUAL and EDITOR
	Still    bool   `json:"no_movement,omitempty"`    // nothing moves
	Plain    bool   `json:"no_symbols,omitempty"`     // no skull or other odd symbols
	Compact  bool   `json:"less_spacing,omitempty"`   // more lines for the content
	Longest  int    `json:"brief_minutes,omitempty"`  // fills in how long the agent works alone
	Budget   int    `json:"brief_ai_cents,omitempty"` // fills in what it may spend

	// How wide somebody made the panes. 0 is the usual width.
	Left  Width `json:"left_width,omitempty"`
	Right Width `json:"right_width,omitempty"`
	List  Width `json:"list_width,omitempty"` // beside the text of evidence
}

// Width is the width of a pane. Something else in the file, such as a word or a
// width that no window has, counts as not set, and never costs the other settings.
type Width int

// widest is more than any window has.
const widest = 1000

// UnmarshalJSON implements json.Unmarshaler.
func (w *Width) UnmarshalJSON(b []byte) error {
	n, err := strconv.Atoi(string(b))
	if err != nil || n < 0 || n > widest {
		n = 0
	}
	*w = Width(n)
	return nil
}

// Preferences reads them.
func (a *App) Preferences() (Preferences, error) {
	var s settings
	err := readFile(settingsFile, &s)
	return s.Preferences, err
}

// SetPreferences saves a change. The folder and the editor have their own ways.
func (a *App) SetPreferences(change func(*Preferences)) error {
	return a.set(func(s *settings) { change(&s.Preferences) })
}

// SetEditor sets the program for long text. With an empty one, VISUAL and EDITOR
// count again.
func (a *App) SetEditor(command string) error {
	f := strings.Fields(command)
	if len(f) > 0 {
		if _, err := exec.LookPath(f[0]); err != nil {
			return fmt.Errorf("there is no program %q on this computer", f[0])
		}
	}
	return a.SetPreferences(func(p *Preferences) { p.Editor = strings.Join(f, " ") })
}

// EditorCommand is the program for long text, and what said so. It is empty if
// nothing did.
func (a *App) EditorCommand() (command, from string) {
	if p, err := a.Preferences(); err == nil && p.Editor != "" {
		return p.Editor, "settings"
	}
	for _, name := range []string{"VISUAL", "EDITOR"} {
		if c := strings.Join(strings.Fields(os.Getenv(name)), " "); c != "" {
			return c, name
		}
	}
	return "", ""
}

const foldersVariable = "ROGUE_WORKSPACES"

func usualFolder() (string, error) {
	dir, err := os.UserHomeDir()
	return filepath.Join(dir, "Rogue", "Workspaces"), err
}

// workspaces is the folder for new workspaces.
func workspaces() (string, error) {
	if dir := os.Getenv(foldersVariable); dir != "" {
		return filepath.Abs(dir)
	}
	var s settings
	if err := readFile(settingsFile, &s); err != nil {
		return "", err // or client work ends up where nobody wanted it
	}
	if s.Folder != "" {
		return s.Folder, nil
	}
	return usualFolder()
}

// WorkspacesFolder is where new workspaces go. Fixed is set if the environment
// says so, and then the setting does nothing.
func (a *App) WorkspacesFolder() (dir string, fixed bool, err error) {
	dir, err = workspaces()
	return dir, os.Getenv(foldersVariable) != "", err
}

// SetWorkspacesFolder changes where new workspaces go, and makes the folder.
// Nothing moves. An empty text is the usual folder.
func (a *App) SetWorkspacesFolder(text string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return a.SetPreferences(func(p *Preferences) { p.Folder = "" })
	}
	dir := text
	if rest, ok := strings.CutPrefix(text, "~/"); ok || text == "~" {
		at, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		dir = filepath.Join(at, rest)
	}
	if !filepath.IsAbs(dir) {
		return errors.New("give the whole path, such as ~/Work or /data/work")
	}
	dir = filepath.Clean(dir)
	for at := dir; ; at = filepath.Dir(at) {
		if hasCase(at) {
			return fmt.Errorf("%s is a workspace, and one cannot be inside another", at)
		} else if at == filepath.Dir(at) {
			break
		}
	}
	if err := os.MkdirAll(dir, privateDir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".rogue-try-*")
	if err != nil {
		return fmt.Errorf("nothing can be saved in that folder: %w", err)
	}
	if err := errors.Join(f.Close(), os.Remove(f.Name())); err != nil {
		return err
	}
	return a.SetPreferences(func(p *Preferences) { p.Folder = dir })
}

// hasCase is stricter than isWorkspace: the home folder has a .rogue of its own.
func hasCase(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".rogue", "workspace.json"))
	return err == nil
}

// folderOf finds a workspace by its name. One from before the folder was changed
// is still found. A new one goes to the folder of now.
func folderOf(name string) (string, error) {
	dir, err := workspaces()
	if err != nil {
		return "", err
	}
	now := filepath.Join(dir, name)
	if os.Getenv(foldersVariable) != "" || hasCase(now) {
		return now, nil
	}
	var known []recent
	if err := readFile(recentFile, &known); err != nil {
		return "", err
	}
	usual, err := usualFolder()
	if err != nil {
		return "", err
	}
	for _, r := range append(known, recent{Folder: filepath.Join(usual, name)}) {
		if filepath.Base(r.Folder) == name && hasCase(r.Folder) {
			return r.Folder, nil
		}
	}
	return now, nil
}

// folders are all that List looks in.
func folders() ([]string, error) {
	dir, err := workspaces()
	if err != nil || os.Getenv(foldersVariable) != "" {
		return []string{dir}, err
	}
	usual, err := usualFolder()
	return slices.Compact([]string{dir, usual}), err
}

// LastWorkspace is the folder of the workspace that was used last, or "".
func (a *App) LastWorkspace() (string, error) {
	list, err := a.List()
	for _, l := range list {
		if l.Draft == "" && !l.Archived {
			return l.Folder, err
		}
	}
	return "", err
}

// What fills in a brief if nobody chose anything else.
const (
	usualLongest = 4 * time.Hour
	usualBudget  = 500 // cents
)

// BriefUsual fills in a new brief. The operator still approves each one.
type BriefUsual struct {
	Time    time.Duration
	Dollars float64
	Here    bool // the open workspace has its own
}

func usual(minutes, cents int) BriefUsual {
	u := BriefUsual{Time: usualLongest, Dollars: usualBudget / 100.0}
	if minutes > 0 {
		u.Time = time.Duration(minutes) * time.Minute
	}
	if cents > 0 {
		u.Dollars = float64(cents) / 100
	}
	return u
}

// BriefUsual is what counts in every workspace that has no own choice.
func (a *App) BriefUsual() (BriefUsual, error) {
	p, err := a.Preferences()
	return usual(p.Longest, p.Budget), err
}

// SetBriefUsual saves it.
func (a *App) SetBriefUsual(u BriefUsual) error {
	minutes, cents, err := u.saved()
	if err != nil {
		return err
	}
	return a.SetPreferences(func(p *Preferences) { p.Longest, p.Budget = minutes, cents })
}

func (u BriefUsual) saved() (minutes, cents int, err error) {
	minutes, cents = int(u.Time/time.Minute), int(u.Dollars*100+0.5)
	if minutes < 1 || cents < 1 {
		return 0, 0, errors.New("a limit must be more than zero")
	}
	return minutes, cents, nil
}

const usualSetting = "brief_usual"

// BriefUsual is what a new brief of this workspace starts with.
func (w *Workspace) BriefUsual(ctx context.Context) (BriefUsual, error) {
	text, err := w.e.Case().Setting(ctx, usualSetting)
	if err != nil {
		return usual(0, 0), err
	}
	var minutes, cents int
	if _, err := fmt.Sscanf(text, "%d minutes, %d cents", &minutes, &cents); err == nil {
		u := usual(minutes, cents)
		u.Here = true
		return u, nil
	}
	return w.a.BriefUsual()
}

// SetBriefUsual saves it for this workspace only. Nil means that the choice for
// every workspace counts again.
func (w *Workspace) SetBriefUsual(ctx context.Context, u *BriefUsual) error {
	text := ""
	if u != nil {
		minutes, cents, err := u.saved()
		if err != nil {
			return err
		}
		text = fmt.Sprintf("%d minutes, %d cents", minutes, cents)
	}
	return w.e.Case().SetSetting(ctx, operator, usualSetting, text)
}
