package burp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zalando/go-keyring"
)

const (
	private  = 0o600
	service  = "rogue"
	keyPiece = 2000 // bytes. Some keychains take only short values
)

// UsedError says that another workspace uses this Burp.
type UsedError struct{ By string }

func (e *UsedError) Error() string {
	return "it is used by " + e.By + ", and only one workspace can use it at a time. Switch it off there first"
}

// Hold is the right to use the Burp at one port of this computer. Only one
// workspace has it, also between two Rogue programs. The system ends it if Rogue
// crashes. What Burp's settings were before stays, until they are restored.
type Hold struct {
	lock *os.File
	file string
	key  string // its name in the keychain
}

// Old is what one level of Burp's settings was before Rogue changed it.
type Old struct {
	Text string // for the tool that sets it
	Lost bool   // Burp did not show a password in it
}

// saved is the file. Texts that hold a password are in the keychain instead.
type saved struct {
	At     time.Time     `json:"at"`
	Levels map[Level]Old `json:"levels,omitempty"`
	Secret []Level       `json:"in_keychain,omitempty"`
}

// Take gets the hold on the Burp at a port. who is what others are told.
func Take(dir string, port int, who string) (*Hold, error) {
	name := "burp-" + strconv.Itoa(port)
	f, err := os.OpenFile(filepath.Join(dir, name+".lock"), os.O_RDWR|os.O_CREATE, private)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		defer f.Close()
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("the lock for Burp: %w", err)
		}
		by, _ := io.ReadAll(io.LimitReader(f, 200))
		if len(by) == 0 {
			by = []byte("another workspace")
		}
		return nil, &UsedError{string(by)}
	}
	if err := f.Truncate(0); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if _, err := f.WriteAt([]byte(who), 0); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return &Hold{lock: f, file: filepath.Join(dir, name+".json"), key: name}, nil
}

// Close lets others use it.
func (h *Hold) Close() error { return h.lock.Close() }

// Changed reports whether the settings of the Burp at a port were changed by
// Rogue and not restored since.
func Changed(dir string, port int) (bool, error) {
	_, err := os.Stat(filepath.Join(dir, "burp-"+strconv.Itoa(port)+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Old returns the settings from before, or none.
func (h *Hold) Old() (map[Level]Old, error) {
	b, err := os.ReadFile(h.file)
	if errors.Is(err, os.ErrNotExist) {
		return map[Level]Old{}, nil
	} else if err != nil {
		return nil, err
	}
	var s saved
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("what Rogue saved of Burp's old settings cannot be read: %w", err)
	}
	if s.Levels == nil {
		s.Levels = map[Level]Old{}
	}
	for _, l := range s.Secret {
		o := s.Levels[l]
		if o.Text, err = h.secret(l); err != nil {
			return nil, err
		}
		s.Levels[l] = o
	}
	return s.Levels, nil
}

// keep saves them, before Rogue changes anything.
func (h *Hold) keep(old map[Level]Old, secret map[Level]bool) error {
	s := saved{At: time.Now().UTC(), Levels: map[Level]Old{}}
	for _, l := range Levels {
		o, ok := old[l]
		if !ok {
			continue
		}
		if secret[l] {
			if err := h.setSecret(l, o.Text); err != nil {
				return err
			}
			o.Text, s.Secret = "", append(s.Secret, l)
		}
		s.Levels[l] = o
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	next := h.file + ".new"
	if err := os.WriteFile(next, append(b, '\n'), private); err != nil {
		return err
	}
	return os.Rename(next, h.file)
}

// Forget drops them.
func (h *Hold) Forget() error {
	var errs []error
	for _, l := range Levels {
		errs = append(errs, h.dropSecret(l))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := os.Remove(h.file); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (h *Hold) name(l Level, i int) string {
	return h.key + "/" + string(l) + "/" + strconv.Itoa(i)
}

func (h *Hold) setSecret(l Level, text string) error {
	if err := h.dropSecret(l); err != nil {
		return err
	}
	for i := 0; text != ""; i++ {
		n := min(len(text), keyPiece)
		if err := keyring.Set(service, h.name(l, i), text[:n]); err != nil {
			return fmt.Errorf("saving Burp's old settings to the keychain, because they hold a password: %w", err)
		}
		text = text[n:]
	}
	return nil
}

func (h *Hold) secret(l Level) (string, error) {
	var b strings.Builder
	for i := 0; ; i++ {
		piece, err := keyring.Get(service, h.name(l, i))
		if errors.Is(err, keyring.ErrNotFound) && i > 0 {
			return b.String(), nil
		} else if err != nil {
			return "", fmt.Errorf("reading Burp's old settings from the keychain: %w", err)
		}
		b.WriteString(piece)
	}
}

func (h *Hold) dropSecret(l Level) error {
	for i := 0; ; i++ {
		if err := keyring.Delete(service, h.name(l, i)); errors.Is(err, keyring.ErrNotFound) {
			return nil
		} else if err != nil {
			return fmt.Errorf("the keychain: %w", err)
		}
	}
}
