package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/xkaper001/rogue/internal/burp"
)

// ErrOldSettings means that a server still has the settings that Rogue gave it,
// so the operator has to say first what becomes of the old ones.
var ErrOldSettings = errors.New("this server still points at Rogue's traffic proxy. Give it its old settings back first, or keep it as it is")

// LeftBehind lists the servers that still point at a traffic proxy of Rogue and
// that no workspace uses now, for example after a crash. They have no connection
// until the operator lets Rogue restore their old settings. It contacts nobody.
func (a *App) LeftBehind() (out []Server, err error) {
	list, err := a.Servers()
	if err != nil {
		return nil, err
	}
	a.holds.Lock()
	defer a.holds.Unlock()
	for _, s := range list {
		if !s.UsesProxy() {
			continue
		}
		if h, err := takeOld(s); err == nil {
			out = append(out, s)
			_ = h.Close()
		} else if used := (*burp.UsedError)(nil); !errors.As(err, &used) && !errors.Is(err, errNothingOld) {
			return nil, err
		}
	}
	return out, nil
}

var errNothingOld = errors.New("no old settings of this server are kept")

// holdOld takes a server whose old settings are kept.
func (a *App) holdOld(s Server) (*burp.Hold, error) {
	a.holds.Lock()
	defer a.holds.Unlock()
	return takeOld(s)
}

func takeOld(s Server) (*burp.Hold, error) {
	dir, err := home()
	if err != nil {
		return nil, err
	}
	if left, err := burp.Changed(dir, s.Port()); err != nil {
		return nil, err
	} else if !left {
		return nil, errNothingOld
	}
	return burp.Take(dir, s.Port(), "Rogue, which is restoring its settings")
}

// RestoreServer gives a server the network settings it had before Rogue used it.
// From then on it reaches targets directly, so the operator is asked first. note
// is what they should still do.
func (a *App) RestoreServer(ctx context.Context, id string) (note string, err error) {
	s, err := a.serverByID(id)
	if err != nil {
		return "", err
	}
	h, err := a.holdOld(s)
	if err != nil {
		return "", err
	}
	defer h.Close()
	b, err := a.dial(ctx, s)
	if err != nil {
		return "", fmt.Errorf("%s does not answer. Start it, then try again: %w", s.Name, err)
	}
	defer b.Close()
	r, err := h.Restore(ctx, b)
	if err != nil {
		return "", err
	}
	note = s.Name + " has its old network settings again. What it sends no longer goes through Rogue"
	if len(r.Kept) > 0 {
		note = "Someone changed the network settings of " + s.Name + " since, so Rogue left those as they are. Look at them in Burp, under Network, Connections"
	}
	if r.Lost {
		note += ". It did not show a password it had for a proxy, so type that one again in Burp"
	}
	return note, nil
}

// KeepServer forgets a server's old settings. It then stays without a connection
// until the operator changes its settings by hand.
func (a *App) KeepServer(id string) error {
	s, err := a.serverByID(id)
	if err != nil {
		return err
	}
	h, err := a.holdOld(s)
	if errors.Is(err, errNothingOld) {
		return nil
	} else if err != nil {
		return err
	}
	return errors.Join(h.Forget(), h.Close())
}

func (a *App) serverByID(id string) (Server, error) {
	list, err := a.Servers()
	if err != nil {
		return Server{}, err
	}
	for _, s := range list {
		if s.ID == id {
			return s, nil
		}
	}
	return Server{}, errGone
}
