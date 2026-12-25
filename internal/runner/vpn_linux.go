package runner

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/vpn"
)

// quiet is how old the last contact with a WireGuard server may be. A tunnel
// that works makes a new one every two minutes.
const quietFor = 150 * time.Second

// driveVPN keeps the workspace's tunnel up.
func (s *server) driveVPN(ctx context.Context, v *VPN, say func(VPNState)) (err error) {
	program, err := s.find(v.Profile.Kind.Program())
	if err != nil {
		return err
	}
	t := gateway.Tunnel{Names: v.Names, MTU: v.Profile.MTU}
	for i, a := range v.Servers {
		t.Servers = append(t.Servers, gateway.Server{Addr: a, TCP: v.Profile.Servers[i].TCP})
	}
	defer func() { err = errors.Join(err, s.gate.CloseTunnel()) }()
	if v.Profile.Kind == vpn.WireGuard {
		return s.wireGuard(ctx, program.Path, v, t, say)
	}
	return s.openVPN(ctx, program.Path, v, t, say)
}

func (s *server) wireGuard(ctx context.Context, wg string, v *VPN, t gateway.Tunnel, say func(VPNState)) error {
	config, err := v.Profile.WireGuardConfig(v.Secrets, v.Servers)
	if err != nil {
		return err
	}
	t.MTU = cmp.Or(t.MTU, 1420)
	if err := s.gate.OpenTunnel(t, true, 0); err != nil {
		return err
	}
	// The config goes through a pipe, so the key is in no file and no argument.
	run := func(input string, args ...string) (string, error) {
		var out, problem strings.Builder
		err := s.gate.InRouter(func() error {
			limit, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(limit, wg, args...)
			cmd.Env, cmd.Dir = []string{}, "/"
			cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(input), &out, &problem
			return cmd.Run()
		})
		if err != nil {
			return "", fmt.Errorf("wg: %w: %s", err, strings.TrimSpace(problem.String()))
		}
		return out.String(), nil
	}
	if _, err := run(config, "setconf", gateway.TunnelDevice, "/dev/stdin"); err != nil {
		return err
	}
	st := VPNState{State: VPNConnecting, Reaches: v.Profile.Routes, Names: v.Profile.Names}
	for _, a := range v.Profile.Addresses {
		st.Addresses = append(st.Addresses, a.Addr())
	}
	if err := s.gate.RouteTunnel(st.Addresses, v.Profile.Routes); err != nil {
		return err
	}
	say(st)
	p := newPatience()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		out, err := run("", "show", gateway.TunnelDevice, "latest-handshakes")
		if err != nil {
			return err
		}
		up := false
		for line := range strings.Lines(out) {
			if f := strings.Fields(line); len(f) == 2 {
				at, _ := strconv.ParseInt(f[1], 10, 64)
				up = up || at > 0 && time.Since(time.Unix(at, 0)) < quietFor
			}
		}
		if p.next(&st, up) {
			say(st)
		}
		if p.over() {
			return errors.New("the server did not answer")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// openVPN runs OpenVPN as a user of its own, in the same sandbox as a tool. It
// gets a network device that is already made, so it needs no rights at all. Its
// config and login come through pipes. So they are in no file, and a Linux that
// lets OpenVPN read only its usual folders does not get in the way.
func (s *server) openVPN(ctx context.Context, program string, v *VPN, t gateway.Tunnel, say func(VPNState)) error {
	s.mu.Lock()
	uid := s.uid
	s.uid++
	s.mu.Unlock()
	folder := filepath.Join(s.root, strconv.FormatUint(uint64(uid), 10))
	text, err := v.Profile.OpenVPNConfig(v.Secrets, v.Servers, gateway.TunnelDevice, "/proc/self/fd/3")
	if err != nil {
		return err
	}
	login, err := loginPipe(v, uid)
	if err != nil {
		return err
	}
	defer login.Close()
	defer os.RemoveAll(folder)
	home, err := s.prepare(folder, uid, nil)
	if err != nil {
		return err
	}
	if err := s.gate.OpenTunnel(t, false, uid); err != nil {
		return err
	}
	cmd, err := sandboxed(&exec.Cmd{Path: program, Args: []string{"openvpn", "--config", "stdin"}, Env: []string{"PATH=/usr/bin:/bin", "LANG=C"}},
		order{Home: home, Stage: filepath.Join(folder, "stage"), UID: uid, Names: []byte{}, Tun: true, Third: true})
	if err != nil {
		return err
	}
	defer cmd.close()
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(text), w, w
	cmd.ExtraFiles = append(cmd.ExtraFiles, login)
	started, ended := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(ended)
		// The thread stays until the program ends, which is stopped with it.
		_ = s.gate.InRouter(func() error {
			err := limitThread()
			if err == nil {
				err = cmd.Start()
			}
			_ = w.Close()
			if err == nil {
				if err = cmd.begin(); err != nil {
					_ = cmd.Process.Kill()
				}
				started <- err
				return cmd.Wait()
			}
			started <- err
			return err
		})
	}()
	if err := <-started; err != nil {
		<-ended
		return fmt.Errorf("OpenVPN did not start: %w", err)
	}
	defer func() {
		signalUser(uid, syscall.SIGTERM)
		select {
		case <-ended:
		case <-time.After(gentle):
		}
		killUser(uid)
		<-ended
	}()
	lines := make(chan string)
	go func() {
		defer close(lines)
		in := bufio.NewReaderSize(r, 64<<10)
		for {
			line, err := in.ReadString('\n')
			if line = tidyText(strings.TrimSpace(line[:min(len(line), 32<<10)])); line != "" || err == nil {
				select {
				case lines <- line:
				case <-ended:
				}
			}
			if err != nil {
				_, _ = io.Copy(io.Discard, r)
				return
			}
		}
	}()
	return followOpenVPN(ctx, lines, say, func(st *VPNState) error {
		all := []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
		return s.gate.RouteTunnel(st.Addresses, all)
	})
}

// loginPipe holds the user name and password, for one user to read once.
func loginPipe(v *VPN, uid uint32) (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	err = r.Chown(int(uid), int(uid))
	if err == nil && v.Profile.Login {
		text := v.Secrets[vpn.User] + "\n" + v.Secrets[vpn.Password] + "\n"
		if len(text) > 4096 { // it must fit, because nobody reads yet
			err = errors.New("the user name and password are too long")
		} else {
			_, err = w.WriteString(text)
		}
	}
	if err = errors.Join(err, w.Close()); err != nil {
		return nil, errors.Join(err, r.Close())
	}
	return r, nil
}
