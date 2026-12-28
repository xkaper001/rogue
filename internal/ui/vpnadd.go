package ui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// addVPN asks for a file, or goes on with one that was not finished.
func (m *Model) addVPN() tea.Cmd {
	w := m.work
	if on, why := w.ws.Gateway(); !on {
		return m.tell("A VPN runs inside the firewall, which is not running: "+why+". Choose a Linux machine in Tools hosts.", true)
	}
	return task(m, func(context.Context) (app.VPNDraft, error) { return w.ws.VPNDraft() }, func(m *Model, d app.VPNDraft, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if d.File == "" {
			return m.askVPNFile()
		}
		m.push(&menu{title: "You started to add a VPN: " + d.File, since: m.opts.Now(), items: []menuItem{
			{"Finish it", "It opens at the same question", func(m *Model) tea.Cmd { return m.readVPN(d, nil) }},
			{"Use another file", "The answers so far are dropped", func(m *Model) tea.Cmd { return m.askVPNFile() }},
		}})
		return nil
	})
}

func (m *Model) askVPNFile() tea.Cmd {
	p := &prompt{title: "Where is the VPN file?", help: "Type its path, or drop the file on this window. OpenVPN and WireGuard work.", does: "read it", field: newField(m.look, "", "~/Downloads/training-lab.ovpn").forPath(app.PathToFile), size: 76}
	p.use = func(m *Model, s string) tea.Cmd { return m.readVPN(app.VPNDraft{File: s}, p) }
	m.push(p)
	return nil
}

func (m *Model) readVPN(d app.VPNDraft, from *prompt) tea.Cmd {
	w := m.work
	return task(m, func(context.Context) (*app.VPNFile, error) { return m.app.ReadVPN(d.File, w.ws.Folder()) }, func(m *Model, f *app.VPNFile, err error) tea.Cmd {
		if err != nil && from != nil {
			from.err = sentence(err.Error())
			return nil
		} else if err != nil {
			return m.problem(err)
		}
		if from != nil {
			m.pop()
		}
		m.screen = m.vpnForm(d, f)
		return nil
	})
}

func (m *Model) vpnForm(d app.VPNDraft, file *app.VPNFile) *form {
	w, before, password := m.work, m.screen, ""
	f := &form{steps: []string{"File"}, typed: map[string]string{}, inWork: true, saved: d.Step != ""}
	if len(file.Names) > 0 {
		f.steps = append(f.steps, "Names")
	}
	if file.Login {
		f.steps = append(f.steps, "Sign-in")
	}
	f.steps = append(f.steps, "Review")
	f.save = func(step string) func(context.Context) error {
		c := d
		c.Step = step
		return func(context.Context) error { return w.ws.KeepVPNDraft(c) }
	}
	f.leave = func(m *Model) tea.Cmd { m.screen = before; return nil }
	f.pages = func() []page { return vpnPages(&d, &password, file) }
	f.finish = func(m *Model) tea.Cmd {
		if file.Login && password == "" {
			f.err = "The password is not saved until you finish, so type it once more."
			return nil
		}
		copied, secret := d, password
		return m.change(func(ctx context.Context) error {
			return errors.Join(w.ws.AddVPN(ctx, file, copied.Names, copied.User, secret), w.ws.KeepVPNDraft(app.VPNDraft{}))
		}, func(m *Model) tea.Cmd {
			m.screen = &vpnScreen{}
			return m.say("The VPN is added. Press c to connect it.")
		})
	}
	f.done = func(m *Model) tea.Cmd {
		m.screen = before
		return do(m, func(context.Context) error { return w.ws.KeepVPNDraft(app.VPNDraft{}) }, (*Model).askVPNFile)
	}
	if d.Step == "" || f.index(d.Step) < 0 {
		d.Step, d.Names = "file", file.Names
	}
	f.show(m, d.Step)
	return f
}

// vpnQuestions asks what is not in the file. other is the page that takes
// another file.
func vpnQuestions(d *app.VPNDraft, password *string, file *app.VPNFile, other string) []page {
	about := file.Kind + " to " + few(file.Servers) + ". "
	tip := ""
	if len(file.Removed) == 0 {
		about += "Nothing had to be left out."
	} else {
		about += "Rogue leaves out " + plural(len(file.Removed), "line", "lines") + " it does not need, or that could run programs on the tools host."
		const most = 8
		show := file.Removed[:min(len(file.Removed), most)]
		tip = "Left out:\n" + strings.Join(show, "\n")
		if more := len(file.Removed) - most; more > 0 {
			tip += "\nand " + itoa(more) + " more"
		}
	}
	pages := []page{{id: "file", step: "File", title: "Use " + file.File + " for this workspace?", help: about, tip: tip,
		choices: []option{{value: "use", label: "Use it"}, {value: "other", label: "Choose another file"}}, chosen: func() string { return "use" },
		pick: func(s string) string {
			if s == "other" {
				return other
			}
			return ""
		}}}
	if len(file.Names) > 0 {
		pages = append(pages, page{id: "names", step: "Names", title: "Who should look up names?", help: "The file names " + strings.Join(file.Names, ", ") + " as its name server.",
			choices: []option{
				{value: "vpn", label: strings.Join(file.Names, ", ") + ", through the VPN", help: "Knows the names inside that network. It sees every name you look up in this workspace"},
				{value: "own", label: "The same as without a VPN", help: "Names inside that network may stay unknown"}},
			chosen: func() string {
				if len(d.Names) == 0 {
					return "own"
				}
				return "vpn"
			},
			pick: func(s string) string {
				if d.Names = nil; s == "vpn" {
					d.Names = file.Names
				}
				return ""
			}})
	}
	if file.Login {
		pages = append(pages,
			page{id: "user", step: "Sign-in", title: "What is your user name for the VPN?", help: "The client or lab gave it to you.", get: func() string { return d.User }, set: func(s string) error {
				if s == "" {
					return errors.New("type the user name")
				}
				d.User = s
				return nil
			}},
			page{id: "password", step: "Sign-in", title: "And the password?", help: "It goes to your keychain when you finish, and to the tools host when you connect.", secret: true, joined: true, get: func() string { return *password }, set: func(s string) error {
				if s == "" {
					return errors.New("type the password")
				}
				*password = s
				return nil
			}})
	}
	return pages
}

// sameVPN warns when other workspaces have the same profile.
func sameVPN(file *app.VPNFile) string {
	if len(file.Same) == 0 {
		return ""
	}
	return "The workspace " + strings.Join(file.Same, ", ") + " has the same VPN. Some servers allow one connection at a time."
}

func vpnPages(d *app.VPNDraft, password *string, file *app.VPNFile) []page {
	pages := vpnQuestions(d, password, file, "done")
	return append(pages, page{id: "review", step: "Review", title: "Add this VPN?", help: "Nothing connects yet. From then on, nothing in this workspace runs unless the VPN is up.", tip: sameVPN(file), finish: "Add the VPN",
		review: func() []option {
			out := []option{{value: "file", label: "File", right: file.File}}
			if len(file.Names) > 0 {
				who := "as without a VPN"
				if len(d.Names) > 0 {
					who = strings.Join(d.Names, ", ")
				}
				out = append(out, option{value: "names", label: "Names", right: who})
			}
			if file.Login {
				hidden := "not typed yet"
				if *password != "" {
					hidden = "typed"
				}
				out = append(out, option{value: "user", label: "User name", right: d.User}, option{value: "password", label: "Password", right: hidden})
			}
			return out
		}})
}
