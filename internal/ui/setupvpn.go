package ui

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/xkaper001/rogue/internal/app"
)

// setupVPN is the optional VPN of a workspace that does not exist yet.
type setupVPN struct {
	app      *app.App
	d        *app.Draft
	file     *app.VPNFile // as it was read, never in the draft
	password string       // never in the draft either
	problem  string       // why the file of an earlier time cannot be read
	refused  string       // why there can be no VPN here
}

// readSetupVPN reads the file that a draft names, and nothing else.
func readSetupVPN(a *app.App, d *app.Draft) *setupVPN {
	v := &setupVPN{app: a, d: d}
	if can, why := a.CanVPN(); !can {
		v.refused = "a VPN runs inside Rogue’s firewall: " + why + ". Add a Linux machine under Tools hosts, and then add the VPN to this workspace"
	}
	if d.VPN == nil {
		return v
	}
	var err error
	if v.file, err = a.ReadVPN(d.VPN.File, ""); err != nil {
		v.problem = sentence(err.Error())
	} else if len(d.VPN.Names) > 0 {
		d.VPN.Names = v.file.Names // the file may have changed since
	}
	return v
}

// read takes a file. Its answers are kept only if it is the same file.
func (v *setupVPN) read(_ context.Context, name string) (func(), error) {
	file, err := v.app.ReadVPN(name, "")
	if err != nil {
		return nil, err
	}
	return func() {
		if v.d.VPN == nil || v.d.VPN.File != name || v.file == nil {
			v.d.VPN, v.password = &app.VPNDraft{File: name, Names: file.Names}, ""
		}
		v.file, v.problem = file, ""
	}, nil
}

// pages asks whether there is a VPN, and only then for the rest.
func (v *setupVPN) pages() []page {
	pages := []page{
		{id: "vpn", step: "VPN", title: "Does this work need a VPN?", help: "You can reach some clients and labs only through one. No? Just press enter.",
			tip: "You can add one later, too.",
			choices: []option{{value: "", label: "No", help: "Tools use the normal network"},
				{value: "yes", label: "Yes", help: "You need its file. OpenVPN and WireGuard work"}},
			chosen: func() string {
				if v.d.VPN != nil {
					return "yes"
				}
				return ""
			},
			able: func(s string) error {
				if s == "yes" && v.refused != "" {
					return errors.New(v.refused)
				}
				return nil
			},
			pick: func(s string) string {
				if s == "yes" {
					return "vpnfile"
				}
				v.d.VPN, v.file, v.password = nil, nil, ""
				return "review"
			}},
		{id: "vpnfile", step: "VPN", hidden: true, prev: "vpn", next: "review", title: "Where is the VPN file?", help: "Type its path, or drop the file on this window.",
			placeholder: "~/Downloads/training-lab.ovpn", path: app.PathToFile, tip: "Rogue only reads it. Nothing connects.", read: v.read,
			get: func() string {
				if v.d.VPN == nil {
					return ""
				}
				return v.d.VPN.File
			}},
	}
	if v.d.VPN == nil || v.file == nil {
		return pages
	}
	for _, p := range vpnQuestions(v.d.VPN, &v.password, v.file, "vpnfile") {
		last := &pages[len(pages)-1]
		p.step, p.hidden, p.prev, p.next = "VPN", true, last.id, "review"
		last.next = p.id
		pages = append(pages, p)
	}
	return pages
}

// review is what the last page says about it.
func (v *setupVPN) review() []option {
	if v.d.VPN == nil {
		return []option{{value: "vpn", label: "VPN", right: "none"}}
	}
	lines := []option{{value: "vpn", label: "VPN", right: filepath.Base(v.d.VPN.File)}}
	if v.file != nil && v.file.Login {
		state := ", password typed"
		if v.password == "" {
			state = ", password not typed yet"
		}
		lines = append(lines, option{value: "user", label: "VPN sign-in", right: v.d.VPN.User + state})
	}
	return lines
}

// missing names the page of an answer that is still needed, and says why.
func (v *setupVPN) missing() (id, why string) {
	switch {
	case v.d.VPN == nil:
		return "", ""
	case v.file == nil:
		return "vpnfile", v.problem
	case v.file.Login && v.d.VPN.User == "":
		return "user", "This VPN needs a user name."
	case v.file.Login && v.password == "":
		return "password", "The password is not saved until you finish, so type it once more."
	}
	return "", ""
}
