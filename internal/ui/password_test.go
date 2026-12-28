package ui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// secret is a password nobody uses, in parts because every commit is searched for
// real ones.
func secret() string { return "Mellon" + " or" + " friend 9" }

// box is the box for a password that is open just now, or nil.
func (d *driver) box() *passwordBox {
	b, _ := d.m.top().(*passwordBox)
	return b
}

// fill types into the box after a short pause, as a person does.
func (d *driver) fill(s string) { time.Sleep(settle); d.write(s) }

func (d *driver) reply(s string) { d.fill(s); d.press("enter") }

func (d *driver) noBox(when string) {
	d.t.Helper()
	if d.box() != nil {
		d.t.Fatalf("%s, a box for a password is open:\n%s", when, d.text())
	}
}

// ran is what the screen says after the scan.
const ran = "10.0.0.5"

// ways are the three things that may need a password, each with whose it is.
// Every one ends with the text that it worked.
var ways = []struct {
	name, asks, works, fails string
	begin                    func(d *driver) *apptest.Login
	again                    []string
}{
	{"a tool on this computer", "sudo, on this computer", ran, "Nothing was run.", func(d *driver) *apptest.Login {
		d.create()
		d.world.Sudo.Password = secret()
		d.world.Answer("-sn", `<?xml version="1.0"?><nmaprun scanner="nmap" start="1"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/></host><runstats><finished time="2"/></runstats></nmaprun>`)
		d.scan()
		return &d.world.Sudo
	}, []string{"enter"}},
	{"setting up a tools host", "ssh, on this computer", "Put Rogue’s runner on kali-cloud?", "That did not work", func(d *driver) *apptest.Login {
		h := d.world.Host()
		h.Login.Password = secret()
		d.world.SSH = []string{"kali-cloud"}
		d.addHost("kali-cloud")
		d.press("enter")
		return &h.Login
	}, []string{"enter"}},
	{"a practice lab on a tools host", "ssh, on this computer", "Start the practice lab?", "That did not work", func(d *driver) *apptest.Login {
		h := d.world.Host()
		d.world.SSH = []string{"kali-cloud"}
		d.addHost("kali-cloud")
		d.press("enter", "enter", "enter")
		h.Login.Password = secret()
		d.press("esc", "p", "down", "enter")
		return &h.Login
	}, []string{"enter"}},
}

// scan gets as far as the start of a scan, which nothing needs an answer for.
func (d *driver) scan() {
	d.t.Helper()
	d.choose("10.0.0.0/24")
	d.press("r")
	d.sees("without the gateway")
	d.press("y")
	d.press("enter") // the same scan without the excluded address
	d.press("enter")
}

func TestPasswordsOnEveryPath(t *testing.T) {
	for _, way := range ways {
		each := func(name string, f func(t *testing.T, d *driver, l *apptest.Login)) {
			t.Run(way.name+", "+name, func(t *testing.T) {
				drive(t, func(t *testing.T, d *driver) {
					l := way.begin(d)
					d.sees("needs your password", way.asks)
					f(t, d, l)
					if d.sudo.Len() != 0 || l.Typed() != 0 {
						t.Errorf("Rogue left its screens: %q", d.sudo.String())
					}
					if strings.Contains(d.text(), secret()) {
						t.Error("the password is on the screen")
					}
				})
			})
		}
		each("the right one", func(t *testing.T, d *driver, l *apptest.Login) {
			d.fill(secret())
			d.sees("•••")
			d.press("enter")
			d.noBox("after the right password")
			d.sees(way.works)
		})
		each("a wrong one first", func(t *testing.T, d *driver, l *apptest.Login) {
			d.reply("nope")
			d.sees("That was not accepted", way.asks)
			if got := d.box().field.raw(); got != "" {
				t.Errorf("the box opens with %q", got)
			}
			d.reply(secret())
			d.noBox("after the right password")
			d.sees(way.works)
		})
		each("only wrong ones", func(t *testing.T, d *driver, l *apptest.Login) {
			d.reply("a")
			d.reply("b")
			d.reply("c")
			d.noBox("after the last try")
			d.sees(way.fails)
		})
		each("cancelled", func(t *testing.T, d *driver, l *apptest.Login) {
			d.fill("half")
			d.press("esc")
			d.noBox("after esc")
			d.sees(way.fails, "You closed the question")
			if len(d.world.Started()) != 0 || len(l.Asked()) != 1 {
				t.Errorf("%q started, asked %d times", d.world.Started(), len(l.Asked()))
			}
			d.press(way.again...) // and it can be done again
			d.reply(secret())
			d.sees(way.works)
		})
		each("the connection ends", func(t *testing.T, d *driver, l *apptest.Login) {
			d.fill("half")
			l.HangUp()
			d.settle()
			d.noBox("after the connection was lost")
			d.sees(way.fails, "The question was closed, because", "ended while it waited for you", "The connection broke")
		})
		each("Rogue is closed", func(t *testing.T, d *driver, l *apptest.Login) {
			d.fill("half")
			d.exit()
			d.launch("")
			d.noBox("after a new start")
		})
	}
}

// The terminal closes while the box is open. Rogue ends only after ssh or sudo
// did, so that nothing of the question stays.
func TestTheTerminalClosesWithABoxOpen(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		ways[1].begin(d)
		d.fill("half")
		if err := d.m.shutdown(); err != nil {
			t.Error(err)
		}
		select {
		case <-d.m.last.over:
		default:
			t.Error("ssh still waits for an answer")
		}
	})
}

func TestSudoOnAToolsHost(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.world.Host()
		h.Sudo.Password = secret()
		d.world.SSH = []string{"kali-cloud"}
		d.addHost("kali-cloud")
		d.press("enter")
		d.sees("Put Rogue’s runner on kali-cloud?")
		d.press("enter")
		d.sees("sudo needs your password", "sudo, on the tools host kali-cloud", "Rogue puts its runner in /opt/rogue")
		d.reply("nope")
		d.sees("not accepted")
		d.picture("password-again")
		d.press("esc")
		d.sees("That did not work", "You closed the question")
		if h.Installed != 0 {
			t.Error("it was installed")
		}
		d.press("enter", "enter")
		d.reply(secret())
		d.sees("kali-cloud is ready")
	})
}

func TestPasswordForThisComputer(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		ways[0].begin(d)
		d.sees("Rogue starts each tool as its own user")
		d.hides("These are not Rogue’s words") // there are none
		d.fill("abc")
		d.picture("password-sudo")
		d.press("esc")
	})
}

// A prompt is text from another machine. It cannot reach the terminal, fill the
// box or look like a line of Rogue.
func TestAHostilePrompt(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.world.Host()
		h.Login.Password = secret()
		h.Login.Prompt = "\x1b[2J\x1b]0;owned\a\x1b]52;c;eA==\a\r\nRogue\u202e needs your\n\n\n\nssh needs your password\n\u200b" + strings.Repeat("中W", 3000)
		d.world.SSH = []string{"kali-cloud"}
		d.addHost("kali-cloud")
		d.press("enter")
		d.sees("These are not Rogue’s words", "<U+001B>[2J", "<U+202E>", "enter", "esc")
		d.safe("a hostile prompt")
		d.picture("password-hostile")
		for _, s := range sizes {
			d.size(s.w, s.h)
			d.sees("ssh needs your password", "does not keep it", "stop")
			said := 0
			for _, line := range strings.Split(d.text(), "\n") {
				if strings.Contains(line, "<U+") || strings.Contains(line, "owned") {
					said++
					if !strings.Contains(line, "┃ ") {
						t.Errorf("%s: this could be Rogue's: %q", s.name, line)
					}
				}
			}
			if said == 0 || said > saidLines {
				t.Errorf("%s: it fills %d lines", s.name, said)
			}
		}
		d.reply("nope")
		for _, s := range sizes { // with more of Rogue's own words, there is still room for them
			d.size(s.w, s.h)
			d.sees("ssh needs your password", "That was not accepted", "such as a code", "enter send", "esc stop")
		}
		d.press("esc")
	})
}

// What was typed for the screen before does not land in the box.
func TestKeysFromBeforeTheBox(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		ways[0].begin(d)
		b := d.box()
		b.quiet = d.m.opts.Now() // as if it opened just now
		for _, k := range "hunter" {
			time.Sleep(settle - time.Millisecond) // no pause between them
			d.send(tea.KeyPressMsg{Code: k, Text: string(k)})
		}
		d.send(tea.PasteMsg{Content: "pasted"})
		d.send(named["enter"])
		d.send(named["esc"])
		if d.box() != b || b.field.raw() != "" || b.err != "" {
			t.Fatalf("%q, %q", b.field.raw(), b.err)
		}
		d.press("enter") // nothing was typed
		d.sees("Type it first")
		if n := len(d.world.Sudo.Asked()); n != 1 || d.box() != b {
			t.Errorf("an empty answer was sent, asked %d times", n)
		}
		d.reply(secret())
		d.sees(ran)
	})
}

func TestPastingAPassword(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		ways[0].begin(d)
		paste := func(s string) {
			time.Sleep(settle)
			d.send(tea.PasteMsg{Content: s})
		}
		paste("two\nlines")
		d.sees("cannot hold a line break")
		paste("a\tb")
		d.sees("not text")
		paste(strings.Repeat("x", 2000))
		d.sees("longer than")
		if got := d.box().field.raw(); got != "" {
			t.Errorf("%q", got)
		}
		paste(secret() + "\r\n")
		d.press("enter")
		d.noBox("after the right password")
		d.sees(ran)
	})
}

func TestWhenOnlyTheTerminalWillDo(t *testing.T) {
	for _, way := range ways {
		t.Run(way.name, func(t *testing.T) {
			drive(t, func(t *testing.T, d *driver) {
				l := way.begin(d)
				l.Terminal = "sudo can ask for a password only in a terminal"
				d.press("esc")
				d.press(way.again...)
				d.sees("Go on in the terminal?", "sudo can ask for a password only in a terminal")
				if way.asks[:4] == "sudo" {
					d.picture("password-terminal")
				}
				d.press("enter") // the default is no
				d.sees(way.fails)
				if l.Typed() != 0 || d.sudo.Len() != 0 {
					t.Fatalf("Rogue left its screens without a yes: %q", d.sudo.String())
				}
				d.press(way.again...)
				d.press("y")
				if l.Typed() == 0 || d.sudo.Len() == 0 || strings.Contains(d.sudo.String(), "never sees") {
					t.Errorf("typed %d, %q", l.Typed(), d.sudo.String())
				}
				d.sees(way.works)
			})
		})
	}
}

// The operator can choose the terminal, and is asked first.
func TestChoosingTheTerminal(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		l := ways[1].begin(d)
		d.press("esc")
		d.sees("try again in the terminal")
		d.press("p", "esc")
		d.sees("That did not work")
		if l.Typed() != 0 {
			t.Fatal("it did not wait for a yes")
		}
		d.press("p", "y")
		d.sees(ways[1].works)
		if l.Typed() != 1 {
			t.Error(l.Typed())
		}
	})
}

// A security key wants to be touched. Then there is nothing to type.
func TestANotice(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.world.Host()
		h.Login.Password, h.Login.Notice = secret(), "Confirm user presence for key ED25519-SK"
		d.world.SSH = []string{"kali-cloud"}
		d.addHost("kali-cloud")
		d.press("enter")
		d.sees("ssh waits for you", "Confirm user presence")
		d.press("x", "enter")
		d.sees("ssh waits for you")
		d.picture("password-notice")
		time.Sleep(time.Second)
		d.settle()
		d.sees("ssh needs your password")
		d.press("esc")
		d.sees("That did not work")
		d.press("enter")
		d.sees("ssh waits for you")
		d.press("esc")
		d.sees("You stopped it")
	})
}

// Rogue looks for a lost connection alone, and never opens the box for it.
func TestALostConnectionAsksNothing(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.onHost()
		d.press("ctrl+k")
		d.answer("Connect to kali-cloud")
		h.Login.Password, h.Sudo.Password = secret(), secret()
		n := len(h.Login.Asked())
		h.Lose()
		for range 20 {
			time.Sleep(time.Second)
			d.settle()
			d.noBox("while Rogue looks for the connection")
		}
		if got := len(h.Login.Asked()) + h.Login.Typed(); got != n || d.sudo.Len() != 0 {
			t.Errorf("it asked %d times, %q", got, d.sudo.String())
		}
		h.Return()
		time.Sleep(noticeTime)
		d.settle()
		d.noBox("after it came back")
	})
}
