package learn

import "github.com/xkaper001/rogue/internal/action"

// About tells a beginner what an action does, before the first time they use it.
type About struct{ Sends, Wrong, Undo string }

var abouts = map[action.Kind]About{
	action.FindHosts: {"A few small messages to every address, to see which ones answer.",
		"Almost nothing. A network that watches for scans will notice it.", "It changes nothing, so there is nothing to undo."},
	action.DNSLookup: {"One question to a name server: which address belongs to this name?",
		"Almost nothing. The name server can see what was asked.", "It changes nothing, so there is nothing to undo."},
	action.ServiceScan: {"It knocks on the most common ports, then asks the open ones what they are.",
		"Old or fragile machines can slow down or stop. The owner can see it.", "It changes nothing on the target. Press x to stop it while it runs."},
	action.FullPortScan: {"It knocks on all 65,535 ports of one machine.",
		"It takes long and is easy to notice. Old or fragile machines can slow down or stop.", "It changes nothing on the target. Press x to stop it while it runs."},
	action.UDPScan: {"It sends messages to common UDP ports. Many of them never answer, so the result is less certain.",
		"It is slow, and old or fragile machines can slow down or stop.", "It changes nothing on the target. Press x to stop it while it runs."},
	action.WebFingerprint: {"It opens one web page and compares it with known software.",
		"Very little. The website writes the visit in its log.", "It changes nothing, so there is nothing to undo."},
	action.PageCheck: {"It asks for one web page, as a browser does.",
		"Very little. The website writes the visit in its log.", "It changes nothing, so there is nothing to undo."},
	action.ContentDiscovery: {"It asks a website for hundreds of common names, to find pages that nothing links to.",
		"It fills the website's log and can slow a small site down. Some sites block you for it.", "The requests cannot be taken back. Press x to stop sending more."},
	action.KnownIssues: {"It sends many requests that look for known weaknesses.",
		"It is easy to notice, and a badly built site can misbehave.", "The requests cannot be taken back. Press x to stop sending more."},
	action.Command: {"Exactly what is written, and nothing else. Read each part before you run it.",
		"That depends on the command. If you do not know what a part does, find out first.", "Rogue can stop a command, but it cannot undo what the command did."},
}

// Kinds are the actions that a lesson may offer.
var Kinds = func() (out []string) {
	for k := range abouts {
		if k != action.Command {
			out = append(out, string(k))
		}
	}
	return out
}()

// Explain says what a kind of action sends, what could go wrong and how to undo
// it.
func Explain(kind string) (About, bool) {
	a, ok := abouts[action.Kind(kind)]
	return a, ok
}
